//! Restores that a crash or a power cut stopped half way.
//!
//! `qmrestore` creates the guest with `lock: create` before it writes the
//! first disk, and unlocks it at the end. A restore that fails or is canceled
//! is cleaned up by its own job. When Anchor is killed there is no job left to
//! do it: the guest stays, locked, so the panel can't delete it through the
//! Proxmox API either, and so do the disks written so far.
//!
//! So a record goes on disk before `qmrestore` starts and is removed when the
//! job ends. A record found when Anchor starts names a VMID that was free
//! before the restore. The guest there is removed only while it still has the
//! creation lock that nothing but an unfinished creation leaves. One without
//! it was finished, or made by somebody else since, and is kept.

use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tokio::process::Command;

use super::{
    Cancel,
    command::{Stop, run as run_command},
    vmid,
};
use crate::{
    Error, Result,
    config::{AgentConfig, Config, Mode, write_private},
    protocol::InstallSpec,
};

/// Kept beside the jobs' scratch directories. Not a UUID, so clearing those
/// leaves it alone.
const SUFFIX: &str = ".restore.json";

/// `pvesm` may have to activate a network storage first.
const PVESM_TIMEOUT: Duration = Duration::from_secs(60);

/// How often a cleanup that failed is tried again, and how many times before
/// it is left to the next start. A cluster without quorum refuses every
/// change, and a node that just booted can be in one for a while.
pub(super) const RETRY_INTERVAL: Duration = Duration::from_secs(60);
const ATTEMPTS: u32 = 30;

#[derive(Debug, Deserialize, Serialize)]
struct Record {
    vmid: u32,
    storage: String,
    /// The volumes `storage` already had for this VMID, which are not the
    /// restore's. `None` when `pvesm` didn't say, and then none are removed.
    volumes: Option<Vec<String>>,
    /// Its guest has been removed, and only disks can be left. Any guest that
    /// has the VMID now is somebody else's.
    #[serde(default)]
    destroyed: bool,
}

/// A restore under way, recorded on disk.
#[derive(Debug)]
pub struct Unfinished {
    path: PathBuf,
}

impl Unfinished {
    /// Record that `qmrestore` is about to create `spec.vmid`, which is free.
    ///
    /// `None` when the record can't be written. The restore goes on without
    /// it: only a crash in the middle needs the record.
    pub async fn record(agent: &AgentConfig, job: &str, spec: &InstallSpec) -> Option<Self> {
        let volumes = volumes(agent, &spec.storage, spec.vmid)
            .await
            .inspect_err(|error| {
                tracing::warn!(
                    storage = spec.storage,
                    %error,
                    "could not list the volumes there before a restore"
                );
            })
            .ok();
        let path = Path::new(&agent.template_temp_dir).join(format!("{job}{SUFFIX}"));
        let record = serde_json::to_vec(&Record {
            vmid: spec.vmid,
            storage: spec.storage.clone(),
            volumes,
            destroyed: false,
        })
        .expect("a restore record serializes");

        match write_private(&path, &record).await {
            Ok(()) => Some(Self { path }),
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "could not record the restore; if Anchor is killed before it ends, its guest stays"
                );
                None
            }
        }
    }

    /// The job is over, and whatever it left has been dealt with.
    pub async fn finish(self) {
        forget(&self.path).await;
    }
}

pub(super) async fn forget(path: &Path) {
    if let Err(error) = tokio::fs::remove_file(path).await
        && error.kind() != std::io::ErrorKind::NotFound
    {
        tracing::warn!(path = %path.display(), %error, "could not remove the record of a job");
    }
}

/// Remove the guests and disks of the restores a previous run never finished.
/// Spawned by `serve`, because it can take as long as the storage does, with
/// the records [`records`] found before any new restore could add one.
pub async fn clean_up(config: Arc<Config>, records: Vec<PathBuf>) {
    for path in records {
        let mut destroyed = false;
        for attempt in 1..=ATTEMPTS {
            match clean_up_one(&config.agent, &path, &mut destroyed).await {
                Ok(()) => {
                    forget(&path).await;
                    break;
                }
                Err(error) => tracing::warn!(
                    path = %path.display(),
                    attempt,
                    %error,
                    "could not clean up after a restore that was interrupted"
                ),
            }
            tokio::time::sleep(RETRY_INTERVAL).await;
        }
    }
}

/// The records a previous run left.
pub async fn records(config: &Config) -> Vec<PathBuf> {
    if config.mode != Mode::Agent {
        return Vec::new();
    }

    named(&config.agent, SUFFIX).await
}

/// The records whose names end with `suffix`.
pub(super) async fn named(agent: &AgentConfig, suffix: &str) -> Vec<PathBuf> {
    let mut records = Vec::new();
    let Ok(mut entries) = tokio::fs::read_dir(&agent.template_temp_dir).await else {
        return records;
    };
    while let Ok(Some(entry)) = entries.next_entry().await {
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.ends_with(suffix))
        {
            records.push(entry.path());
        }
    }

    records
}

/// `destroyed` is set once the guest is gone, for the attempts after this one
/// if the record can't take it.
async fn clean_up_one(agent: &AgentConfig, path: &Path, destroyed: &mut bool) -> Result<()> {
    let contents = tokio::fs::read(path).await?;
    let Ok(mut record) = serde_json::from_slice::<Record>(&contents) else {
        tracing::warn!(path = %path.display(), "ignoring a record of a restore that can't be read");
        return Ok(());
    };
    *destroyed |= record.destroyed;
    let vmid = record.vmid;

    // An error here is a cluster file system that isn't there yet, which must
    // not pass for a node without guests.
    if vmid::taken(&agent.pve_dir).await?.contains(&vmid) && !*destroyed {
        let guest = Path::new(&agent.qemu_config_dir).join(format!("{vmid}.conf"));
        let unfinished = match tokio::fs::read_to_string(&guest).await {
            Ok(guest) => live_setting(&guest, "lock") == Some("create"),
            // On another node, so not from here.
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if !unfinished {
            tracing::warn!(
                vmid,
                "Anchor stopped while it restored this guest. The guest there now isn't an unfinished restore, so it was kept"
            );
            return Ok(());
        }

        // Waits for the guest's lock file, so a creation still running is
        // never interrupted.
        tool(
            &agent.qm_path,
            &["destroy", &vmid.to_string(), "--skiplock", "1"],
            PVESM_TIMEOUT,
        )
        .await?;
        tracing::warn!(
            vmid,
            "removed the unfinished guest of a restore that was interrupted"
        );
        // What follows can fail and be tried again, and by then another guest
        // can be on its way in with this VMID and the same lock.
        *destroyed = true;
        record.destroyed = true;
        let contents = serde_json::to_vec(&record).expect("a restore record serializes");
        if let Err(error) = write_private(path, &contents).await {
            tracing::warn!(path = %path.display(), %error, "could not update the record of a restore");
        }
    }

    let Record {
        storage,
        volumes: before,
        ..
    } = record;
    let Some(before) = before else {
        tracing::warn!(
            vmid,
            storage,
            "a restore that was interrupted may have left disks on this storage"
        );
        return Ok(());
    };
    let before: HashSet<String> = before.into_iter().collect();
    let left: Vec<String> = volumes(agent, &storage, vmid)
        .await?
        .into_iter()
        .filter(|volume| !before.contains(volume))
        .collect();
    // Looked up again after the list: a guest's config comes before its disks,
    // so a new owner of any volume listed is seen here.
    if left.is_empty() || vmid::taken(&agent.pve_dir).await?.contains(&vmid) {
        return Ok(());
    }
    for volume in left {
        tool(&agent.pvesm_path, &["free", &volume], PVESM_TIMEOUT).await?;
        tracing::warn!(volume, "removed a disk of a restore that was interrupted");
    }

    Ok(())
}

/// A setting in a guest's live config, which comes before its snapshots.
pub(super) fn live_setting<'a>(config: &'a str, name: &str) -> Option<&'a str> {
    config
        .lines()
        .map(str::trim)
        .take_while(|line| !line.starts_with('['))
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim())
}

/// The disk images `storage` holds for `vmid`.
async fn volumes(agent: &AgentConfig, storage: &str, vmid: u32) -> Result<Vec<String>> {
    let vmid = vmid.to_string();
    let lines = tool(
        &agent.pvesm_path,
        &["list", storage, "--content", "images", "--vmid", &vmid],
        PVESM_TIMEOUT,
    )
    .await?;

    Ok(lines
        .iter()
        .filter_map(|line| line.split_whitespace().next())
        // The header's first column is `Volid`.
        .filter(|volume| volume.starts_with(&format!("{storage}:")))
        .map(str::to_owned)
        .collect())
}

pub(super) async fn tool(program: &str, args: &[&str], limit: Duration) -> Result<Vec<String>> {
    let mut command = Command::new(program);
    command.args(args);
    let mut lines = Vec::new();

    // Dropping the run kills the tool.
    tokio::time::timeout(
        limit,
        run_command(program, command, &Cancel::never(), Stop::Kill, |line| {
            lines.push(line.to_owned())
        }),
    )
    .await
    .map_err(|_| {
        Error::Template(format!(
            "{program} {} did not finish within {} seconds",
            args.join(" "),
            limit.as_secs()
        ))
    })??;

    Ok(lines)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    /// A node with stand-in `qm` and `pvesm` that work on files: a guest is
    /// `qemu-server/<vmid>.conf` and a volume is a file in `images`.
    struct Node {
        dir: tempfile::TempDir,
        agent: AgentConfig,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for name in ["qemu-server", "images", "tmp"] {
                std::fs::create_dir_all(dir.path().join(name)).unwrap();
            }
            let root = dir.path().display();
            let tool = |name: &str, body: String| {
                let path = dir.path().join(name);
                std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
                path.display().to_string()
            };
            let agent = AgentConfig {
                qm_path: tool("qm", format!("rm {root}/qemu-server/$2.conf")),
                pvesm_path: tool(
                    "pvesm",
                    format!(
                        "if [ \"$1\" = free ]; then rm \"{root}/images/${{2#store:}}\"; exit; fi\n\
                         echo 'Volid Format Type Size VMID'\n\
                         for v in $(ls {root}/images); do echo \"store:$v raw images 1 9000\"; done"
                    ),
                ),
                pve_dir: root.to_string(),
                qemu_config_dir: dir.path().join("qemu-server").display().to_string(),
                template_temp_dir: dir.path().join("tmp").display().to_string(),
                ..AgentConfig::default()
            };

            Self { dir, agent }
        }

        fn write(&self, path: &str, contents: &str) {
            std::fs::write(self.dir.path().join(path), contents).unwrap();
        }

        fn has(&self, path: &str) -> bool {
            self.dir.path().join(path).exists()
        }

        async fn record(&self) -> PathBuf {
            let spec = serde_json::from_value(serde_json::json!({
                "name": "guest-126",
                "url": "https://100.64.0.7:2115/artifacts/x",
                "sha256": "ab",
                "vmid": 9000,
                "storage": "store",
            }))
            .unwrap();
            Unfinished::record(&self.agent, "job", &spec)
                .await
                .unwrap()
                .path
        }

        async fn restart(&self) {
            let mut config = crate::panel::settings::testing::config(Mode::Agent);
            config.agent = self.agent.clone();
            let records = records(&config).await;
            clean_up(Arc::new(config), records).await;
        }
    }

    #[tokio::test]
    async fn removes_the_guest_and_disks_a_killed_restore_left() {
        let node = Node::new();
        // A disk nobody cleaned up after an older guest with this VMID.
        node.write("images/vm-9000-disk-0", "");
        node.record().await;
        node.write("qemu-server/9000.conf", "memory: 128\nlock: create\n");
        node.write("images/vm-9000-disk-1", "");

        node.restart().await;

        assert!(!node.has("qemu-server/9000.conf"));
        assert!(!node.has("images/vm-9000-disk-1"));
        assert!(node.has("images/vm-9000-disk-0"));
        assert!(!node.has("tmp/job.restore.json"));
    }

    /// A finished restore, or somebody else's guest that got the number since.
    #[tokio::test]
    async fn keeps_a_guest_that_is_not_an_unfinished_restore() {
        for config in [
            "name: customer\nmemory: 2048\n",
            "name: customer\nlock: backup\n",
            "name: customer\n[snap]\nlock: create\n",
        ] {
            let node = Node::new();
            node.record().await;
            node.write("qemu-server/9000.conf", config);
            node.write("images/vm-9000-disk-0", "");

            node.restart().await;

            assert!(node.has("qemu-server/9000.conf"), "{config}");
            assert!(node.has("images/vm-9000-disk-0"), "{config}");
            assert!(!node.has("tmp/job.restore.json"), "{config}");
        }
    }

    /// Without the cluster file system there is no telling whose VMID it is.
    #[tokio::test]
    async fn changes_nothing_while_the_cluster_state_is_unknown() {
        let mut node = Node::new();
        let record = node.record().await;
        node.write("images/vm-9000-disk-0", "");
        node.agent.pve_dir = node.dir.path().join("absent").display().to_string();

        assert!(
            clean_up_one(&node.agent, &record, &mut false)
                .await
                .is_err()
        );

        assert!(node.has("images/vm-9000-disk-0"));
        assert!(node.has("tmp/job.restore.json"));
    }

    /// The storage didn't answer after the guest was removed, and meanwhile
    /// somebody creates another with the same VMID.
    #[tokio::test]
    async fn another_attempt_only_looks_at_the_disks() {
        let mut node = Node::new();
        let record = node.record().await;
        node.write("qemu-server/9000.conf", "memory: 128\nlock: create\n");
        node.write("images/vm-9000-disk-0", "");
        let pvesm = std::mem::replace(&mut node.agent.pvesm_path, "/bin/false".into());

        let first = clean_up_one(&node.agent, &record, &mut false).await;
        assert!(first.is_err());
        assert!(!node.has("qemu-server/9000.conf"));

        node.agent.pvesm_path = pvesm;
        let new = "name: customer\nlock: create\n";
        node.write("qemu-server/9000.conf", new);
        node.restart().await;
        assert!(node.has("qemu-server/9000.conf"));
        assert!(node.has("images/vm-9000-disk-0"));
        assert!(!node.has("tmp/job.restore.json"));
    }

    #[tokio::test]
    async fn a_restore_that_ended_leaves_no_record() {
        let node = Node::new();
        let path = node.record().await;
        assert!(path.exists());

        Unfinished { path: path.clone() }.finish().await;

        assert!(!path.exists());
    }
}
