//! Exports that were cut off before `vzdump` could clean up.
//!
//! `vzdump` locks the guest with `lock: backup` and, because only a stopped
//! guest is exported, starts QEMU without running the guest to read its disks.
//! It undoes both when it ends, on SIGTERM as well. Both stay when it is
//! killed, with Anchor or for lack of memory, or when the node loses power.
//! Proxmox then refuses to shut the guest down or to back it up until somebody
//! runs `qm unlock`.
//!
//! So a record goes on disk before `vzdump` starts and is removed once it has
//! ended well. A record left over names a guest that was stopped and had no
//! lock, which is how it is put back: before the next export of that guest,
//! and for the rest when Anchor starts.
//!
//! The lock there now may be another backup's. Proxmox keeps a log of each
//! guest's last backup, which names the archive, and lets one `vzdump` run at
//! a time. So the lock is the export's when that log names the export's
//! folder. When it names no archive, because `vzdump` was killed before that
//! or the log didn't reach the disk, the lock is only removed while no
//! `vzdump` runs on the node.

use std::{
    fs::{File, TryLockError},
    io::ErrorKind,
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use serde::{Deserialize, Serialize};
use tokio::{sync::Mutex, task::JoinSet};

use super::{
    command::TERMINATE_GRACE,
    unfinished::{RETRY_INTERVAL, forget, live_setting, named, tool},
    vmid,
};
use crate::{
    Error, Result,
    config::{AgentConfig, Config, Mode, write_private},
};

/// Beside the records of restores.
const SUFFIX: &str = ".export.json";

/// `qm stop` gives QEMU 60 seconds to quit.
const QM_TIMEOUT: Duration = Duration::from_secs(120);

/// How often to look whether a leftover `vzdump` has ended.
const POLL: Duration = Duration::from_millis(200);

/// One cleanup at a time, so that none works on a guest whose next export has
/// begun.
static CLEANING: Mutex<()> = Mutex::const_new(());

#[derive(Debug, Deserialize, Serialize)]
struct Record {
    vmid: u32,
    /// Made for this export alone, so an archive in it can't be another
    /// backup's.
    directory: PathBuf,
}

/// An export under way, recorded on disk.
#[derive(Debug)]
pub struct Recorded {
    path: PathBuf,
}

impl Recorded {
    /// Record that `vzdump` is about to lock this stopped guest.
    ///
    /// `None` when the guest has a lock already, which is not the export's to
    /// remove, and when the record can't be written. The export goes on
    /// without it: only one that is cut off needs the record.
    pub async fn new(agent: &AgentConfig, job: &str, vmid: u32, directory: &Path) -> Option<Self> {
        if lock(agent, vmid).await.ok()?.is_some() {
            return None;
        }
        let path = Path::new(&agent.template_temp_dir).join(format!("{job}{SUFFIX}"));
        let record = serde_json::to_vec(&Record {
            vmid,
            directory: directory.to_owned(),
        })
        .expect("an export record serializes");

        match write_private(&path, &record).await {
            Ok(()) => Some(Self { path }),
            Err(error) => {
                tracing::warn!(
                    path = %path.display(),
                    %error,
                    "could not record the export; if it is cut off, its guest stays locked"
                );
                None
            }
        }
    }

    /// `vzdump` has ended. Unless it ended `well`, look at what it left.
    pub async fn finish(self, agent: &AgentConfig, well: bool) {
        if well {
            forget(&self.path).await;
        } else if clean_up_one(agent, &self.path).await.is_err() {
            let agent = agent.clone();
            tokio::spawn(async move { keep_trying(&agent, &self.path).await });
        }
    }
}

/// Put back a guest whose last export was cut off, so it can be exported
/// again. Nothing to do for any other.
pub async fn put_back(agent: &AgentConfig, vmid: u32) -> Result<()> {
    for path in named(agent, SUFFIX).await {
        if read(&path).await?.is_some_and(|record| record.vmid == vmid) {
            clean_up_one(agent, &path).await.map_err(|error| {
                Error::Template(format!(
                    "VM {vmid} is still locked by an export that was cut off: {error}"
                ))
            })?;
        }
    }

    Ok(())
}

/// Put back the guests of all the exports a previous run never finished.
/// Spawned by `serve`, like the cleanup of its restores.
pub async fn clean_up(config: Arc<Config>, records: Vec<PathBuf>) {
    // One guest that has to wait doesn't hold up the others.
    let mut cleanups = JoinSet::new();
    for path in records {
        let config = Arc::clone(&config);
        cleanups.spawn(async move { keep_trying(&config.agent, &path).await });
    }
    while cleanups.join_next().await.is_some() {}
}

/// The records a previous run left.
pub async fn records(config: &Config) -> Vec<PathBuf> {
    if config.mode != Mode::Agent {
        return Vec::new();
    }

    named(&config.agent, SUFFIX).await
}

/// Without a limit, since another backup can take hours.
async fn keep_trying(agent: &AgentConfig, path: &Path) {
    let mut logged = None;
    while let Err(error) = clean_up_one(agent, path).await {
        let reason = error.to_string();
        if logged.as_ref() != Some(&reason) {
            tracing::warn!(
                path = %path.display(),
                reason,
                "could not put a guest back after an export that was cut off; trying again every minute"
            );
            logged = Some(reason);
        }
        tokio::time::sleep(RETRY_INTERVAL).await;
    }
}

async fn clean_up_one(agent: &AgentConfig, path: &Path) -> Result<()> {
    let _alone = CLEANING.lock().await;
    if let Some(record) = read(path).await? {
        restore_state(agent, &record).await?;
    }
    forget(path).await;

    Ok(())
}

/// `None` when it is gone, because the export it is for has been cleaned up
/// since, or can't be parsed.
async fn read(path: &Path) -> Result<Option<Record>> {
    let contents = match tokio::fs::read(path).await {
        Ok(contents) => contents,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let record = serde_json::from_slice(&contents);
    if record.is_err() {
        tracing::warn!(path = %path.display(), "ignoring a record of an export that can't be read");
    }

    Ok(record.ok())
}

async fn restore_state(agent: &AgentConfig, record: &Record) -> Result<()> {
    let Record { vmid, directory } = record;
    let id = vmid.to_string();

    // systemd ends it together with Anchor. Without systemd it can go on.
    end_leftover(directory).await;
    if lock(agent, *vmid).await?.as_deref() != Some("backup") {
        return Ok(());
    }

    // Held to the end, so that no backup starts in between.
    let other = other_backups(Path::new(&agent.vzdump_lock_path))?;
    match last_archive(agent, *vmid).await {
        Some(archive) if archive.parent() == Some(directory) => {}
        Some(archive) => {
            tracing::warn!(
                vmid,
                archive = %archive.display(),
                "this guest was backed up again after an export that was cut off, so its lock was kept"
            );
            return Ok(());
        }
        None if matches!(other, Others::Running) => {
            return Err(Error::Template(format!(
                "a backup is running on this node, and there is no telling yet whether VM {vmid} is locked by it"
            )));
        }
        None => {}
    }

    // As `vzdump` does it: a guest that somebody has started since goes on
    // running.
    let status = tool(&agent.qm_path, &["status", &id], QM_TIMEOUT).await?;
    let waiting = status.iter().any(|line| line.trim() == "status: prelaunch");
    if waiting {
        tool(
            &agent.qm_path,
            &["stop", &id, "--skiplock", "1"],
            QM_TIMEOUT,
        )
        .await?;
    }
    tool(&agent.qm_path, &["unlock", &id], QM_TIMEOUT).await?;
    tracing::warn!(
        vmid,
        stopped = waiting,
        "unlocked a guest whose export was cut off"
    );

    Ok(())
}

/// The lock in a guest's config. `None` as well for a guest that isn't on
/// this node.
async fn lock(agent: &AgentConfig, vmid: u32) -> Result<Option<String>> {
    let path = Path::new(&agent.qemu_config_dir).join(format!("{vmid}.conf"));
    match tokio::fs::read_to_string(path).await {
        Ok(config) => Ok(live_setting(&config, "lock").map(str::to_owned)),
        Err(error) if error.kind() == ErrorKind::NotFound => {
            // An error here is a cluster file system that isn't there yet,
            // which must not pass for a guest that is gone.
            vmid::taken(&agent.pve_dir).await?;
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

/// The archive in the log Proxmox keeps of a guest's last backup.
async fn last_archive(agent: &AgentConfig, vmid: u32) -> Option<PathBuf> {
    let log = Path::new(&agent.vzdump_log_dir).join(format!("qemu-{vmid}.log"));
    let log = tokio::fs::read_to_string(log).await.ok()?;

    log.lines().rev().find_map(archive_in).map(PathBuf::from)
}

/// The archive in a line such as `2026-12-24 10:00:01 INFO: creating vzdump
/// archive '/var/lib/vz/dump/vzdump-qemu-100-….vma.zst'`. For a backup server
/// it says `Proxmox Backup Server archive 'vm/100/…'`.
fn archive_in(line: &str) -> Option<&str> {
    let (_, rest) = line.split_once("INFO: creating ")?;
    let (_, archive) = rest.split_once(" archive '")?;

    archive.strip_suffix('\'')
}

enum Others {
    Running,
    /// None, and none starts while this file is open. There is no file when
    /// no `vzdump` has run since the node started.
    HeldOff {
        _lock: Option<File>,
    },
}

/// Whether a `vzdump` runs on this node, by the lock each one takes.
fn other_backups(lock: &Path) -> Result<Others> {
    let file = match File::open(lock) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => {
            return Ok(Others::HeldOff { _lock: None });
        }
        Err(error) => return Err(error.into()),
    };

    match file.try_lock() {
        Ok(()) => Ok(Others::HeldOff { _lock: Some(file) }),
        Err(TryLockError::WouldBlock) => Ok(Others::Running),
        Err(TryLockError::Error(error)) => Err(error.into()),
    }
}

/// End the `vzdump` that writes to `directory`, if there is one, and let it
/// clean up by itself.
async fn end_leftover(directory: &Path) {
    let mut left = writing_to(directory).await;
    if left.is_empty() {
        return;
    }
    tracing::warn!(directory = %directory.display(), "ending the vzdump of an export that was cut off");
    signal(&left, libc::SIGTERM);

    let started = Instant::now();
    while started.elapsed() < TERMINATE_GRACE {
        tokio::time::sleep(POLL).await;
        left = writing_to(directory).await;
        if left.is_empty() {
            return;
        }
    }
    signal(&left, libc::SIGKILL);
}

/// Every `vzdump` that was given `directory`.
async fn writing_to(directory: &Path) -> Vec<libc::pid_t> {
    let mut found = Vec::new();
    let Ok(mut processes) = tokio::fs::read_dir("/proc").await else {
        return found;
    };
    while let Ok(Some(process)) = processes.next_entry().await {
        let name = process.file_name();
        let Some(pid) = name.to_str().and_then(|name| name.parse().ok()) else {
            continue;
        };
        // Empty for one that has ended and wasn't waited for.
        let Ok(command) = tokio::fs::read(process.path().join("cmdline")).await else {
            continue;
        };
        let command = String::from_utf8_lossy(&command);
        let arguments = || command.split('\0').map(Path::new);
        if arguments().any(|argument| argument.ends_with("vzdump"))
            && arguments().any(|argument| argument == directory)
        {
            found.push(pid);
        }
    }

    found
}

fn signal(processes: &[libc::pid_t], signal: libc::c_int) {
    for pid in processes {
        // SAFETY: kill(2) has no memory-safety preconditions.
        unsafe { libc::kill(*pid, signal) };
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const LOCKED: &str = "name: customer\nlock: backup\nmemory: 2048\n";
    const UNLOCKED: &str = "name: customer\nmemory: 2048\n";

    /// A node with VM 300, exported to `exports/one`, and a stand-in `qm` that
    /// keeps the guest's state in a file.
    struct Node {
        dir: tempfile::TempDir,
        agent: AgentConfig,
    }

    impl Node {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            for name in ["qemu-server", "exports/one", "log", "tmp"] {
                std::fs::create_dir_all(dir.path().join(name)).unwrap();
            }
            let root = dir.path().display().to_string();
            let path = |name: &str| dir.path().join(name).display().to_string();
            let agent = AgentConfig {
                qm_path: path("qm"),
                pve_dir: root.clone(),
                qemu_config_dir: path("qemu-server"),
                template_temp_dir: path("tmp"),
                vzdump_log_dir: path("log"),
                vzdump_lock_path: path("vzdump.lock"),
                ..AgentConfig::default()
            };
            let node = Self { dir, agent };
            node.write(
                "qm",
                &format!(
                    "#!/bin/sh\ncd '{root}'\necho \"$*\" >> calls\ncase \"$1\" in\n\
                     status) echo \"status: $(cat state)\" ;;\n\
                     stop) echo stopped > state ;;\n\
                     unlock) sed -i /^lock:/d qemu-server/$2.conf ;;\n\
                     esac\n"
                ),
            );
            std::fs::set_permissions(&node.agent.qm_path, std::fs::Permissions::from_mode(0o755))
                .unwrap();
            node.write("qemu-server/300.conf", UNLOCKED);
            node.write("state", "stopped");
            node.write("vzdump.lock", "");

            node
        }

        fn write(&self, path: &str, contents: &str) {
            std::fs::write(self.dir.path().join(path), contents).unwrap();
        }

        fn read(&self, path: &str) -> String {
            std::fs::read_to_string(self.dir.path().join(path)).unwrap_or_default()
        }

        fn export(&self) -> PathBuf {
            self.dir.path().join("exports/one")
        }

        async fn record(&self) -> Option<Recorded> {
            Recorded::new(&self.agent, "job", 300, &self.export()).await
        }

        /// `vzdump` is killed while it reads the disks.
        async fn cut_off(&self) -> PathBuf {
            let recorded = self.record().await.unwrap();
            self.write("qemu-server/300.conf", LOCKED);
            self.write("state", "prelaunch");
            self.log(&format!(
                "creating vzdump archive '{}/vzdump-qemu-300.vma.zst'",
                self.export().display()
            ));

            recorded.path
        }

        fn log(&self, line: &str) {
            self.write(
                "log/qemu-300.log",
                &format!(
                    "2026-12-24 10:00:00 INFO: Starting Backup of VM 300 (qemu)\n\
                     2026-12-24 10:00:01 INFO: {line}\n\
                     2026-12-24 10:00:01 INFO: starting kvm to execute backup task\n"
                ),
            );
        }

        fn is_back(&self) -> bool {
            self.read("qemu-server/300.conf") == UNLOCKED && self.read("state").trim() == "stopped"
        }
    }

    #[tokio::test]
    async fn stops_and_unlocks_the_guest_of_an_export_that_was_cut_off() {
        let node = Node::new();
        let record = node.cut_off().await;
        let mut config = crate::panel::settings::testing::config(Mode::Agent);
        config.agent = node.agent.clone();

        let records = records(&config).await;
        assert_eq!(records, std::slice::from_ref(&record));
        clean_up(Arc::new(config), records).await;

        assert!(node.is_back());
        assert_eq!(
            node.read("calls"),
            "status 300\nstop 300 --skiplock 1\nunlock 300\n"
        );
        assert!(!record.exists());
    }

    /// The panel asks for the export again as soon as Anchor is back.
    #[tokio::test]
    async fn puts_only_the_guest_back_that_is_exported_again() {
        let node = Node::new();
        let record = node.cut_off().await;

        put_back(&node.agent, 301).await.unwrap();
        assert!(!node.is_back());

        put_back(&node.agent, 300).await.unwrap();
        assert!(node.is_back());
        assert!(!record.exists());
    }

    /// A power cut leaves no QEMU, and perhaps no log.
    #[tokio::test]
    async fn unlocks_a_guest_after_the_node_lost_power() {
        let node = Node::new();
        node.cut_off().await;
        node.write("state", "stopped");
        std::fs::remove_file(node.dir.path().join("log/qemu-300.log")).unwrap();
        std::fs::remove_file(node.dir.path().join("vzdump.lock")).unwrap();

        put_back(&node.agent, 300).await.unwrap();

        assert!(node.is_back());
        assert_eq!(node.read("calls"), "status 300\nunlock 300\n");
    }

    /// Start in Proxmox lets a guest in this state run.
    #[tokio::test]
    async fn keeps_a_guest_running_that_was_started_since() {
        let node = Node::new();
        node.cut_off().await;
        node.write("state", "running");

        put_back(&node.agent, 300).await.unwrap();

        assert_eq!(node.read("state"), "running");
        assert_eq!(node.read("qemu-server/300.conf"), UNLOCKED);
    }

    #[tokio::test]
    async fn keeps_a_lock_that_is_not_the_exports() {
        // Another backup, or another kind of lock, since.
        for (config, log) in [
            (LOCKED, "creating vzdump archive '/mnt/nas/dump/x.vma.zst'"),
            (
                LOCKED,
                "creating Proxmox Backup Server archive 'vm/300/2026-12-24T10:00:01Z'",
            ),
            ("name: customer\nlock: migrate\n", "status = stopped"),
            ("name: customer\n[snap]\nlock: backup\n", "status = stopped"),
        ] {
            let node = Node::new();
            let record = node.cut_off().await;
            node.write("qemu-server/300.conf", config);
            node.log(log);

            put_back(&node.agent, 300).await.unwrap();

            assert_eq!(node.read("qemu-server/300.conf"), config, "{log}");
            assert_eq!(node.read("calls"), "", "{log}");
            assert!(!record.exists(), "{log}");
        }

        // One from before the export, which vzdump refuses to work with.
        let node = Node::new();
        node.write("qemu-server/300.conf", LOCKED);
        assert!(node.record().await.is_none());
    }

    #[tokio::test]
    async fn waits_while_the_lock_may_be_a_running_backups() {
        let node = Node::new();
        let record = node.cut_off().await;
        let running = File::open(node.dir.path().join("vzdump.lock")).unwrap();
        running.lock().unwrap();

        // Its log names this export, so that backup is of another guest.
        put_back(&node.agent, 300).await.unwrap();
        assert!(node.is_back());

        node.cut_off().await;
        node.log("status = stopped");
        let error = put_back(&node.agent, 300).await.unwrap_err();
        assert!(error.to_string().contains("a backup is running"), "{error}");
        assert!(!node.is_back());
        assert!(record.exists());

        drop(running);
        put_back(&node.agent, 300).await.unwrap();
        assert!(node.is_back());
    }

    #[tokio::test]
    async fn changes_nothing_while_the_cluster_state_is_unknown() {
        let mut node = Node::new();
        let record = node.cut_off().await;
        let absent = node.dir.path().join("absent").display().to_string();
        node.agent.pve_dir = absent.clone();
        node.agent.qemu_config_dir = absent;

        assert!(put_back(&node.agent, 300).await.is_err());

        assert!(record.exists());
        assert_eq!(node.read("calls"), "");
    }

    /// Without systemd to end it together with Anchor.
    #[tokio::test]
    async fn lets_a_leftover_vzdump_clean_up() {
        let node = Node::new();
        node.cut_off().await;
        let root = node.dir.path().display();
        node.write(
            "vzdump",
            &format!(
                "trap \"sed -i /^lock:/d '{root}/qemu-server/300.conf'; \
                 echo stopped > '{root}/state'; exit 1\" TERM\n\
                 touch '{root}/ready'\nwhile :; do sleep 0.1; done\n"
            ),
        );
        let mut vzdump = tokio::process::Command::new("sh")
            .arg(node.dir.path().join("vzdump"))
            .arg("--dumpdir")
            .arg(node.export())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        while !node.dir.path().join("ready").exists() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        put_back(&node.agent, 300).await.unwrap();

        assert!(vzdump.try_wait().unwrap().is_some());
        assert!(node.is_back());
        assert_eq!(node.read("calls"), "");
    }

    #[tokio::test]
    async fn an_export_that_ended_leaves_no_record() {
        for well in [true, false] {
            let node = Node::new();
            let recorded = node.record().await.unwrap();
            let path = recorded.path.clone();
            assert!(path.exists());

            recorded.finish(&node.agent, well).await;

            assert!(!path.exists());
            assert_eq!(node.read("calls"), "");
        }
    }
}
