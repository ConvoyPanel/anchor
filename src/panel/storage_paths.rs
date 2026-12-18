//! The directory storages `vzdump` and `qmrestore` write to, which Anchor's
//! unit has to name for them to be writable.
//!
//! `anchor.service` runs with `ProtectSystem=strict`, so the whole filesystem
//! is read-only to Anchor and to the Proxmox tools it runs, except the paths
//! the unit lists. `/var/lib/vz` and `/mnt/pve` cover Proxmox's own layout. A
//! directory storage an admin put anywhere else, such as `/srv/vz` or a second
//! disk at `/data`, made every export from it and every restore onto it fail
//! as a read-only filesystem. Enrollment writes a drop-in naming each one.

use std::path::{Path, PathBuf};

/// What the unit already makes writable, so no drop-in line is needed under it.
const COVERED: [&str; 2] = ["/var/lib/vz", "/mnt/pve"];

/// The drop-in's file name in `anchor.service.d`.
pub const DROPIN: &str = "50-storage-paths.conf";

/// The `path` of every storage in `storage.cfg` outside [`COVERED`], in the
/// order they appear and without repeats. A path with whitespace is skipped:
/// `ReadWritePaths=` splits on it.
pub fn parse(storage_cfg: &str) -> Vec<String> {
    let mut paths: Vec<String> = Vec::new();

    for line in storage_cfg.lines() {
        // Properties are indented under their storage's `type: id` line.
        if !line.starts_with(char::is_whitespace) {
            continue;
        }
        let Some(path) = line.trim().strip_prefix("path ") else {
            continue;
        };
        let path = path.trim().trim_end_matches('/');

        if !path.starts_with('/') || path.contains(char::is_whitespace) {
            continue;
        }
        if COVERED
            .iter()
            .any(|covered| path == *covered || path.starts_with(&format!("{covered}/")))
        {
            continue;
        }
        if !paths.iter().any(|seen| seen == path) {
            paths.push(path.to_owned());
        }
    }

    paths
}

/// The drop-in for `paths`, or none when there are none.
pub fn dropin(paths: &[String]) -> Option<String> {
    if paths.is_empty() {
        return None;
    }

    // `-`: a storage whose disk isn't mounted must not stop Anchor starting.
    let listed: Vec<String> = paths.iter().map(|path| format!("-{path}")).collect();

    Some(format!(
        "# Written by `anchor enroll` from /etc/pve/storage.cfg: the directory storages\n\
         # outside /var/lib/vz and /mnt/pve, which vzdump and qmrestore write to.\n\
         # Run `anchor enroll` again after adding one, or add it here.\n\
         [Service]\n\
         ReadWritePaths={}\n",
        listed.join(" ")
    ))
}

/// Writes or removes the drop-in in `dir` to match `storage.cfg` under
/// `pve_dir`. Returns whether the file changed.
pub async fn sync(dir: &Path, pve_dir: &Path) -> std::io::Result<bool> {
    let storage_cfg = tokio::fs::read_to_string(pve_dir.join("storage.cfg"))
        .await
        .unwrap_or_default();
    let path: PathBuf = dir.join(DROPIN);
    let current = tokio::fs::read_to_string(&path).await.ok();

    match dropin(&parse(&storage_cfg)) {
        Some(contents) if current.as_deref() != Some(contents.as_str()) => {
            tokio::fs::create_dir_all(dir).await?;
            tokio::fs::write(&path, contents).await?;
            Ok(true)
        }
        None if current.is_some() => {
            tokio::fs::remove_file(&path).await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STORAGE_CFG: &str = "dir: local
\tpath /var/lib/vz
\tcontent iso,vztmpl,backup

lvmthin: local-lvm
\tthinpool data
\tvgname pve
\tcontent rootdir,images

dir: data
\tpath /data/vz/
\tcontent images,backup

nfs: nas
\texport /tank
\tpath /mnt/pve/nas
\tserver 10.0.0.5

dir: again
\tpath /data/vz
\tcontent images

dir: spaced
\tpath /srv/my disk
";

    #[test]
    fn lists_only_storages_outside_proxmoxs_own_paths() {
        assert_eq!(parse(STORAGE_CFG), vec!["/data/vz".to_owned()]);
    }

    #[test]
    fn a_node_with_the_default_layout_needs_no_drop_in() {
        assert_eq!(dropin(&parse("dir: local\n\tpath /var/lib/vz\n")), None);
    }

    #[test]
    fn the_drop_in_lets_anchor_start_without_the_disk() {
        let dropin = dropin(&["/data/vz".into(), "/srv/vz".into()]).unwrap();

        assert!(dropin.contains("[Service]\nReadWritePaths=-/data/vz -/srv/vz\n"));
    }

    #[tokio::test]
    async fn writes_and_removes_the_drop_in() {
        let pve = tempfile::tempdir().unwrap();
        let units = tempfile::tempdir().unwrap();
        let dir = units.path().join("anchor.service.d");

        tokio::fs::write(pve.path().join("storage.cfg"), STORAGE_CFG)
            .await
            .unwrap();
        assert!(sync(&dir, pve.path()).await.unwrap());
        assert!(!sync(&dir, pve.path()).await.unwrap());
        assert!(dir.join(DROPIN).exists());

        tokio::fs::write(
            pve.path().join("storage.cfg"),
            "dir: local\n\tpath /var/lib/vz\n",
        )
        .await
        .unwrap();
        assert!(sync(&dir, pve.path()).await.unwrap());
        assert!(!dir.join(DROPIN).exists());
    }
}
