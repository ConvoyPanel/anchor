//! How much room the folders for exports and downloads have.
//!
//! A migration writes the guest's whole archive into one of them on each node.
//! The panel compares the two with the guest's size before it stops the guest.

use std::{
    io,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use serde::Serialize;

use crate::config::AgentConfig;

#[derive(Debug, Serialize)]
pub struct Spaces {
    /// Where an export without a storage is written. `None` when this agent
    /// doesn't export.
    pub exports: Option<Space>,
    /// Where an install is downloaded to before it is restored.
    pub downloads: Space,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Space {
    pub path: String,
    /// Bytes free without the blocks the filesystem reserves for root.
    pub free: u64,
    pub total: u64,
}

pub async fn spaces(agent: &AgentConfig) -> io::Result<Spaces> {
    Ok(Spaces {
        exports: match agent.exports_enabled {
            true => Some(space(Path::new(&agent.export_dir)).await?),
            false => None,
        },
        downloads: space(Path::new(&agent.template_temp_dir)).await?,
    })
}

/// The room on the filesystem `dir` is on, or will be on: Anchor creates both
/// folders the first time it needs them.
pub async fn space(dir: &Path) -> io::Result<Space> {
    let path = dir.to_path_buf();
    let (free, total) = tokio::task::spawn_blocking(move || {
        let mut dir: PathBuf = path;
        loop {
            match statvfs(&dir) {
                Err(error) if error.kind() == io::ErrorKind::NotFound && dir.pop() => {}
                outcome => return outcome,
            }
        }
    })
    .await
    .map_err(io::Error::other)??;

    Ok(Space {
        path: dir.display().to_string(),
        free,
        total,
    })
}

/// The free and total bytes of the filesystem `path` is on.
fn statvfs(path: &Path) -> io::Result<(u64, u64)> {
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: `path` is NUL-terminated, and `stats` is only read after
    // statvfs(3) returned 0, which means it filled it in.
    let stats = unsafe {
        if libc::statvfs(path.as_ptr(), stats.as_mut_ptr()) != 0 {
            return Err(io::Error::last_os_error());
        }
        stats.assume_init()
    };

    Ok((
        stats.f_bavail.saturating_mul(stats.f_frsize),
        stats.f_blocks.saturating_mul(stats.f_frsize),
    ))
}

/// `bytes` as an admin reads them: `716 MiB`, `41.5 GiB`.
pub fn readable(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const GIB: u64 = 1024 * MIB;

    if bytes >= GIB {
        format!("{:.1} GiB", bytes as f64 / GIB as f64)
    } else {
        format!("{} MiB", bytes.div_ceil(MIB))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn measures_a_folder_that_does_not_exist_yet() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("dump/anchor-exports");

        let space = space(&missing).await.unwrap();

        assert_eq!(space.path, missing.display().to_string());
        assert!(space.total > 0);
        assert!(space.free <= space.total);
        assert!(!missing.exists());
    }

    #[test]
    fn writes_sizes_an_admin_can_compare() {
        assert_eq!(readable(716 * 1024 * 1024 - 1), "716 MiB");
        assert_eq!(readable(1024 * 1024 * 1024 * 83 / 2), "41.5 GiB");
    }
}
