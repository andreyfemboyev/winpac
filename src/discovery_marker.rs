//! Read-only evidence for discovery. These paths never authorize file operations.
use crate::filesystem;
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
};

const MAX_LINK_HOPS: usize = 32;

pub fn exists(candidate: &Path) -> Result<bool> {
    let directory = candidate.parent().context("missing marker directory")?;
    let Some(_directory_guard) = pin_directories(directory)? else {
        return Ok(false);
    };
    let mut relative = PathBuf::from(candidate.file_name().context("missing marker filename")?);
    let mut visited = BTreeSet::new();
    loop {
        let path = directory.join(&relative);
        let parent = path.parent().context("missing link target directory")?;
        let Some(_target_guard) = pin_directories(parent)? else {
            bail!("dangling symbolic link: {}", path.display());
        };
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == ErrorKind::NotFound && visited.is_empty() => {
                return Ok(false);
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {
                bail!("dangling symbolic link: {}", path.display());
            }
            Err(error) => return Err(error).with_context(|| format!("inspect {}", path.display())),
        };
        if !filesystem::is_link(&metadata) {
            ensure!(
                metadata.is_file(),
                "expected executable file: {}",
                path.display()
            );
            return Ok(true);
        }

        #[cfg(windows)]
        let file_link = {
            use std::os::windows::fs::FileTypeExt;
            metadata.file_type().is_symlink_file()
        };
        #[cfg(not(windows))]
        let file_link = metadata.file_type().is_symlink();
        ensure!(file_link, "unsupported reparse point: {}", path.display());

        let key = filesystem::portable(&relative)?;
        #[cfg(windows)]
        let key = key.to_uppercase();
        ensure!(
            visited.insert(key),
            "circular symbolic link: {}",
            path.display()
        );
        ensure!(
            visited.len() <= MAX_LINK_HOPS,
            "too many symbolic link hops"
        );

        // read_link reads the link itself. Each hop is validated before its target
        // is queried, and no caller receives a resolved path to reopen later.
        let target =
            fs::read_link(&path).with_context(|| format!("read link {}", path.display()))?;
        relative = within_directory(&relative, &target)?;
    }
}

fn within_directory(link: &Path, target: &Path) -> Result<PathBuf> {
    let mut relative = link
        .parent()
        .context("missing relative link parent")?
        .to_owned();
    let mut descended = false;
    for component in target.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => {
                descended = true;
                relative.push(filesystem::relative(
                    name.to_str().context("non-Unicode link target")?,
                )?);
            }
            Component::ParentDir => {
                // Refuse to collapse a name we have not inspected, such as
                // junction/../file, where a reparse point could alter the meaning.
                ensure!(
                    !descended,
                    "symbolic link contains unsafe parent traversal: {}",
                    target.display()
                );
                ensure!(
                    relative.pop(),
                    "symbolic link escapes the authorized directory: {}",
                    target.display()
                );
            }
            Component::Prefix(_) | Component::RootDir => {
                bail!(
                    "symbolic link escapes relative resolution: {}",
                    target.display()
                );
            }
        }
    }
    ensure!(
        !relative.as_os_str().is_empty(),
        "symbolic link target is the authorized directory"
    );
    Ok(relative)
}

#[cfg(windows)]
fn pin_directories(path: &Path) -> Result<Option<Vec<fs::File>>> {
    use std::os::windows::fs::OpenOptionsExt;

    const FILE_LIST_DIRECTORY: u32 = 0x0001;
    const FILE_READ_ATTRIBUTES: u32 = 0x0080;
    const FILE_SHARE_READ: u32 = 0x0001;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

    // Open from the drive root down, never following the final component of
    // each open. Keep the handles alive to exclude ordinary write/delete opens
    // and prevent a directory rename from redirecting subsequent path lookups.
    let mut guards = Vec::new();
    for ancestor in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if matches!(
            ancestor.components().next_back(),
            Some(Component::Prefix(_))
        ) {
            continue;
        }
        let guard = match fs::OpenOptions::new()
            .access_mode(FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
            .open(ancestor)
        {
            Ok(file) => file,
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => {
                return Err(error).with_context(|| format!("open {}", ancestor.display()));
            }
        };
        let metadata = guard.metadata()?;
        ensure!(
            !filesystem::is_link(&metadata),
            "unsafe directory reparse point: {}",
            ancestor.display()
        );
        ensure!(
            metadata.is_dir(),
            "expected directory: {}",
            ancestor.display()
        );
        guards.push(guard);
    }
    Ok(Some(guards))
}

#[cfg(not(windows))]
fn pin_directories(path: &Path) -> Result<Option<()>> {
    let Some(metadata) = filesystem::inspect(path)? else {
        return Ok(None);
    };
    ensure!(metadata.is_dir(), "expected directory: {}", path.display());
    Ok(Some(()))
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[test]
    fn pinned_windows_directory_cannot_be_renamed_during_discovery() {
        let scratch = tempfile::tempdir().unwrap();
        let marker_dir = scratch.path().join("bin");
        let replacement = scratch.path().join("moved");
        fs::create_dir(&marker_dir).unwrap();
        let guards = pin_directories(&marker_dir).unwrap().unwrap();
        assert!(fs::rename(&marker_dir, &replacement).is_err());
        drop(guards);
        fs::rename(&marker_dir, &replacement).unwrap();
    }
}
