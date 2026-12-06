use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, Metadata, OpenOptions},
    io::{self, BufReader},
    path::{Component, Path, PathBuf},
};

pub fn relative(value: &str) -> Result<PathBuf> {
    ensure!(!value.is_empty(), "empty relative path");
    let mut path = PathBuf::new();
    for part in value.split('/') {
        let stem = part.split('.').next().unwrap_or("").to_ascii_uppercase();
        let device = matches!(
            stem.trim_end(),
            "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
        ) || ["COM", "LPT"].iter().any(|prefix| {
            stem.trim_end().strip_prefix(prefix).is_some_and(|suffix| {
                matches!(
                    suffix,
                    "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                )
            })
        });
        ensure!(
            !part.is_empty()
                && !reserved(part)
                && !part.ends_with(['.', ' '])
                && !part.contains(['\\', ':', '<', '>', '"', '|', '?', '*', '~'])
                && !part.chars().any(char::is_control)
                && !device,
            "unsafe Windows path {value:?}"
        );
        path.push(part);
    }
    Ok(path)
}

pub fn portable(path: &Path) -> Result<String> {
    let parts = path
        .components()
        .map(|component| match component {
            Component::Normal(value) => value.to_str().context("non-Unicode path"),
            _ => bail!("expected a relative file path"),
        })
        .collect::<Result<Vec<_>>>()?;
    let value = parts.join("/");
    relative(&value)?;
    Ok(value)
}

pub fn absolute(path: &Path) -> Result<PathBuf> {
    ensure!(!path.as_os_str().is_empty(), "empty root");
    let path = std::path::absolute(path)?;
    ensure!(
        !path
            .components()
            .any(|component| matches!(component, Component::ParentDir)),
        "parent components are forbidden in roots: {}",
        path.display()
    );
    #[cfg(windows)]
    {
        use std::path::Prefix;
        ensure!(
            matches!(path.components().next(), Some(Component::Prefix(prefix))
                if matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_))),
            "a local Windows drive is required: {}",
            path.display()
        );
    }
    Ok(path)
}

pub fn is_link(metadata: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // FILE_ATTRIBUTE_REPARSE_POINT also identifies junctions.
        metadata.file_attributes() & 0x400 != 0
    }
    #[cfg(not(windows))]
    metadata.file_type().is_symlink()
}

pub fn inspect(path: &Path) -> Result<Option<Metadata>> {
    let mut missing = false;
    let mut result = None;
    for ancestor in path.ancestors().collect::<Vec<_>>().into_iter().rev() {
        if ancestor.as_os_str().is_empty()
            || matches!(
                ancestor.components().next_back(),
                Some(Component::Prefix(_))
            )
        {
            continue;
        }
        let metadata = match fs::symlink_metadata(ancestor) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                missing = true;
                continue;
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspect {}", ancestor.display()));
            }
        };
        ensure!(
            !missing && !is_link(&metadata),
            "unsafe link or changing path: {}",
            ancestor.display()
        );
        if ancestor == path {
            result = Some(metadata);
        } else {
            ensure!(
                metadata.is_dir(),
                "expected directory: {}",
                ancestor.display()
            );
        }
    }
    Ok(result)
}

pub fn directory(path: &Path) -> Result<()> {
    ensure!(
        inspect(path)?.is_some_and(|metadata| metadata.is_dir()),
        "expected directory: {}",
        path.display()
    );
    Ok(())
}

pub fn create_directories(path: &Path) -> Result<()> {
    match inspect(path)? {
        Some(metadata) => ensure!(metadata.is_dir(), "expected directory: {}", path.display()),
        None => {
            create_directories(path.parent().context("missing parent directory")?)?;
            match fs::create_dir(path) {
                Ok(()) => sync_parent(path)?,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => directory(path)?,
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

pub fn create_private_directory(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    sync_parent(path)
}

pub fn sync_parent(path: &Path) -> Result<()> {
    #[cfg(unix)]
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

// Resolve existing ancestors to collapse Windows aliases such as short names.
pub fn normalized(path: &Path) -> Result<PathBuf> {
    for ancestor in path.ancestors() {
        if inspect(ancestor)?.is_some() {
            let canonical = fs::canonicalize(ancestor)?;
            let result = canonical.join(path.strip_prefix(ancestor)?);
            #[cfg(windows)]
            return Ok(PathBuf::from(
                result.to_str().context("non-Unicode root")?.to_uppercase(),
            ));
            #[cfg(not(windows))]
            return Ok(result);
        }
    }
    bail!("no existing ancestor for {}", path.display())
}

pub fn disjoint(first: &Path, second: &Path) -> Result<()> {
    let first = normalized(first)?;
    let second = normalized(second)?;
    ensure!(
        !first.starts_with(&second) && !second.starts_with(&first),
        "overlapping roots: {} and {}",
        first.display(),
        second.display()
    );
    Ok(())
}

pub fn reserved(name: &str) -> bool {
    name.get(..8)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(".winpac-"))
}

pub fn fingerprint(path: &Path) -> Result<Option<String>> {
    let Some(metadata) = inspect(path)? else {
        return Ok(None);
    };
    ensure!(
        metadata.is_file(),
        "expected regular file: {}",
        path.display()
    );
    let mut reader = BufReader::new(File::open(path)?);
    let mut digest = Sha256::new();
    io::copy(&mut reader, &mut digest)?;
    Ok(Some(format!("{:x}", digest.finalize())))
}

pub fn copy_new(source: &Path, destination: &Path, digest: &str) -> Result<()> {
    ensure!(
        inspect(source)?.is_some_and(|metadata| metadata.is_file()),
        "missing regular file: {}",
        source.display()
    );
    inspect(destination)?;
    let mut input = File::open(source)?;
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let result = (|| {
        io::copy(&mut input, &mut output)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = input.metadata()?.permissions().mode();
            output.set_permissions(fs::Permissions::from_mode(mode & 0o777))?;
        }
        output.sync_all()?;
        ensure!(
            fingerprint(destination)?.as_deref() == Some(digest),
            "SHA-256 mismatch: {}",
            source.display()
        );
        sync_parent(destination)
    })();
    drop(output);
    if result.is_err() {
        let _ = fs::remove_file(destination);
    }
    result
}

pub fn remove_file(path: &Path) -> Result<()> {
    fs::remove_file(path)?;
    sync_parent(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_windows_aliases_and_traversal() {
        for path in [
            "../file",
            "a/../b",
            "/file",
            "C:/file",
            "a\\b",
            "a//b",
            "foo:stream",
            "dir/LPT¹.txt",
            "foo. ",
            "PROGRA~1/x",
        ] {
            assert!(relative(path).is_err(), "{path}");
        }
        assert!(relative("AppData/Roaming/Code/User/settings.json").is_ok());
    }
}
