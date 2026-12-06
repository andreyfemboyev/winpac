use crate::{discovery::Application, filesystem};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

#[derive(Debug)]
pub struct FileEntry {
    pub relative: String,
    pub source: PathBuf,
    pub sha256: String,
}

pub fn collect(root: &Path, paths: &[&str]) -> Result<Vec<FileEntry>> {
    filesystem::directory(root)?;
    let mut entries = Vec::new();
    let mut seen = BTreeSet::new();
    for path in paths {
        let relative = filesystem::relative(path)?;
        if filesystem::inspect(&root.join(&relative))?.is_some() {
            collect_path(root, &relative, &mut entries, &mut seen)?;
        }
    }
    entries.sort_by(|first, second| first.relative.cmp(&second.relative));
    Ok(entries)
}

pub fn collect_tree(root: &Path) -> Result<Vec<FileEntry>> {
    filesystem::directory(root)?;
    let mut children = Vec::new();
    for entry in fs::read_dir(root)? {
        let name = entry?.file_name();
        if !filesystem::reserved(&name.to_string_lossy()) {
            children.push(filesystem::portable(Path::new(&name))?);
        }
    }
    collect(
        root,
        &children.iter().map(String::as_str).collect::<Vec<_>>(),
    )
}

fn collect_path(
    root: &Path,
    relative: &Path,
    entries: &mut Vec<FileEntry>,
    seen: &mut BTreeSet<String>,
) -> Result<()> {
    let path = root.join(relative);
    let metadata = filesystem::inspect(&path)?.context("source entry disappeared")?;
    let portable = filesystem::portable(relative)?;
    ensure!(
        seen.insert(portable.to_uppercase()),
        "case-insensitive path collision: {portable}"
    );
    if metadata.is_dir() {
        for child in fs::read_dir(&path)? {
            let name = child?.file_name();
            if !filesystem::reserved(&name.to_string_lossy()) {
                collect_path(root, &relative.join(name), entries, seen)?;
            }
        }
    } else if metadata.is_file() {
        let sha256 = filesystem::fingerprint(&path)?.context("source file disappeared")?;
        entries.push(FileEntry {
            relative: portable,
            source: path,
            sha256,
        });
    } else {
        bail!("unsupported file type: {}", path.display());
    }
    Ok(())
}

pub fn profile(app: &Application, root: &Path) -> Result<Vec<FileEntry>> {
    filesystem::directory(root)?;
    for (paths, directory) in [(app.config, false), (app.config_trees, true)] {
        for path in paths {
            let path = root.join(filesystem::relative(path)?);
            if let Some(metadata) = filesystem::inspect(&path)? {
                ensure!(
                    if directory {
                        metadata.is_dir()
                    } else {
                        metadata.is_file()
                    },
                    "unexpected file type for manifest path {}",
                    path.display()
                );
            }
        }
    }
    let paths = app
        .config
        .iter()
        .chain(app.config_trees)
        .copied()
        .collect::<Vec<_>>();
    let entries = collect(root, &paths)?;
    ensure!(
        !entries.is_empty(),
        "no {} profile files found in {}",
        app.name,
        root.display()
    );
    Ok(entries)
}
