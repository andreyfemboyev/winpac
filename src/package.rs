use crate::{
    discovery::{self, Application},
    filesystem,
    migration::{self, FileEntry},
    output, pe, platform,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

const MAX_MANIFEST: u64 = 32 * 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Profile,
    Portable,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    path: String,
    sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    version: u32,
    app: String,
    kind: Kind,
    files: Vec<Record>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    environment: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    path_entries: Vec<String>,
}

pub struct Bundle {
    pub id: String,
    pub app: &'static Application,
    pub kind: Kind,
    pub entries: Vec<FileEntry>,
    manifest: Manifest,
    bytes: Vec<u8>,
    imports: BTreeSet<String>,
}

fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        filesystem::inspect(path)?.is_some_and(|metadata| metadata.is_file()),
        "missing regular file: {}",
        path.display()
    );
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "file exceeds size limit: {}",
        path.display()
    );
    Ok(bytes)
}

fn valid_digest(digest: &str) -> bool {
    digest.len() == 64
        && digest
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_environment(environment: &BTreeMap<String, String>) -> Result<()> {
    ensure!(environment.len() <= 256, "too many environment variables");
    let mut names = BTreeSet::new();
    for (name, value) in environment {
        ensure!(
            names.insert(name.to_ascii_uppercase()),
            "duplicate environment variable {name:?}"
        );
        ensure!(
            value.len() <= 32767,
            "environment value is too long: {name}"
        );
    }
    platform::activation(&[], environment)?;
    Ok(())
}

pub fn read_environment(path: &Path) -> Result<BTreeMap<String, String>> {
    let environment = serde_json::from_slice(&read_limited(path, 1024 * 1024)?)?;
    validate_environment(&environment)?;
    Ok(environment)
}

fn validate_path_entries(entries: &[String]) -> Result<()> {
    ensure!(entries.len() <= 256, "too many PATH entries");
    for entry in entries {
        ensure!(!entry.contains(';'), "invalid PATH entry {entry:?}");
        filesystem::relative(entry)?;
    }
    Ok(())
}

fn profile_path(app: &Application, path: &str) -> bool {
    app.config.contains(&path)
        || app.config_trees.iter().any(|base| {
            path.strip_prefix(base)
                .is_some_and(|suffix| suffix.starts_with('/'))
        })
}

fn check_entries(app: &Application, kind: Kind, entries: &[FileEntry]) -> Result<()> {
    ensure!(!entries.is_empty(), "empty bundle");
    let mut paths = BTreeSet::new();
    for entry in entries {
        ensure!(
            paths.insert(entry.relative.to_uppercase()),
            "duplicate Windows path: {}",
            entry.relative
        );
        ensure!(
            valid_digest(&entry.sha256),
            "invalid SHA-256 for {}",
            entry.relative
        );
        if kind == Kind::Profile {
            ensure!(
                profile_path(app, &entry.relative),
                "path not allowed in {} profile bundle: {}",
                app.id,
                entry.relative
            );
        }
    }
    let mut directories = BTreeMap::new();
    for entry in entries {
        for parent in filesystem::relative(&entry.relative)?
            .ancestors()
            .skip(1)
            .filter(|path| !path.as_os_str().is_empty())
        {
            let name = filesystem::portable(parent)?;
            let key = name.to_uppercase();
            ensure!(
                !paths.contains(&key),
                "file would also be a directory: {name}"
            );
            let previous = directories.entry(key).or_insert_with(|| name.clone());
            ensure!(
                previous == &name,
                "inconsistent directory spelling: {previous} and {name}"
            );
        }
    }
    Ok(())
}

fn check_portable(app: &Application, entries: &[FileEntry]) -> Result<BTreeSet<String>> {
    let entry = app
        .portable_entry
        .context("application has no supported portable package")?;
    let required: &[&str] = match app.id {
        "vscode" => &["resources/app/package.json", "icudtl.dat"],
        "git" => &["mingw64/bin/git.exe", "usr/bin/bash.exe"],
        "python" => &["python3.dll"],
        "powershell" => &["pwsh.dll", "hostfxr.dll", "pwsh.runtimeconfig.json"],
        "neovim" => &["share/nvim/runtime/filetype.lua"],
        _ => &[],
    };
    for file in std::iter::once(&entry).chain(required) {
        ensure!(
            entries.iter().any(|item| item.relative == *file),
            "package is missing required file {file}"
        );
    }
    let names = entries
        .iter()
        .filter_map(|entry| entry.relative.rsplit('/').next())
        .map(str::to_ascii_lowercase)
        .collect::<BTreeSet<_>>();
    let mut external = BTreeSet::new();
    for item in entries {
        let lower = item.relative.to_ascii_lowercase();
        if [".exe", ".dll", ".node", ".pyd"]
            .iter()
            .any(|extension| lower.ends_with(extension))
        {
            let imports = pe::imports(&item.source)
                .with_context(|| format!("incompatible binary {}", item.relative))?;
            external.extend(imports.into_iter().filter(|name| !names.contains(name)));
        }
    }
    Ok(external)
}

impl Bundle {
    pub fn load(directory: &Path) -> Result<Self> {
        filesystem::directory(directory)?;
        let bytes = read_limited(&directory.join("manifest.json"), MAX_MANIFEST)?;
        let id = format!("{:x}", Sha256::digest(&bytes));
        let manifest: Manifest =
            serde_json::from_slice(&bytes).context("invalid bundle manifest")?;
        ensure!(manifest.version == 1, "unsupported bundle manifest version");
        let app = discovery::application(&manifest.app)?;
        validate_environment(&manifest.environment)?;
        validate_path_entries(&manifest.path_entries)?;
        let entries = manifest
            .files
            .iter()
            .map(|record| {
                Ok(FileEntry {
                    relative: record.path.clone(),
                    source: directory
                        .join("files")
                        .join(filesystem::relative(&record.path)?),
                    sha256: record.sha256.clone(),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        check_entries(app, manifest.kind, &entries)?;
        for entry in &entries {
            ensure!(
                filesystem::fingerprint(&entry.source)?.as_deref() == Some(&entry.sha256),
                "missing file or SHA-256 mismatch: {}",
                entry.relative
            );
        }
        let imports = if manifest.kind == Kind::Portable {
            check_portable(app, &entries)?
        } else {
            BTreeSet::new()
        };
        Ok(Self {
            id,
            app,
            kind: manifest.kind,
            entries,
            manifest,
            bytes,
            imports,
        })
    }

    pub fn check_runtime(&self) -> Result<()> {
        platform::check_runtime(&self.imports)
    }

    pub fn cache(&self, cache: &Path) -> Result<()> {
        filesystem::create_directories(cache)?;
        let path = cache.join(&self.id);
        if filesystem::inspect(&path)?.is_some() {
            ensure!(
                Self::load(&path)?.id == self.id,
                "cached manifest does not match cache ID"
            );
            return Ok(());
        }
        let staging = tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(cache)?;
        write_bundle(staging.path(), &self.entries, &self.bytes)?;
        ensure!(
            filesystem::inspect(&path)?.is_none(),
            "cache destination already exists"
        );
        fs::rename(staging.path(), &path)?;
        filesystem::sync_parent(&path)?;
        Ok(())
    }

    pub fn activation(&self, target: &Path) -> Result<String> {
        let mut entries = self
            .manifest
            .path_entries
            .iter()
            .map(|entry| filesystem::relative(entry).map(|path| target.join(path)))
            .collect::<Result<Vec<_>>>()?;
        if self.kind == Kind::Portable {
            entries.push(executable_directory(self.app, target)?);
        }
        ensure!(
            entries.is_empty() || cfg!(windows),
            "PATH activation requires a native Windows target"
        );
        let entries = entries
            .iter()
            .map(|path| {
                path.to_str()
                    .context("non-Unicode PATH entry")
                    .map(str::to_owned)
            })
            .collect::<Result<Vec<_>>>()?;
        platform::activation(&entries, &self.manifest.environment)
    }
}

pub fn executable_directory(app: &Application, target: &Path) -> Result<std::path::PathBuf> {
    let entry = app.portable_entry.context("missing portable entry point")?;
    let relative = filesystem::relative(entry)?;
    Ok(target
        .join(relative)
        .parent()
        .context("missing portable binary parent")?
        .to_path_buf())
}

pub fn export(
    app: &Application,
    kind: Kind,
    source: &Path,
    destination: &Path,
    environment: BTreeMap<String, String>,
    path_entries: Vec<String>,
) -> Result<String> {
    let entries = match kind {
        Kind::Profile => migration::profile(app, source)?,
        Kind::Portable => {
            ensure!(
                app.portable_entry.is_some(),
                "application has no supported portable package"
            );
            ensure!(
                filesystem::inspect(&source.join("Windows").join("System32"))?.is_none()
                    && filesystem::inspect(&source.join("System32").join("ntdll.dll"))?.is_none(),
                "choose a standalone application directory inside the source volume"
            );
            migration::collect_tree(source)?
        }
    };
    check_entries(app, kind, &entries)?;
    if kind == Kind::Portable {
        check_portable(app, &entries)?;
    }
    validate_environment(&environment)?;
    validate_path_entries(&path_entries)?;
    let manifest = Manifest {
        version: 1,
        app: app.id.to_owned(),
        kind,
        files: entries
            .iter()
            .map(|entry| Record {
                path: entry.relative.clone(),
                sha256: entry.sha256.clone(),
            })
            .collect(),
        environment,
        path_entries,
    };
    let bytes = serde_json::to_vec_pretty(&manifest)?;
    ensure!(
        bytes.len() as u64 <= MAX_MANIFEST,
        "bundle manifest exceeds size limit"
    );
    ensure!(
        filesystem::inspect(destination)?.is_none(),
        "bundle destination already exists"
    );
    filesystem::create_directories(
        destination
            .parent()
            .context("bundle directory needs a parent")?,
    )?;
    filesystem::create_private_directory(destination)?;
    write_bundle(destination, &entries, &bytes)
        .context("bundle export failed; discard the incomplete destination before retrying")?;
    Ok(format!("{:x}", Sha256::digest(&bytes)))
}

fn write_bundle(directory: &Path, entries: &[FileEntry], bytes: &[u8]) -> Result<()> {
    let sizes = entries
        .iter()
        .map(|entry| {
            Ok(filesystem::inspect(&entry.source)?
                .context("bundle source disappeared")?
                .len())
        })
        .collect::<Result<Vec<_>>>()?;
    let mut progress = output::Progress::new(entries.len(), sizes.iter().sum());
    for (index, (entry, bytes)) in entries.iter().zip(sizes).enumerate() {
        let target = directory
            .join("files")
            .join(filesystem::relative(&entry.relative)?);
        filesystem::create_directories(target.parent().context("bundle path needs a parent")?)?;
        progress.next(index, &entry.relative);
        filesystem::copy_new(&entry.source, &target, &entry.sha256)?;
        progress.transferred(bytes);
        output::audit(
            1,
            format_args!("  verified {} sha256={}", entry.relative, entry.sha256),
        );
        output::audit(
            2,
            format_args!("  source: {:?}, destination: {:?}", entry.source, target),
        );
    }
    let staged = directory.join(".manifest.pending");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    let published = directory.join("manifest.json");
    fs::hard_link(&staged, &published)?;
    filesystem::sync_parent(&published)?;
    filesystem::remove_file(&staged)?;
    output::error(format_args!(
        "Bundle transfer complete: {}",
        progress.statistics()
    ));
    Ok(())
}

pub fn list_cache(cache: &Path) -> Result<Vec<Bundle>> {
    let mut bundles = Vec::new();
    if filesystem::inspect(cache)?.is_none() {
        return Ok(bundles);
    }
    filesystem::directory(cache)?;
    let mut paths = fs::read_dir(cache)?.collect::<std::io::Result<Vec<_>>>()?;
    paths.sort_by_key(|item| item.file_name());
    for path in paths {
        let name = path.file_name();
        if let Some(id) = name.to_str().filter(|name| valid_digest(name)) {
            let bundle = Bundle::load(&path.path())?;
            ensure!(
                bundle.id == id,
                "cached manifest does not match cache ID: {id}"
            );
            bundles.push(bundle);
        }
    }
    Ok(bundles)
}

pub fn cached(cache: &Path, id: &str) -> Result<Bundle> {
    ensure!(valid_digest(id), "invalid cache ID");
    let bundle = Bundle::load(&cache.join(id))?;
    ensure!(bundle.id == id, "cached manifest does not match cache ID");
    Ok(bundle)
}
