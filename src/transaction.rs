use crate::{
    filesystem,
    migration::FileEntry,
    output,
    user_path::{self, Action, Registry, Request, Value},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

pub struct Change {
    relative: String,
    old: Option<String>,
    new: Option<String>,
    source: Option<PathBuf>,
    bytes: u64,
}

pub fn plan(
    target: &Path,
    entries: Vec<FileEntry>,
    overwrite: bool,
    dry_run: bool,
) -> Result<Vec<Change>> {
    let mut changes = Vec::new();
    for entry in entries {
        let path = target.join(filesystem::relative(&entry.relative)?);
        let old = filesystem::fingerprint(&path)?;
        if old.as_deref() == Some(&entry.sha256) {
            output::audit(
                1,
                format_args!("unchanged {} sha256={}", path.display(), entry.sha256),
            );
            continue;
        }
        let action = if old.is_none() {
            "create"
        } else if overwrite {
            "replace"
        } else {
            "conflict"
        };
        if dry_run {
            output::data(format_args!(
                "{action} {} sha256={}\n",
                path.display(),
                entry.sha256
            ));
        } else {
            ensure!(
                old.is_none() || overwrite,
                "{} exists; use --overwrite to authorize replacement",
                path.display()
            );
        }
        let bytes = filesystem::inspect(&entry.source)?
            .context("source disappeared")?
            .len();
        changes.push(Change {
            bytes,
            relative: entry.relative,
            old,
            new: Some(entry.sha256),
            source: Some(entry.source),
        });
    }
    Ok(changes)
}

pub fn preview_removal(target: &Path, changes: &[Change]) -> Vec<String> {
    changes
        .iter()
        .map(|change| format!("remove {}", target.join(&change.relative).display()))
        .collect()
}

pub struct Journal {
    db: Connection,
    _lock: File,
}

struct Step {
    number: i64,
    relative: String,
    old: Option<String>,
    new: Option<String>,
    phase: String,
}

struct PathStep {
    directory: String,
    action: &'static str,
    old: Option<Value>,
    new: Option<Value>,
}

struct Locations {
    destination: PathBuf,
    work: PathBuf,
    stage: PathBuf,
    backup: PathBuf,
    retired: PathBuf,
    discarded: PathBuf,
}

impl Locations {
    fn new(target: &Path, id: &str, step: &Step) -> Result<Self> {
        let destination = target.join(filesystem::relative(&step.relative)?);
        let parent = destination.parent().context("missing destination parent")?;
        let work = parent.join(format!(".winpac-{id}-{}", step.number));
        Ok(Self {
            destination,
            stage: work.join("stage"),
            backup: work.join("backup"),
            retired: work.join("retired"),
            discarded: work.join("discarded"),
            work,
        })
    }
}

impl Journal {
    pub fn open(state: &Path) -> Result<Self> {
        filesystem::create_directories(state)?;
        let lock = Self::lock(state, true)?;
        let db_path = Self::db_path(state)?;
        let db = Connection::open(db_path)?;
        db.execute_batch(
            "PRAGMA foreign_keys=ON;
             PRAGMA synchronous=FULL;
             CREATE TABLE IF NOT EXISTS operations (
                 id TEXT PRIMARY KEY, kind TEXT NOT NULL, target TEXT NOT NULL,
                 status TEXT NOT NULL, created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
             );
             CREATE TABLE IF NOT EXISTS steps (
                 operation TEXT NOT NULL REFERENCES operations(id), number INTEGER NOT NULL,
                 relative TEXT NOT NULL, old TEXT, new TEXT, phase TEXT NOT NULL DEFAULT 'pending',
                 PRIMARY KEY(operation, number)
             );
             CREATE TABLE IF NOT EXISTS path_steps (
                 operation TEXT PRIMARY KEY REFERENCES operations(id), directory TEXT NOT NULL,
                 directory_key TEXT NOT NULL, owner TEXT NOT NULL, action TEXT NOT NULL,
                 old TEXT NOT NULL, new TEXT NOT NULL, phase TEXT NOT NULL DEFAULT 'pending'
             );
             CREATE TABLE IF NOT EXISTS events (
                 number INTEGER PRIMARY KEY, operation TEXT NOT NULL REFERENCES operations(id),
                 created TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, message TEXT NOT NULL
             );",
        )?;
        Ok(Self { db, _lock: lock })
    }

    pub fn open_existing(state: &Path) -> Result<Option<Self>> {
        let path = Self::db_path(state)?;
        if filesystem::inspect(&path)?.is_none() {
            return Ok(None);
        }
        // Read-write SQLite access allows it to recover a hot rollback journal.
        Self::open(state).map(Some)
    }

    pub fn open_read_only(state: &Path) -> Result<Option<Self>> {
        let path = Self::db_path(state)?;
        if filesystem::inspect(&path)?.is_none() {
            return Ok(None);
        }
        let lock = Self::lock(state, false)?;
        let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        Ok(Some(Self { db, _lock: lock }))
    }

    fn lock(state: &Path, create: bool) -> Result<File> {
        let path = state.join("journal.lock");
        filesystem::inspect(&path)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(create)
            .truncate(false)
            .open(path)?;
        lock.try_lock()
            .context("another WINPAC operation is using this state directory")?;
        Ok(lock)
    }

    fn db_path(state: &Path) -> Result<PathBuf> {
        for name in [
            "journal.sqlite3",
            "journal.sqlite3-journal",
            "journal.sqlite3-wal",
            "journal.sqlite3-shm",
        ] {
            let path = state.join(name);
            if let Some(metadata) = filesystem::inspect(&path)? {
                ensure!(
                    metadata.is_file(),
                    "expected regular file: {}",
                    path.display()
                );
            }
        }
        Ok(state.join("journal.sqlite3"))
    }

    fn event(&self, id: &str, message: &str) -> Result<()> {
        self.db.execute(
            "INSERT INTO events(operation,message) VALUES (?1,?2)",
            params![id, message],
        )?;
        Ok(())
    }

    fn status(&self, id: &str, status: &str) -> Result<()> {
        self.db.execute(
            "UPDATE operations SET status=?2 WHERE id=?1",
            params![id, status],
        )?;
        Ok(())
    }

    fn phase(&self, id: &str, number: i64, phase: &str) -> Result<()> {
        self.db.execute(
            "UPDATE steps SET phase=?3 WHERE operation=?1 AND number=?2",
            params![id, number, phase],
        )?;
        Ok(())
    }

    fn steps(&self, id: &str) -> Result<Vec<Step>> {
        let mut query = self.db.prepare("SELECT number,relative,old,new,phase FROM steps WHERE operation=?1 ORDER BY number DESC")?;
        let steps = query
            .query_map([id], |row| {
                Ok(Step {
                    number: row.get(0)?,
                    relative: row.get(1)?,
                    old: row.get(2)?,
                    new: row.get(3)?,
                    phase: row.get(4)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(steps)
    }

    pub fn apply(
        &mut self,
        kind: &str,
        target: &Path,
        changes: Vec<Change>,
    ) -> Result<Option<String>> {
        self.apply_with_path(kind, target, changes, None)
    }

    pub fn apply_with_path(
        &mut self,
        kind: &str,
        target: &Path,
        changes: Vec<Change>,
        request: Option<Request>,
    ) -> Result<Option<String>> {
        let registry = request.as_ref().map(|_| Registry::open()).transpose()?;
        let owner = kind.split_once(':').map_or(kind, |(_, package)| package);
        let path_step = match (&registry, request) {
            (Some(registry), Some(request)) => self.plan_path(registry, owner, request)?,
            _ => None,
        };
        if changes.is_empty() && path_step.is_none() {
            return Ok(None);
        }
        let unfinished = self.interrupted()?;
        ensure!(
            unfinished.is_empty(),
            "recover unfinished operations first with rollback: {}",
            unfinished.join(", ")
        );
        let id: String = self
            .db
            .query_row("SELECT lower(hex(randomblob(16)))", [], |row| row.get(0))?;
        let target_text = target.to_str().context("target root must be Unicode")?;
        let sql = self.db.transaction()?;
        sql.execute(
            "INSERT INTO operations(id,kind,target,status) VALUES (?1,?2,?3,'running')",
            params![id, kind, target_text],
        )?;
        for (index, change) in changes.iter().enumerate() {
            sql.execute(
                "INSERT INTO steps(operation,number,relative,old,new) VALUES (?1,?2,?3,?4,?5)",
                params![id, index as i64, change.relative, change.old, change.new],
            )?;
        }
        if let Some(step) = &path_step {
            sql.execute(
                "INSERT INTO path_steps(operation,directory,directory_key,owner,action,old,new)
                 VALUES (?1,?2,?3,?4,?5,?6,?7)",
                params![
                    id,
                    step.directory,
                    user_path::key(&step.directory),
                    owner,
                    step.action,
                    serde_json::to_string(&step.old)?,
                    serde_json::to_string(&step.new)?
                ],
            )?;
        }
        sql.commit()?;
        let mut progress = output::Progress::new(
            changes.len(),
            changes.iter().map(|change| change.bytes).sum(),
        );
        let self_operation = is_self_operation(kind);
        let result: Result<()> = (|| {
            self.event(&id, "started")?;
            for (index, change) in changes.iter().enumerate() {
                progress.next(index, &change.relative);
                output::audit(
                    2,
                    format_args!(
                        "  source: {:?}, destination: {:?}",
                        change.source,
                        target.join(&change.relative)
                    ),
                );
                let step = Step {
                    number: index as i64,
                    relative: change.relative.clone(),
                    old: change.old.clone(),
                    new: change.new.clone(),
                    phase: String::new(),
                };
                self.apply_step(&id, target, &step, change.source.as_deref(), self_operation)?;
                progress.transferred(change.bytes);
                let audit = format!(
                    "applied {:?} source={:?} old_sha256={:?} new_sha256={:?}",
                    step.relative, change.source, step.old, step.new
                );
                output::audit(1, format_args!("  {audit}"));
                self.event(&id, &audit)?;
            }
            if let (Some(registry), Some(step)) = (&registry, &path_step) {
                self.path_phase(&id, "prepared")?;
                registry.replace(&step.old, &step.new)?;
                self.event(
                    &id,
                    &format!("user PATH {} {:?}", step.action, step.directory),
                )?;
            }
            let stats = progress.statistics();
            self.event(&id, &format!("finished applying changes: {stats}"))?;
            self.status(&id, "complete")?;
            output::error(format_args!("{kind} complete: {stats}, transaction {id}"));
            Ok(())
        })();
        if let Err(error) = result {
            let _ = self.event(&id, &format!("failed: {error:#}"));
            match self.rollback_with_registry(&id, registry.as_ref()) {
                Ok(()) => {
                    return Err(error)
                        .context(format!("operation {id} failed and was rolled back"));
                }
                Err(recovery) => {
                    return Err(error)
                        .context(format!("operation {id} needs recovery: {recovery:#}"));
                }
            }
        }
        Ok(Some(id))
    }

    fn apply_step(
        &self,
        id: &str,
        target: &Path,
        step: &Step,
        source: Option<&Path>,
        self_operation: bool,
    ) -> Result<()> {
        let paths = Locations::new(target, id, step)?;
        ensure!(
            filesystem::fingerprint(&paths.destination)? == step.old,
            "destination changed: {}",
            paths.destination.display()
        );
        filesystem::create_directories(
            paths
                .destination
                .parent()
                .context("missing destination parent")?,
        )?;
        // Reserve a new private workspace before recording permission to clean it up.
        // An interruption before that journal write can leave an empty directory.
        filesystem::create_private_directory(&paths.work)?;
        self.phase(id, step.number, "staging")?;
        if let Some(digest) = &step.new {
            filesystem::copy_new(
                source.context("missing operation source")?,
                &paths.stage,
                digest,
            )?;
        }
        if let Some(digest) = &step.old {
            #[cfg(windows)]
            ensure!(
                !filesystem::inspect(&paths.destination)?
                    .context("destination disappeared")?
                    .permissions()
                    .readonly(),
                "destination is read-only: {}",
                paths.destination.display()
            );
            fs::hard_link(&paths.destination, &paths.backup)?;
            filesystem::sync_parent(&paths.backup)?;
            ensure!(
                filesystem::fingerprint(&paths.backup)?.as_ref() == Some(digest),
                "destination changed during backup"
            );
        }
        self.phase(id, step.number, "prepared")?;
        if step.old.is_some() {
            ensure!(
                same_file::is_same_file(&paths.destination, &paths.backup)?
                    && filesystem::fingerprint(&paths.destination)? == step.old,
                "destination changed after backup"
            );
            if self_operation {
                user_path::retire(&paths.destination, &paths.retired)?;
            } else {
                filesystem::remove_file(&paths.destination)?;
            }
        }
        if step.new.is_some() {
            // Hard-link publication is atomic and refuses to replace an existing name.
            fs::hard_link(&paths.stage, &paths.destination)?;
            filesystem::sync_parent(&paths.destination)?;
            ensure!(
                filesystem::fingerprint(&paths.destination)? == step.new,
                "published file failed verification"
            );
        }
        Ok(())
    }

    pub fn rollback(&self, id: &str) -> Result<()> {
        self.rollback_with_registry(id, None)
    }

    fn rollback_with_registry(&self, id: &str, registry: Option<&Registry>) -> Result<()> {
        ensure!(
            id.len() == 32 && id.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "invalid transaction ID"
        );
        let (target, status, kind): (String, String, String) = self
            .db
            .query_row(
                "SELECT target,status,kind FROM operations WHERE id=?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?
            .context("unknown transaction ID")?;
        if status == "rolled_back" {
            return Ok(());
        }
        let target = filesystem::absolute(Path::new(&target))?;
        let steps = self.steps(id)?;
        self.require_rollback_order(id, &target, &steps)?;
        // Detect conflicts across the whole operation before undoing any file.
        for step in &steps {
            if step.phase == "prepared" {
                let paths = Locations::new(&target, id, step)?;
                rollback_state(&paths, step)?;
            }
        }
        let path = self.path_for_rollback(id)?;
        let local_registry = if path.is_some() && registry.is_none() {
            Some(Registry::open()?)
        } else {
            None
        };
        let registry = registry.or(local_registry.as_ref());
        if let (Some(registry), Some((old, new))) = (registry, &path) {
            let current = registry.read()?;
            ensure!(
                &current == old || &current == new,
                "rollback conflict: user PATH changed after transaction {id}"
            );
        }
        self.status(id, "rolling_back")?;
        self.event(id, "rollback started")?;
        if let (Some(registry), Some((old, new))) = (registry, &path) {
            if &registry.read()? != old {
                registry.replace(new, old)?;
            }
            self.path_phase(id, "undone")?;
            self.event(id, "restored previous user PATH")?;
        }
        let self_operation = is_self_operation(&kind);
        for step in &steps {
            if step.phase == "pending" {
                continue;
            }
            let paths = Locations::new(&target, id, step)?;
            if step.phase == "prepared" {
                let (published, original) = rollback_state(&paths, step)?;
                if published {
                    if self_operation {
                        user_path::retire(&paths.destination, &paths.discarded)?;
                    } else {
                        filesystem::remove_file(&paths.destination)?;
                    }
                }
                if step.old.is_some() && !original {
                    fs::hard_link(&paths.backup, &paths.destination)?;
                    filesystem::sync_parent(&paths.destination)?;
                }
            }
            self.phase(id, step.number, "undone")?;
            let mut retained = false;
            for file in [
                &paths.stage,
                &paths.backup,
                &paths.retired,
                &paths.discarded,
            ] {
                if let Some(metadata) = filesystem::inspect(file)? {
                    ensure!(
                        metadata.is_file(),
                        "unexpected transaction artifact: {}",
                        file.display()
                    );
                    if let Err(error) = filesystem::remove_file(file) {
                        if !self_operation {
                            return Err(error);
                        }
                        retained = true;
                        self.event(
                            id,
                            &format!("retained executable recovery file {:?}: {error:#}", file),
                        )?;
                    }
                }
            }
            if !retained && filesystem::inspect(&paths.work)?.is_some() {
                fs::remove_dir(&paths.work)?;
                filesystem::sync_parent(&paths.work)?;
            }
            self.event(id, &format!("undid {:?}", step.relative))?;
        }
        self.event(id, "rollback finished")?;
        self.status(id, "rolled_back")
    }

    fn path_phase(&self, id: &str, phase: &str) -> Result<()> {
        self.db.execute(
            "UPDATE path_steps SET phase=?2 WHERE operation=?1",
            params![id, phase],
        )?;
        Ok(())
    }

    fn plan_path(
        &self,
        registry: &Registry,
        owner: &str,
        request: Request,
    ) -> Result<Option<PathStep>> {
        let old = registry.read()?;
        let (directory, action, new) = match request.action {
            Action::Add => {
                let Some(new) = user_path::add(&old, &request.directory, user_path::expand) else {
                    return Ok(None);
                };
                (request.directory, "add", Some(new))
            }
            Action::Remove => {
                let claim: Option<(String, String, String)> = self.db.query_row(
                    "SELECT p.directory,p.action,p.old FROM path_steps p JOIN operations o ON o.id=p.operation
                     WHERE o.status='complete' AND p.phase='prepared' AND p.directory_key=?1 AND p.owner=?2
                     ORDER BY o.rowid DESC LIMIT 1",
                    params![user_path::key(&request.directory), owner], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                ).optional()?;
                let Some((directory, _, prior)) = claim.filter(|(_, action, _)| action == "add")
                else {
                    return Ok(None);
                };
                let Some(new) = user_path::remove(&old, &directory) else {
                    return Ok(None);
                };
                let before_registration: Option<Value> = serde_json::from_str(&prior)?;
                let clear = new.text.is_empty() && before_registration.is_none();
                (directory, "remove", (!clear).then_some(new))
            }
        };
        Ok(Some(PathStep {
            directory,
            action,
            old,
            new,
        }))
    }

    fn path_for_rollback(&self, id: &str) -> Result<Option<(Option<Value>, Option<Value>)>> {
        let snapshots: Option<(String, String)> = self
            .db
            .query_row(
                "SELECT old,new FROM path_steps WHERE operation=?1 AND phase='prepared'",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((old, new)) = snapshots else {
            return Ok(None);
        };
        let newer: Option<String> = self
            .db
            .query_row(
                "SELECT o.id FROM path_steps p JOIN operations o ON o.id=p.operation
             WHERE p.phase='prepared' AND o.status!='rolled_back'
               AND o.rowid > (SELECT rowid FROM operations WHERE id=?1)
             ORDER BY o.rowid DESC LIMIT 1",
                [id],
                |row| row.get(0),
            )
            .optional()?;
        ensure!(
            newer.is_none(),
            "roll back newer user PATH transaction {} first",
            newer.unwrap_or_default()
        );
        Ok(Some((
            serde_json::from_str(&old)?,
            serde_json::from_str(&new)?,
        )))
    }

    fn require_rollback_order(&self, id: &str, target: &Path, steps: &[Step]) -> Result<()> {
        let target = filesystem::normalized(target)?;
        let mut files = BTreeSet::new();
        let mut directories = BTreeSet::new();
        for step in steps {
            let relative = filesystem::relative(&step.relative)?;
            #[cfg(windows)]
            let relative = PathBuf::from(
                relative
                    .to_str()
                    .context("non-Unicode path")?
                    .to_uppercase(),
            );
            let file = target.join(relative);
            directories.extend(file.ancestors().skip(1).map(Path::to_path_buf));
            files.insert(file);
        }
        let mut query = self.db.prepare(
            "SELECT o.id, o.target, s.relative FROM operations o JOIN steps s ON s.operation=o.id
             WHERE o.status != 'rolled_back' AND o.rowid > (SELECT rowid FROM operations WHERE id=?1)",
        )?;
        let mut rows = query.query([id])?;
        let mut roots = std::collections::BTreeMap::new();
        while let Some(row) = rows.next()? {
            let target: String = row.get(1)?;
            let root = match roots.entry(target) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) => {
                    let root = filesystem::normalized(Path::new(entry.key()))?;
                    entry.insert(root)
                }
            };
            let relative: String = row.get(2)?;
            let relative = filesystem::relative(&relative)?;
            #[cfg(windows)]
            let relative = PathBuf::from(
                relative
                    .to_str()
                    .context("non-Unicode path")?
                    .to_uppercase(),
            );
            let path = root.join(relative);
            if directories.contains(&path)
                || path.ancestors().any(|ancestor| files.contains(ancestor))
            {
                let newer: String = row.get(0)?;
                anyhow::bail!(
                    "roll back newer transaction {newer} first; it overlaps {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    pub fn interrupted(&self) -> Result<Vec<String>> {
        let mut query = self.db.prepare(
            "SELECT id FROM operations WHERE status IN ('running','rolling_back') ORDER BY rowid",
        )?;
        Ok(query
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    pub fn log_lines(&self, id: Option<&str>) -> Result<Vec<String>> {
        let mut query = self.db.prepare(
            "SELECT o.id, o.kind, o.status, o.created, o.target, e.created, e.message
             FROM operations o LEFT JOIN events e ON e.operation=o.id
             WHERE (?1 IS NULL OR o.id=?1) ORDER BY o.rowid,e.number",
        )?;
        let mut previous = String::new();
        let mut lines = Vec::new();
        let mut rows = query.query([id])?;
        while let Some(row) = rows.next()? {
            let operation: String = row.get(0)?;
            if operation != previous {
                let (kind, status, time, target): (String, String, String, String) =
                    (row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?);
                lines.push(format!("{operation} {time} {status} {kind} {target:?}"));
                previous = operation;
            }
            if let Some(message) = row.get::<_, Option<String>>(6)? {
                lines.push(format!("  {} {message}", row.get::<_, String>(5)?));
            }
        }
        ensure!(id.is_none() || !lines.is_empty(), "unknown transaction ID");
        Ok(lines)
    }

    pub fn installed_id(&self, package: &str, target: &Path) -> Result<Option<String>> {
        let normalized = filesystem::normalized(target)?;
        let mut query = self.db.prepare(
            "SELECT id,kind,target FROM operations o WHERE kind IN (?1,?2)
             AND status='complete' AND EXISTS (SELECT 1 FROM steps s WHERE s.operation=o.id)
             ORDER BY rowid DESC",
        )?;
        let mut rows = query.query(params![
            format!("install:{package}"),
            format!("remove:{package}")
        ])?;
        let mut installation = None;
        while let Some(row) = rows.next()? {
            let recorded: String = row.get(2)?;
            if filesystem::normalized(Path::new(&recorded))? == normalized {
                installation = Some((row.get::<_, String>(0)?, row.get::<_, String>(1)?));
                break;
            }
        }
        Ok(installation
            .filter(|(_, kind)| kind.starts_with("install:"))
            .map(|(id, _)| id))
    }

    pub fn removal_plan(&self, package: &str, target: &Path) -> Result<Vec<Change>> {
        let id = self
            .installed_id(package, target)?
            .context("no active installation transaction for this package and target")?;
        let mut changes = Vec::new();
        for step in self.steps(&id)? {
            let paths = Locations::new(target, &id, &step)?;
            let path = paths.destination;
            ensure!(
                filesystem::fingerprint(&path)? == step.new
                    && filesystem::fingerprint(&paths.stage)? == step.new
                    && same_file::is_same_file(&path, &paths.stage)?,
                "installed file changed: {}",
                path.display()
            );
            changes.push(Change {
                relative: step.relative,
                old: step.new,
                new: None,
                source: None,
                bytes: 0,
            });
        }
        Ok(changes)
    }

    pub fn check(&self) -> Result<()> {
        let result: String = self
            .db
            .query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        ensure!(result == "ok", "SQLite integrity check: {result}");
        Ok(())
    }
}

fn is_self_operation(kind: &str) -> bool {
    matches!(kind, "install:winpac-self" | "remove:winpac-self")
}

fn rollback_state(paths: &Locations, step: &Step) -> Result<(bool, bool)> {
    let current = filesystem::fingerprint(&paths.destination)?;
    let backup = filesystem::fingerprint(&paths.backup)?;
    let stage = filesystem::fingerprint(&paths.stage)?;
    let original = current.is_some()
        && backup.is_some()
        && same_file::is_same_file(&paths.destination, &paths.backup)?;
    let published = current.is_some()
        && stage.is_some()
        && same_file::is_same_file(&paths.destination, &paths.stage)?;
    ensure!(
        original || (current.is_none() || (published && current == step.new)) && backup == step.old,
        "rollback conflict at {}; preserve or move the changed file before retrying",
        paths.destination.display(),
    );
    Ok((published && !original, original))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restores_backup_when_interrupted_between_unlink_and_publish() {
        let temp = tempfile::tempdir().unwrap();
        let target = temp.path().join("target");
        fs::create_dir(&target).unwrap();
        let journal = Journal::open(&temp.path().join("state")).unwrap();
        let id = "0123456789abcdef0123456789abcdef";
        let destination = target.join("settings");
        fs::write(&destination, "original").unwrap();
        let step = Step {
            number: 0,
            relative: "settings".into(),
            old: filesystem::fingerprint(&destination).unwrap(),
            new: Some("new-fingerprint".into()),
            phase: "prepared".into(),
        };
        let paths = Locations::new(&target, id, &step).unwrap();
        fs::create_dir(&paths.work).unwrap();
        fs::hard_link(&destination, &paths.backup).unwrap();
        fs::write(&paths.stage, "replacement").unwrap();
        journal.db.execute("INSERT INTO operations(id,kind,target,status) VALUES (?1,'migrate:git',?2,'running')",
            params![id, target.to_str().unwrap()]).unwrap();
        journal.db.execute("INSERT INTO steps(operation,number,relative,old,new,phase) VALUES (?1,0,?2,?3,?4,'prepared')",
            params![id, step.relative, step.old, step.new]).unwrap();
        fs::remove_file(&destination).unwrap();
        journal.rollback(id).unwrap();
        assert_eq!(fs::read_to_string(destination).unwrap(), "original");
        assert!(!paths.work.exists());
        assert!(journal.interrupted().unwrap().is_empty());
    }
}
