use anyhow::{Context, Result, ensure};
use clap::{ArgAction, Parser, Subcommand};
use std::path::{Path, PathBuf};
use winpac::filesystem::{absolute, disjoint};
use winpac::{
    discovery, filesystem, migration, output,
    package::{self, Bundle, Kind},
    platform,
    transaction::{self, Journal},
    user_path::{Action, Request},
};

macro_rules! line {
    ($($arg:tt)*) => { output::data(format_args!("{}\n", format_args!($($arg)*))) }
}

#[derive(Parser)]
#[command(
    version,
    about = "Offline Windows application migration and package management"
)]
struct Cli {
    #[arg(long, global = true)]
    state: Option<PathBuf>,
    /// Suppress all console output.
    #[arg(long, global = true, conflicts_with_all = ["quiet", "verbose"])]
    silent: bool,
    /// Show errors, final summaries, and requested command output.
    #[arg(long, global = true, conflicts_with = "verbose")]
    quiet: bool,
    /// Show per-file audit details. Use -vv for diagnostics.
    #[arg(short, long, global = true, action = ArgAction::Count)]
    verbose: u8,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Detect applications in a live Registry or mounted Windows installation.
    Scan {
        #[arg(long)]
        system: Option<PathBuf>,
        #[arg(long)]
        profile: Option<PathBuf>,
    },
    /// List supported application manifests.
    List {
        /// Verify and list local bundles.
        #[arg(long)]
        cached: bool,
    },
    /// Show what WINPAC knows about an application.
    Info { app: String },
    /// Copy supported application settings between profiles.
    Migrate {
        app: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        overwrite: bool,
    },
    /// Export supported settings or a standalone x86_64 Windows package.
    Export {
        app: String,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        bundle: PathBuf,
        #[arg(long)]
        portable: bool,
        /// JSON object containing explicitly selected environment variables.
        #[arg(long)]
        environment: Option<PathBuf>,
        /// Read this variable from the current process. May be repeated.
        #[arg(long = "env", value_name = "NAME")]
        environment_names: Vec<String>,
        /// Add a target-relative directory to the activation PATH. May be repeated.
        #[arg(long = "path-entry", value_name = "RELATIVE_DIRECTORY")]
        path_entries: Vec<String>,
    },
    /// Restore a profile bundle or add a verified bundle to the offline cache.
    Import {
        bundle: PathBuf,
        /// Require the SHA-256 ID printed by export.
        #[arg(long, value_name = "ID")]
        expect: Option<String>,
        #[arg(
            long,
            required_unless_present = "cache_only",
            conflicts_with = "cache_only"
        )]
        target: Option<PathBuf>,
        #[arg(long, conflicts_with = "target")]
        cache_only: bool,
        #[arg(long, conflicts_with_all = ["cache_only", "activation"])]
        dry_run: bool,
        #[arg(long, conflicts_with_all = ["cache_only", "activation"])]
        overwrite: bool,
        /// Print a PowerShell activation script for review.
        #[arg(long, conflicts_with = "cache_only")]
        activation: bool,
    },
    /// Deploy a verified portable bundle from the local cache.
    Install {
        id: String,
        #[arg(long)]
        target: PathBuf,
        #[arg(long, conflicts_with = "activation")]
        dry_run: bool,
        /// Print a PowerShell activation script for a cached bundle.
        #[arg(long)]
        activation: bool,
        /// Skip automatic Windows user PATH registration.
        #[arg(long, conflicts_with = "activation")]
        no_path: bool,
    },
    /// Install this executable for the current Windows user and register it in PATH.
    SelfInstall {
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove the managed WINPAC executable and its owned user PATH entry.
    SelfUninstall {
        #[arg(long)]
        dry_run: bool,
    },
    /// Remove files tracked by a portable installation transaction.
    Remove {
        app: String,
        #[arg(long)]
        target: PathBuf,
        #[arg(long)]
        dry_run: bool,
    },
    /// Restore files changed by a completed or interrupted operation.
    Rollback { id: String },
    /// Inspect local transaction history.
    Logs { id: Option<String> },
    /// Check WINPAC state and report interrupted transactions.
    Doctor,
}

pub fn run() -> std::process::ExitCode {
    let silent = std::env::args_os()
        .skip(1)
        .take_while(|arg| arg != "--")
        .any(|arg| arg == "--silent");
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if !silent {
                let _ = error.print();
            }
            return std::process::ExitCode::from(u8::try_from(error.exit_code()).unwrap_or(1));
        }
    };
    output::configure(output::Mode {
        silent: cli.silent,
        quiet: cli.quiet,
        verbosity: cli.verbose,
    });
    match execute(cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            output::error(format_args!("winpac: {error:#}"));
            std::process::ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> Result<()> {
    let state = absolute(&match cli.state {
        Some(state) => state,
        None => platform::state_directory()?,
    })?;
    let cache = state.join("cache");
    match cli.command {
        Command::Scan { system, profile } => {
            for (name, evidence) in discovery::scan(system.as_deref(), profile.as_deref())? {
                line!("{name}\t{evidence}");
            }
        }
        Command::List { cached: true } => {
            for bundle in package::list_cache(&cache)? {
                line!("{}\t{}", bundle.id, bundle.app.id);
            }
        }
        Command::List { cached: false } => {
            for app in discovery::APPLICATIONS {
                line!("{}\t{}", app.id, app.name);
            }
        }
        Command::Info { app } => {
            let app = discovery::application(&app)?;
            line!("{} ({})", app.name, app.id);
            for path in app.config.iter().chain(app.config_trees) {
                line!("  profile: {path}");
            }
            for path in app.markers {
                line!("  detection: {path}");
            }
            if let Some(entry) = app.portable_entry {
                line!("  portable entry point: {entry}");
            }
        }
        Command::Migrate {
            app,
            source,
            target,
            dry_run,
            overwrite,
        } => {
            let app = discovery::application(&app)?;
            let source = absolute(&source)?;
            let target = absolute(&target)?;
            disjoint(&source, &target)?;
            disjoint(&source, &state)?;
            prepare(&format!("migrate:{}", app.id), &source, &target);
            let entries = migration::profile(app, &source)?;
            deploy(
                &state,
                &target,
                &format!("migrate:{}", app.id),
                entries,
                overwrite,
                dry_run,
                None,
            )?;
        }
        Command::Export {
            app,
            source,
            bundle,
            portable,
            environment,
            environment_names,
            path_entries,
        } => {
            let app = discovery::application(&app)?;
            let source = absolute(&source)?;
            let destination = absolute(&bundle)?;
            disjoint(&source, &destination)?;
            prepare(&format!("export:{}", app.id), &source, &destination);
            let mut variables = environment
                .as_deref()
                .map(absolute)
                .transpose()?
                .as_deref()
                .map(package::read_environment)
                .transpose()?
                .unwrap_or_default();
            for name in environment_names {
                let value = std::env::var(&name)
                    .with_context(|| format!("read environment variable {name:?}"))?;
                ensure!(
                    variables.insert(name.clone(), value).is_none(),
                    "environment variable {name:?} specified twice"
                );
            }
            let kind = if portable {
                Kind::Portable
            } else {
                Kind::Profile
            };
            line!(
                "{}",
                package::export(app, kind, &source, &destination, variables, path_entries)?
            );
        }
        Command::Import {
            bundle,
            expect,
            target,
            cache_only,
            dry_run,
            overwrite,
            activation,
        } => {
            let root = absolute(&bundle)?;
            let bundle = Bundle::load(&root)?;
            if let Some(expected) = expect {
                ensure!(
                    bundle.id == expected,
                    "bundle ID mismatch: received {}",
                    bundle.id
                );
            }
            if cache_only {
                prepare("import cache", &root, &cache);
                disjoint(&root, &state)?;
                let _lock = Journal::open(&state)?;
                bundle.cache(&cache)?;
                line!("{}", bundle.id);
            } else {
                let target = absolute(&target.context("missing import target")?)?;
                if activation {
                    output::data(format_args!("{}", bundle.activation(&target)?));
                } else {
                    ensure!(
                        bundle.kind == Kind::Profile,
                        "portable bundles must be cached using import --cache-only and deployed with install"
                    );
                    disjoint(&root, &state)?;
                    disjoint(&root, &target)?;
                    prepare(&format!("import:{}", bundle.app.id), &root, &target);
                    deploy(
                        &state,
                        &target,
                        &format!("import:{}", bundle.app.id),
                        bundle.entries,
                        overwrite,
                        dry_run,
                        None,
                    )?;
                }
            }
        }
        Command::Install {
            id,
            target,
            dry_run,
            activation,
            no_path,
        } => {
            let bundle = package::cached(&cache, &id)?;
            let target = absolute(&target)?;
            ensure!(
                bundle.kind == Kind::Portable,
                "install requires a portable bundle"
            );
            if activation {
                output::data(format_args!("{}", bundle.activation(&target)?));
            } else {
                bundle.check_runtime()?;
                disjoint(&target, &state)?;
                prepare(
                    &format!("install:{}", bundle.app.id),
                    &cache.join(&id),
                    &target,
                );
                let path = if cfg!(windows) && !no_path {
                    Some(Request::new(
                        &package::executable_directory(bundle.app, &target)?,
                        Action::Add,
                    )?)
                } else {
                    None
                };
                deploy(
                    &state,
                    &target,
                    &format!("install:{}", bundle.app.id),
                    bundle.entries,
                    false,
                    dry_run,
                    path,
                )?;
            }
        }
        Command::SelfInstall { dry_run } => self_manage(&state, true, dry_run)?,
        Command::SelfUninstall { dry_run } => self_manage(&state, false, dry_run)?,
        Command::Remove {
            app,
            target,
            dry_run,
        } => {
            let app = discovery::application(&app)?;
            let target = absolute(&target)?;
            disjoint(&target, &state)?;
            let mut journal = if dry_run {
                Journal::open_read_only(&state)?.context("no transaction database")?
            } else {
                ensure!(
                    filesystem::inspect(&state.join("journal.sqlite3"))?.is_some(),
                    "no transaction database"
                );
                Journal::open(&state)?
            };
            let changes = journal.removal_plan(app.id, &target)?;
            let path = if cfg!(windows) {
                Some(Request::new(
                    &package::executable_directory(app, &target)?,
                    Action::Remove,
                )?)
            } else {
                None
            };
            prepare(&format!("remove:{}", app.id), &target, &target);
            if dry_run {
                preview_path(path.as_ref());
                for line in transaction::preview_removal(&target, &changes) {
                    line!("{line}");
                }
            } else {
                print_id(journal.apply_with_path(
                    &format!("remove:{}", app.id),
                    &target,
                    changes,
                    path,
                )?);
            }
        }
        Command::Rollback { id } => {
            output::status(format_args!("Preparing rollback {id}"));
            Journal::open_existing(&state)?
                .context("no transaction database")?
                .rollback(&id)?;
            output::error(format_args!("Rollback complete, transaction {id}"));
        }
        Command::Logs { id } => {
            if let Some(journal) = Journal::open_existing(&state)? {
                for line in journal.log_lines(id.as_deref())? {
                    line!("{line}");
                }
            } else {
                ensure!(id.is_none(), "unknown transaction ID");
                line!("No transactions recorded");
            }
        }
        Command::Doctor => {
            if let Some(journal) = Journal::open_existing(&state)? {
                journal.check()?;
                line!("SQLite integrity check passed");
                let interrupted = journal.interrupted()?;
                ensure!(
                    interrupted.is_empty(),
                    "interrupted transactions: {}; use winpac rollback <id>",
                    interrupted.join(", ")
                );
            }
            let bundles = package::list_cache(&cache)?;
            line!("Verified {} cached bundles", bundles.len());
            line!("No interrupted operations");
        }
    }
    Ok(())
}

fn deploy(
    state: &std::path::Path,
    target: &std::path::Path,
    operation: &str,
    entries: Vec<migration::FileEntry>,
    overwrite: bool,
    dry_run: bool,
    path: Option<Request>,
) -> Result<()> {
    for entry in &entries {
        disjoint(&target.join(filesystem::relative(&entry.relative)?), state)?;
    }
    let journal = if dry_run {
        None
    } else {
        Some(Journal::open(state)?)
    };
    if operation.starts_with("install:") && filesystem::inspect(target)?.is_some() {
        filesystem::directory(target)?;
        ensure!(
            std::fs::read_dir(target)?.next().is_none(),
            "install target must be an empty dedicated directory"
        );
    }
    let changes = transaction::plan(target, entries, overwrite, dry_run)?;
    if let Some(mut journal) = journal {
        if path.is_none() {
            print_id(journal.apply(operation, target, changes)?);
        } else {
            print_id(journal.apply_with_path(operation, target, changes, path)?);
        }
    } else {
        preview_path(path.as_ref());
    }
    Ok(())
}

fn print_id(id: Option<String>) {
    if let Some(id) = id {
        line!("{id}");
    } else {
        output::error(format_args!("No changes needed"));
    }
}

fn prepare(operation: &str, source: &Path, target: &Path) {
    output::status(format_args!(
        "Preparing {operation} | source: {} | destination: {}",
        source.display(),
        target.display()
    ));
}

fn preview_path(request: Option<&Request>) {
    if let Some(request) = request {
        let action = match request.action {
            Action::Add => "register if absent",
            Action::Remove => "remove if owned",
        };
        line!("user PATH: {action} {}", request.directory);
    }
}

fn self_manage(state: &Path, install: bool, dry_run: bool) -> Result<()> {
    ensure!(
        cfg!(windows),
        "self-install and self-uninstall require native Windows"
    );
    const OWNER: &str = "winpac-self";
    let local = std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA is missing")?;
    let target = absolute(&PathBuf::from(local).join("WINPAC").join("bin"))?;
    let executable = target.join("winpac.exe");
    disjoint(&executable, state)?;
    ensure!(
        !filesystem::normalized(state)?.starts_with(filesystem::normalized(&target)?),
        "state must be outside the installation bin directory"
    );

    let action = if install { Action::Add } else { Action::Remove };
    let path = Request::new(&target, action)?;
    let mut journal = if dry_run {
        Journal::open_read_only(state)?
    } else if install {
        Some(Journal::open(state)?)
    } else {
        Journal::open_existing(state)?
    };
    let active = journal
        .as_ref()
        .map(|journal| journal.installed_id(OWNER, &target))
        .transpose()?
        .flatten();
    let existing = filesystem::inspect(&executable)?.is_some();
    ensure!(
        !existing || active.is_some(),
        "unmanaged executable at {}; move it before running this command",
        executable.display()
    );

    let (kind, changes) = if install {
        let source = absolute(&std::env::current_exe()?)?;
        prepare("self-install", &source, &executable);
        if existing {
            // Validate ownership and contents before permitting a replacement.
            journal
                .as_ref()
                .context("missing installation journal")?
                .removal_plan(OWNER, &target)?;
        }
        let sha256 = filesystem::fingerprint(&source)?.context("running executable is missing")?;
        let entries = vec![migration::FileEntry {
            relative: "winpac.exe".to_owned(),
            source,
            sha256,
        }];
        (
            "install:winpac-self",
            transaction::plan(&target, entries, existing, dry_run)?,
        )
    } else {
        prepare("self-uninstall", &executable, &target);
        let changes = if existing {
            journal
                .as_ref()
                .context("missing installation journal")?
                .removal_plan(OWNER, &target)?
        } else {
            Vec::new()
        };
        if dry_run {
            for line in transaction::preview_removal(&target, &changes) {
                line!("{line}");
            }
        }
        ("remove:winpac-self", changes)
    };

    if dry_run {
        preview_path(Some(&path));
    } else if let Some(journal) = &mut journal {
        print_id(journal.apply_with_path(kind, &target, changes, Some(path))?);
    } else {
        print_id(None);
    }
    Ok(())
}
