use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use winpac::filesystem::{absolute, disjoint};
use winpac::{
    discovery, filesystem, migration,
    package::{self, Bundle, Kind},
    platform,
    transaction::{self, Journal},
};

#[derive(Parser)]
#[command(
    version,
    about = "Offline Windows application migration and package management"
)]
struct Cli {
    #[arg(long, global = true)]
    state: Option<PathBuf>,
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

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let state = absolute(&match cli.state {
        Some(state) => state,
        None => platform::state_directory()?,
    })?;
    let cache = state.join("cache");
    match cli.command {
        Command::Scan { system, profile } => {
            for (name, evidence) in discovery::scan(system.as_deref(), profile.as_deref())? {
                println!("{name}\t{evidence}");
            }
        }
        Command::List { cached: true } => {
            for bundle in package::list_cache(&cache)? {
                println!("{}\t{}", bundle.id, bundle.app.id);
            }
        }
        Command::List { cached: false } => {
            for app in discovery::APPLICATIONS {
                println!("{}\t{}", app.id, app.name);
            }
        }
        Command::Info { app } => {
            let app = discovery::application(&app)?;
            println!("{} ({})", app.name, app.id);
            for path in app.config.iter().chain(app.config_trees) {
                println!("  profile: {path}");
            }
            for path in app.markers {
                println!("  detection: {path}");
            }
            if let Some(entry) = app.portable_entry {
                println!("  portable entry point: {entry}");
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
            let entries = migration::profile(app, &source)?;
            deploy(
                &state,
                &target,
                &format!("migrate:{}", app.id),
                entries,
                overwrite,
                dry_run,
                false,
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
            println!(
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
                disjoint(&root, &state)?;
                let _lock = Journal::open(&state)?;
                bundle.cache(&cache)?;
                println!("{}", bundle.id);
            } else {
                let target = absolute(&target.context("missing import target")?)?;
                if activation {
                    print!("{}", bundle.activation(&target)?);
                } else {
                    ensure!(
                        bundle.kind == Kind::Profile,
                        "portable bundles must be cached using import --cache-only and deployed with install"
                    );
                    disjoint(&root, &state)?;
                    disjoint(&root, &target)?;
                    deploy(
                        &state,
                        &target,
                        &format!("import:{}", bundle.app.id),
                        bundle.entries,
                        overwrite,
                        dry_run,
                        false,
                    )?;
                }
            }
        }
        Command::Install {
            id,
            target,
            dry_run,
            activation,
        } => {
            let bundle = package::cached(&cache, &id)?;
            let target = absolute(&target)?;
            ensure!(
                bundle.kind == Kind::Portable,
                "install requires a portable bundle"
            );
            if activation {
                print!("{}", bundle.activation(&target)?);
            } else {
                bundle.check_runtime()?;
                disjoint(&target, &state)?;
                deploy(
                    &state,
                    &target,
                    &format!("install:{}", bundle.app.id),
                    bundle.entries,
                    false,
                    dry_run,
                    true,
                )?;
            }
        }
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
            if dry_run {
                for line in transaction::preview_removal(&target, &changes) {
                    println!("{line}");
                }
            } else {
                print_id(journal.apply(&format!("remove:{}", app.id), &target, changes)?);
            }
        }
        Command::Rollback { id } => Journal::open_existing(&state)?
            .context("no transaction database")?
            .rollback(&id)?,
        Command::Logs { id } => {
            if let Some(journal) = Journal::open_existing(&state)? {
                for line in journal.log_lines(id.as_deref())? {
                    println!("{line}");
                }
            } else {
                ensure!(id.is_none(), "unknown transaction ID");
                println!("No transactions recorded");
            }
        }
        Command::Doctor => {
            if let Some(journal) = Journal::open_existing(&state)? {
                journal.check()?;
                println!("SQLite integrity check passed");
                let interrupted = journal.interrupted()?;
                ensure!(
                    interrupted.is_empty(),
                    "interrupted transactions: {}; use winpac rollback <id>",
                    interrupted.join(", ")
                );
            }
            let bundles = package::list_cache(&cache)?;
            println!("Verified {} cached bundles", bundles.len());
            println!("No interrupted operations");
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
    require_empty: bool,
) -> Result<()> {
    for entry in &entries {
        disjoint(&target.join(filesystem::relative(&entry.relative)?), state)?;
    }
    let journal = if dry_run {
        None
    } else {
        Some(Journal::open(state)?)
    };
    if require_empty && filesystem::inspect(target)?.is_some() {
        filesystem::directory(target)?;
        ensure!(
            std::fs::read_dir(target)?.next().is_none(),
            "install target must be an empty dedicated directory"
        );
    }
    let changes = transaction::plan(target, entries, overwrite, dry_run)?;
    if let Some(mut journal) = journal {
        print_id(journal.apply(operation, target, changes)?);
    }
    Ok(())
}

fn print_id(id: Option<String>) {
    if let Some(id) = id {
        println!("{id}");
    }
}
