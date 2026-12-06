# WINPAC

WINPAC copies selected application settings from an old Windows profile and reuses standalone Windows applications through a verified offline cache. Its primary target is Windows x86_64. The Linux build can inspect mounted Windows volumes, migrate supported profile files, create and verify bundles, and exercise transactions against local directories.

## Build and test

Use current stable Rust and Cargo, plus a native C compiler for bundled SQLite. On Windows, use the x86_64 MSVC Rust toolchain and the MSVC build tools. On Linux or WSL2, build with the installed native toolchain.

```sh
cargo build --release --locked
cargo test --locked
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
```

The first build needs the Cargo dependencies. Package discovery, migration, and deployment run locally. GitHub Actions runs Linux tests and uses the release script below for the native Windows build and tests.

### Native Windows release

The release script uses native Rust 1.99.1 for `x86_64-pc-windows-msvc`, the checked-in Cargo lockfile, an installed MSVC x64 compiler and Windows SDK, and a fresh Windows temporary directory. It probes the linker before fetching dependencies, remaps build paths, links the C runtime statically, and enables deterministic MSVC linking. Use the same MSVC and SDK revisions when comparing build hashes.

From PowerShell in a Windows checkout:

```powershell
.\scripts\windows-release.ps1
```

The default toolchain name refers to the native `stable-x86_64-pc-windows-msvc` installation and must report Rust 1.99.1. If your pinned toolchain has a separate name, pass `-Toolchain 1.99.1-x86_64-pc-windows-msvc`. Pass `-Offline` if the locked dependencies are already cached.

From WSL, call the same script through Windows PowerShell. The staging directory uses the Windows temporary volume even when the checkout is on the Linux filesystem.

```sh
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(wslpath -w "$PWD/scripts/windows-release.ps1")"
```

The script writes `target/windows-release/winpac.exe` and a SHA-256 sidecar after the native tests pass. The tests exercise live Registry discovery using read-only queries, temporary Windows profiles, NTFS junction rejection, interruption and rollback, and PowerShell session activation. The Windows CI job runs the user PATH and self-install integration test against its disposable Windows account before uploading both release files.

## Install WINPAC for your Windows user

Run the downloaded Windows executable from PowerShell.

```powershell
.\winpac.exe self-install
winpac self-uninstall
```

Self-install deploys to `%LOCALAPPDATA%\WINPAC\bin\winpac.exe` and registers that directory in your Windows user PATH. It uses HKCU and does not request elevation. Open a new terminal to pick up the change. Run self-install again to upgrade a journaled WINPAC installation. WINPAC refuses to replace an unmanaged executable, even if it has the same bytes. Use the same state directory for upgrades, removal, and rollback.

Supported portable installs on Windows register their executable directory by default. Use `install --no-path` to opt out. WINPAC preserves the spelling, order, and Registry type of existing PATH entries and registers no duplicate for a normalized match. Removal only removes one entry previously added by WINPAC for that installation. Custom bundle environment variables still use session activation.

File and PATH changes are journaled together. The Windows Registry update commits atomically and broadcasts an environment change. Rollback restores the prior PATH value, including its type or absence. If PATH was edited afterwards, rollback refuses to overwrite the edit. On Windows, self-removal moves a running executable aside within the installation volume. Recovery files can remain for rollback.

### Output modes

| Option | Output |
| --- | --- |
| Default | Operation, source and destination, progress, transfer rate, ETA, and final statistics |
| `--quiet` | Errors, the final summary, and requested command output such as a transaction ID |
| `--silent` | No console output, with exit codes and transaction logging retained |
| `-v` or `--verbose` | Per-file audit details including SHA-256 |
| `-vv` | Detailed source and destination diagnostics |

Progress and summaries go to stderr. Data such as transaction IDs, bundle IDs, and generated activation scripts remain on stdout. Preview file and PATH operations with `--dry-run`, which leaves both unchanged.

## Migrate a Windows profile

Mount the old installation separately. The drive root contains `Windows` and `Program Files`. The profile root is the old user's directory under `Users`.

```powershell
winpac scan --system 'D:\' --profile 'D:\Users\alex'
winpac list
winpac info vscode
winpac migrate vscode --source 'D:\Users\alex' --target "$env:USERPROFILE" --dry-run
winpac migrate vscode --source 'D:\Users\alex' --target "$env:USERPROFILE"
```

Run `winpac scan` on native Windows for live uninstall Registry evidence from machine and user views. Registry entries describe installed software. Use the supported application IDs from `list` with `migrate` and `export`. A detected application may have no settings at its supported paths. Offline discovery accepts relative file symlinks for executable markers, including Rustup shims. Each hop must stay within the marker’s parent directory, and all directories on the path must be ordinary directories. Unsafe entries are reported on stderr while discovery continues. Migration still rejects symbolic links and reparse points.

Dry runs report creates, authorized replacements, and conflicts. The real operation stops at the planning stage when it sees a different existing file. Pass `--overwrite` after reviewing the conflicts to authorize replacement and keep rollback backups. Files with identical SHA-256 digests are skipped. Successful operations that changed files print a transaction ID.

Under WSL2, use mounted paths such as `/mnt/d/Users/alex`. Write bundles to the Linux filesystem or use native Windows for transactions on the destination Windows volume. Transaction workspaces and bundle publication require hard links. FAT and exFAT are unsuitable as working or export destinations. A completed directory bundle can be transported on removable media as ordinary files.

### Built-in manifests

| ID | Profile data | Standalone package entry point |
| --- | --- | --- |
| `vscode` | Settings, keybindings, snippets, tasks, profiles, and extensions | `Code.exe` |
| `git` | Git config, ignore rules, and attributes | `cmd/git.exe` |
| `node` | npm and Yarn user config files | `node.exe` |
| `python` | pip user configuration | `python.exe` |
| `rust` | Cargo config and rustup settings | Configuration transfer |
| `powershell` | Common user PowerShell profiles | `pwsh.exe` |
| `neovim` | `AppData/Local/nvim` | `bin/nvim.exe` |

`winpac info <app>` prints the exact paths. Configuration files can contain absolute references that require adjustment on the new profile. Python virtual environments, Cargo toolchains, globally installed npm packages outside the selected portable tree, and extension state outside the listed paths require separate handling.

## Export and import offline

A bundle is a directory containing a versioned `manifest.json` and a `files` tree. Transfer the whole directory. A profile bundle can be imported directly.

```powershell
winpac export git --source 'D:\Users\alex' --bundle 'C:\Transfer\git-profile'
winpac import 'C:\Transfer\git-profile' --target "$env:USERPROFILE" --dry-run
winpac import 'C:\Transfer\git-profile' --target "$env:USERPROFILE"
```

For executables, use an existing self-contained distribution or an extracted portable archive. Choose the top-level application directory with the entry point at its expected relative path. For example, an extracted Windows x64 Node.js archive can be transferred as follows.

```powershell
winpac export node --portable --source 'D:\Tools\node-x64' --bundle 'C:\Transfer\node-bundle'
$cacheId = winpac import 'C:\Transfer\node-bundle' --cache-only
winpac list --cached
winpac install $cacheId --target 'C:\Tools\Node' --dry-run
winpac install $cacheId --target 'C:\Tools\Node'
winpac remove node --target 'C:\Tools\Node' --dry-run
winpac remove node --target 'C:\Tools\Node'
```

Install targets must be empty or absent. Each installed file is tracked. Removal checks file identity and SHA-256 before proceeding, preserves untracked files, and can itself be rolled back. Use a new dedicated directory to install another version. Move the state directory and deployment only by starting a new transaction on the new machine. Their absolute paths and on-volume recovery artifacts are part of rollback.

Portable checks include the known entry point, application-specific companion files, and PE architecture. The installer checks direct DLL imports against bundled filenames and, on native Windows, the current host's System32 directory, accounting for Windows API-set names. Linux reports external DLL names for checking on the destination. The checks cannot establish runtime compatibility for dynamically loaded DLLs, DLL search order, delay-loaded dependencies, drivers, services, MSI registrations, Store packages, or vendor licensing.

Hashes detect changes and corruption. The cache ID is the SHA-256 of the bundle manifest. Pass the export ID as `import --expect <id>` after receiving it through a trusted channel to pin the manifest. A bundle author can supply both arbitrary content and its corresponding hashes. Profile files, editor extensions, PowerShell profiles, and portable binaries can run code when the destination application uses them. Treat bundles and caches as private data because configuration files and environment variables can contain credentials.

### Environment variables and PATH

Use `export --env NAME` to capture a named variable from the current process or `export --environment variables.json` to provide selected values for an offline profile. Repeat `--env` for several names. The JSON file is a string-to-string object, for example `{"NODE_EXTRA_CA_CERTS":"C:\\Certificates\\dev-ca.pem"}`. Values are literal, so use destination paths where appropriate. Supply target-relative directories with repeated `--path-entry` options. Portable packages automatically include their executable's directory in the activation script.

Generate a script, review it, then dot-source it in the PowerShell terminal where you want the environment.

```powershell
winpac install $cacheId --target 'C:\Tools\Node' --activation > activate-node.ps1
Get-Content .\activate-node.ps1
. .\activate-node.ps1
```

Use `import <bundle> --target <profile> --activation` for a profile bundle. Activation appends PATH entries and deduplicates case, slash style, and trailing separators. The script updates the current session and programs started from it. Close the session to discard those changes.

## Transactions and recovery

```powershell
winpac doctor
winpac logs
winpac logs <transaction-id>
winpac rollback <transaction-id>
```

State defaults to `%LOCALAPPDATA%\winpac` on Windows and `${XDG_STATE_HOME:-$HOME/.local/state}/winpac` on Linux. Use the same `--state` directory for install, remove, logs, and rollback. Keep it outside the source tree. Put the state and target under your account's control and close applications that write to the affected paths while performing a migration.

WINPAC journals intended file changes in SQLite before publishing them. It stages new files and retains hard-link recovery artifacts on the target volume. Writes publish without replacing an existing directory entry. Replacements first retain the existing file in a sibling recovery directory, then unlink its original name and publish the verified replacement. If the process stops, `doctor` reports the transaction and `rollback` restores it. Overlapping transactions must be rolled back newest first. If rollback finds a user edit, move it to a safe location before retrying. Keep the `.winpac-*` recovery directories as long as you need rollback. Empty directories created during transactions can remain afterwards.

Migration rejects rooted or traversing bundle paths, Windows device names, reparse points, and symbolic links in the paths it uses. WINPAC operates on regular file contents and checks their SHA-256 after copying. Copying does not reconstruct NTFS ACLs, alternate data streams, or installer state. Use stable, trusted parent directories. The journal serializes WINPAC operations sharing the same state directory. External processes and other state directories do not participate in that lock. Filesystem durability after a power failure depends on the platform and volume.

## Source layout

- `src/cli.rs` contains the Clap command interface.
- `src/discovery.rs` defines built-in application manifests and discovery.
- `src/migration.rs` plans profile and directory contents.
- `src/package.rs` validates bundles, manages the cache, and checks portable layouts.
- `src/pe.rs` parses the PE architecture and import metadata used during deployment checks.
- `src/transaction.rs` records operations and handles rollback.
- `src/filesystem.rs` and `src/platform.rs` handle path validation, file integrity, and platform-specific operations.

Licensed under the [MIT License](LICENSE).
