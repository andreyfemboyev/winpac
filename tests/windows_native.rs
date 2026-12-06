#![cfg(windows)]

use std::{
    fs,
    io::{BufRead, BufReader},
    path::Path,
    process::{Command, Output, Stdio},
};

fn winpac(state: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_winpac"));
    command.arg("--state").arg(state);
    command
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn live_registry_inventory_reads_uninstall_entries() {
    let scratch = tempfile::tempdir().unwrap();
    let state = scratch.path().join("unused-state");
    let output = stdout(winpac(&state).arg("scan").output().unwrap());
    assert!(!state.exists());
    assert!(
        output.lines().any(|line| {
            line.split_once('\t').is_some_and(|(name, key)| {
                !name.trim().is_empty()
                    && (key.starts_with("HKEY_LOCAL_MACHINE\\")
                        || key.starts_with("HKEY_CURRENT_USER\\"))
                    && key
                        .to_ascii_lowercase()
                        .contains("\\microsoft\\windows\\currentversion\\uninstall\\")
            })
        }),
        "no uninstall entries found on the Windows validation host"
    );
}

#[test]
fn migration_rejects_an_ntfs_junction_without_touching_its_target() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("old profile");
    let target = scratch.path().join("new profile");
    let outside = scratch.path().join("junction target");
    let state = scratch.path().join("state");
    let relative = r"AppData\Roaming\Code\User\settings.json";
    let source_settings = source.join(relative);
    fs::create_dir_all(source_settings.parent().unwrap()).unwrap();
    fs::write(&source_settings, "source settings").unwrap();
    fs::create_dir(&outside).unwrap();
    fs::create_dir(&target).unwrap();
    let junction = target.join("AppData");
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command",
            "$ErrorActionPreference = 'Stop'; New-Item -ItemType Junction -Path $env:WINPAC_TEST_LINK -Target $env:WINPAC_TEST_OUTSIDE | Out-Null"])
        .env("WINPAC_TEST_LINK", &junction)
        .env("WINPAC_TEST_OUTSIDE", &outside)
        .output().unwrap();
    stdout(output);

    let result = winpac(&state)
        .args(["migrate", "vscode", "--source"])
        .arg(&source)
        .arg("--target")
        .arg(&target)
        .arg("--overwrite")
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsafe link"));
    assert_eq!(
        fs::read_to_string(source_settings).unwrap(),
        "source settings"
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    assert!(!state.exists());
    fs::remove_dir(junction).unwrap();
}

#[test]
fn killed_native_migration_is_detected_and_rolled_back() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let target = scratch.path().join("destination");
    let state = scratch.path().join("state");
    let snippets = r"AppData\Roaming\Code\User\snippets";
    let fixture = source.join(snippets);
    fs::create_dir_all(&fixture).unwrap();
    for index in 0..64 {
        fs::write(fixture.join(format!("{index:03}.json")), "{}").unwrap();
    }

    let mut child = winpac(&state)
        .args(["migrate", "vscode", "--source"])
        .arg(&source)
        .arg("--target")
        .arg(&target)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = BufReader::new(child.stderr.take().unwrap());
    let mut progress = String::new();
    let reached_second_file = loop {
        let mut line = String::new();
        if stderr.read_line(&mut line).unwrap() == 0 {
            break false;
        }
        progress.push_str(&line);
        if line.starts_with("[2/64]") {
            break true;
        }
    };
    if reached_second_file {
        child.kill().unwrap();
    }
    assert!(!child.wait().unwrap().success(), "{progress}");
    assert!(reached_second_file, "{progress}");

    let first = target.join(snippets).join("000.json");
    assert_eq!(fs::read_to_string(&first).unwrap(), "{}");
    let doctor = winpac(&state).arg("doctor").output().unwrap();
    assert!(!doctor.status.success());
    assert!(String::from_utf8_lossy(&doctor.stderr).contains("interrupted transactions"));
    let logs = stdout(winpac(&state).arg("logs").output().unwrap());
    let id = logs.split_whitespace().next().unwrap();
    assert_eq!(id.len(), 32);

    stdout(winpac(&state).args(["rollback", id]).output().unwrap());
    assert!(!first.exists());
    assert_eq!(fs::read_dir(&fixture).unwrap().count(), 64);
    stdout(winpac(&state).arg("doctor").output().unwrap());
}

#[test]
fn discovery_accepts_rustup_relative_symbolic_link() {
    use std::os::windows::fs::symlink_file;

    let scratch = tempfile::tempdir().unwrap();
    let bin = scratch.path().join(r".cargo\bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join("rustup.exe"), "executable marker").unwrap();
    symlink_file("rustup.exe", bin.join("rustc.exe")).unwrap();
    assert_eq!(
        fs::read_link(bin.join("rustc.exe")).unwrap(),
        Path::new("rustup.exe")
    );

    let state = scratch.path().join("unused-state");
    let result = stdout(
        winpac(&state)
            .args(["scan", "--profile"])
            .arg(scratch.path())
            .output()
            .unwrap(),
    );
    assert!(
        result
            .lines()
            .any(|line| line.starts_with("rust\t") && line.ends_with("rustc.exe")),
        "{result}"
    );
    assert!(!state.exists());
}

#[test]
fn discovery_skips_unsafe_marker_links_and_continues() {
    use std::os::windows::fs::{symlink_dir, symlink_file};

    let scratch = tempfile::tempdir().unwrap();
    let profile = scratch.path().join("profile");
    let bin = profile.join(r".cargo\bin");
    let outside = profile.join(".cargo");
    fs::create_dir_all(&bin).unwrap();
    fs::write(
        outside.join("outside.exe"),
        "outside the authorized bin directory",
    )
    .unwrap();
    fs::write(profile.join(".npmrc"), "fund=false").unwrap();
    let rustc = bin.join("rustc.exe");

    let absolute = outside.join("outside.exe");
    for (target, reason) in [
        (absolute.to_str().unwrap(), "escapes"),
        (r"..\outside.exe", "escapes"),
        ("missing.exe", "dangling"),
        ("rustc.exe", "circular"),
        (r"redirect\outside.exe", "reparse"),
    ] {
        if target.starts_with("redirect") {
            symlink_dir(&outside, bin.join("redirect")).unwrap();
        }
        symlink_file(target, &rustc).unwrap();
        let result = winpac(&scratch.path().join("state"))
            .args(["scan", "--profile"])
            .arg(&profile)
            .output()
            .unwrap();
        let warnings = String::from_utf8_lossy(&result.stderr).into_owned();
        let output = stdout(result);
        assert!(warnings.contains(reason), "{warnings}");
        assert!(
            !output.lines().any(|line| line.starts_with("rust\t")),
            "{output}"
        );
        assert!(
            output.lines().any(|line| line.starts_with("node\t")),
            "{output}"
        );
        fs::remove_file(&rustc).unwrap();
    }
}

#[test]
fn migration_still_rejects_an_in_directory_file_symlink() {
    use std::os::windows::fs::symlink_file;

    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let target = scratch.path().join("target");
    let state = scratch.path().join("state");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("config"), "in-directory file").unwrap();
    symlink_file("config", source.join(".gitconfig")).unwrap();
    let result = winpac(&state)
        .args(["migrate", "git", "--source"])
        .arg(&source)
        .arg("--target")
        .arg(&target)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("unsafe link"));
    assert!(!target.exists());
    assert!(!state.exists());
}

fn windows_user_path() -> Option<String> {
    let output = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command",
            "$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment'); if ($key -and $key.GetValueNames() -contains 'Path') { [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); $json = $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames') | ConvertTo-Json -Compress; [Console]::Write($json) }"])
        .output().unwrap();
    let value = stdout(output);
    if value.is_empty() {
        None
    } else {
        Some(serde_json::from_str(&value).unwrap())
    }
}

struct PathCleanup {
    original: Option<String>,
    entries: [std::path::PathBuf; 2],
}

impl Drop for PathCleanup {
    fn drop(&mut self) {
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command",
                "$key = [Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('Environment', $true); \
                 if ($key -and $key.GetValueNames() -contains 'Path') { \
                   $old = $key.GetValue('Path', $null, 'DoNotExpandEnvironmentNames'); \
                   $current = ($old.Split(';') | Where-Object { $_ -cne $env:WINPAC_PATH_A -and $_ -cne $env:WINPAC_PATH_B }) -join ';'; \
                   if ($current -cne $old) { \
                     if ($current -eq '' -and $env:WINPAC_PATH_WAS_MISSING -eq 'yes') { $key.DeleteValue('Path') } \
                     else { $key.SetValue('Path', $current, $key.GetValueKind('Path')) } \
                   } \
                 }"])
            .env("WINPAC_PATH_A", &self.entries[0])
            .env("WINPAC_PATH_B", &self.entries[1])
            .env("WINPAC_PATH_WAS_MISSING", if self.original.is_none() { "yes" } else { "no" })
            .output();
    }
}

fn appended_path(old: &Option<String>, entry: &Path) -> Option<String> {
    let entry = entry.display();
    match old {
        Some(old) if !old.is_empty() => Some(format!("{old};{entry}")),
        _ => Some(entry.to_string()),
    }
}

#[test]
#[ignore = "temporarily edits the disposable CI runner's Windows user PATH"]
fn native_path_registration_self_replacement_and_interruption_recovery() {
    use std::{fs::OpenOptions, io::Write};

    let scratch = tempfile::tempdir().unwrap();
    let local = scratch.path().join("local app data");
    let bin = local.join(r"WINPAC\bin");
    let installed = bin.join("winpac.exe");
    let state = scratch.path().join("state");
    let portable_source = scratch.path().join("source");
    let portable_target = scratch.path().join("portable");
    let bundle = scratch.path().join("bundle");
    let original = windows_user_path();
    let _cleanup = PathCleanup {
        original: original.clone(),
        entries: [bin.clone(), portable_target.clone()],
    };
    let command = |binary: &Path| {
        let mut command = Command::new(binary);
        command
            .arg("--state")
            .arg(&state)
            .env("LOCALAPPDATA", &local);
        command
    };
    let source = Path::new(env!("CARGO_BIN_EXE_winpac"));

    stdout(
        command(source)
            .args(["self-install", "--dry-run"])
            .output()
            .unwrap(),
    );
    assert_eq!(windows_user_path(), original);
    assert!(!state.exists());
    fs::create_dir_all(&bin).unwrap();
    fs::write(&installed, "unrelated executable").unwrap();
    assert!(
        !command(source)
            .arg("self-install")
            .output()
            .unwrap()
            .status
            .success()
    );
    assert_eq!(
        fs::read_to_string(&installed).unwrap(),
        "unrelated executable"
    );
    assert_eq!(windows_user_path(), original);
    fs::remove_file(&installed).unwrap();

    let install = stdout(command(source).arg("self-install").output().unwrap());
    assert_eq!(fs::read(&installed).unwrap(), fs::read(source).unwrap());
    let activated = appended_path(&original, &bin);
    assert_eq!(windows_user_path(), activated);
    assert!(stdout(command(&installed).arg("self-install").output().unwrap()).is_empty());
    assert_eq!(windows_user_path(), activated);

    let upgraded = scratch.path().join("upgraded.exe");
    fs::copy(source, &upgraded).unwrap();
    OpenOptions::new()
        .append(true)
        .open(&upgraded)
        .unwrap()
        .write_all(b"upgrade fixture")
        .unwrap();
    let upgrade = stdout(command(&upgraded).arg("self-install").output().unwrap());
    assert_eq!(fs::read(&installed).unwrap(), fs::read(&upgraded).unwrap());
    let removal = stdout(command(&installed).arg("self-uninstall").output().unwrap());
    assert!(!installed.exists());
    assert_eq!(windows_user_path(), original);

    stdout(
        command(source)
            .args(["rollback", removal.trim()])
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read(&installed).unwrap(), fs::read(&upgraded).unwrap());
    assert_eq!(windows_user_path(), activated);
    stdout(
        command(source)
            .args(["rollback", upgrade.trim()])
            .output()
            .unwrap(),
    );
    assert_eq!(fs::read(&installed).unwrap(), fs::read(source).unwrap());
    stdout(
        command(source)
            .args(["rollback", install.trim()])
            .output()
            .unwrap(),
    );
    assert!(!installed.exists());
    assert_eq!(windows_user_path(), original);

    fs::create_dir(&portable_source).unwrap();
    fs::copy(source, portable_source.join("node.exe")).unwrap();
    let exported = stdout(
        command(source)
            .args(["export", "node", "--portable", "--source"])
            .arg(&portable_source)
            .arg("--bundle")
            .arg(&bundle)
            .output()
            .unwrap(),
    );
    stdout(
        command(source)
            .arg("import")
            .arg(&bundle)
            .arg("--cache-only")
            .output()
            .unwrap(),
    );
    let installation = stdout(
        command(source)
            .args(["install", exported.trim(), "--target"])
            .arg(&portable_target)
            .output()
            .unwrap(),
    );
    let portable_path = appended_path(&original, &portable_target);
    assert_eq!(windows_user_path(), portable_path);
    let removal = stdout(
        command(source)
            .args(["remove", "node", "--target"])
            .arg(&portable_target)
            .output()
            .unwrap(),
    );
    assert_eq!(windows_user_path(), original);
    stdout(
        command(source)
            .args(["rollback", removal.trim()])
            .output()
            .unwrap(),
    );
    assert_eq!(windows_user_path(), portable_path);

    // Reproduce the durable state after the registry commit but before the
    // operation's completion record reaches SQLite.
    let journal = rusqlite::Connection::open(state.join("journal.sqlite3")).unwrap();
    journal
        .execute(
            "UPDATE operations SET status='running' WHERE id=?1",
            [installation.trim()],
        )
        .unwrap();
    drop(journal);
    assert!(
        !command(source)
            .arg("doctor")
            .output()
            .unwrap()
            .status
            .success()
    );
    stdout(
        command(source)
            .args(["rollback", installation.trim()])
            .output()
            .unwrap(),
    );
    assert!(!portable_target.join("node.exe").exists());
    assert_eq!(windows_user_path(), original);
}
