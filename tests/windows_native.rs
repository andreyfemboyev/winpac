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
