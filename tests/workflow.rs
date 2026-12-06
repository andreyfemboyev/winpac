use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

fn run(state: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_winpac"))
        .arg("--state")
        .arg(state)
        .args(args)
        .output()
        .unwrap()
}

fn ok(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn migrate_preview_conflict_backup_and_rollback() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("old");
    let target = temp.path().join("new");
    let state = temp.path().join("state");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(source.join(".gitconfig"), "old profile").unwrap();
    fs::write(target.join(".gitconfig"), "new profile").unwrap();
    let mut args = vec![
        "migrate",
        "git",
        "--source",
        source.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
    ];
    args.push("--dry-run");
    assert!(ok(run(&state, &args)).contains("conflict"));
    assert!(!state.exists());
    args.pop();
    assert!(!run(&state, &args).status.success());
    args.push("--overwrite");
    let id = ok(run(&state, &args));
    assert_eq!(
        fs::read_to_string(target.join(".gitconfig")).unwrap(),
        "old profile"
    );
    ok(run(&state, &["rollback", id.trim()]));
    assert_eq!(
        fs::read_to_string(target.join(".gitconfig")).unwrap(),
        "new profile"
    );
    assert_eq!(
        fs::read_to_string(source.join(".gitconfig")).unwrap(),
        "old profile"
    );
}

#[test]
fn profile_bundle_rejects_tampering_and_path_traversal() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("old");
    let target = temp.path().join("new");
    let state = temp.path().join("state");
    let bundle = temp.path().join("bundle");
    fs::create_dir(&source).unwrap();
    fs::write(source.join(".gitconfig"), "exported").unwrap();
    let bundle_str = bundle.to_str().unwrap();
    let target_str = target.to_str().unwrap();
    ok(run(
        &state,
        &[
            "export",
            "git",
            "--source",
            source.to_str().unwrap(),
            "--bundle",
            bundle_str,
        ],
    ));
    let manifest = bundle.join("manifest.json");
    let original = fs::read_to_string(&manifest).unwrap();
    let args = ["import", bundle_str, "--target", target_str];
    fs::write(&manifest, original.replace(".gitconfig", "../escape")).unwrap();
    assert!(!run(&state, &args).status.success());
    fs::write(&manifest, original).unwrap();
    fs::write(bundle.join("files/.gitconfig"), "tampered").unwrap();
    assert!(!run(&state, &args).status.success());
    assert!(!target.exists());
    fs::write(bundle.join("files/.gitconfig"), "exported").unwrap();
    ok(run(&state, &args));
    assert_eq!(
        fs::read_to_string(target.join(".gitconfig")).unwrap(),
        "exported"
    );
}

fn windows_image(machine: u16) -> Vec<u8> {
    let mut image = vec![0; 64 + 24 + 112 + 40];
    image[..2].copy_from_slice(b"MZ");
    image[60..64].copy_from_slice(&64u32.to_le_bytes());
    image[64..68].copy_from_slice(b"PE\0\0");
    image[68..70].copy_from_slice(&machine.to_le_bytes());
    image[70..72].copy_from_slice(&1u16.to_le_bytes());
    image[84..86].copy_from_slice(&112u16.to_le_bytes());
    image[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
    image
}

#[test]
fn portable_bundle_cache_install_remove_and_recover() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("node-standalone");
    let target = temp.path().join("deployed");
    let state = temp.path().join("state");
    let bundle = temp.path().join("bundle");
    fs::create_dir(&source).unwrap();
    fs::write(source.join("node.exe"), windows_image(0xaa64)).unwrap();
    let export = [
        "export",
        "node",
        "--source",
        source.to_str().unwrap(),
        "--bundle",
        bundle.to_str().unwrap(),
        "--portable",
    ];
    assert!(!run(&state, &export).status.success());
    assert!(!bundle.exists());
    fs::write(source.join("node.exe"), windows_image(0x8664)).unwrap();
    let id = ok(run(&state, &export));
    assert_eq!(
        ok(run(
            &state,
            &["import", bundle.to_str().unwrap(), "--cache-only"]
        )),
        id
    );
    fs::remove_dir_all(&bundle).unwrap();
    let target_str = target.to_str().unwrap();
    let install = ok(run(
        &state,
        &["install", id.trim(), "--target", target_str, "--no-path"],
    ));
    let executable = target.join("node.exe");
    assert_eq!(fs::read(&executable).unwrap(), windows_image(0x8664));
    let remove = ok(run(&state, &["remove", "node", "--target", target_str]));
    assert!(!executable.exists());
    assert!(!run(&state, &["rollback", install.trim()]).status.success());
    ok(run(&state, &["rollback", remove.trim()]));
    assert_eq!(fs::read(&executable).unwrap(), windows_image(0x8664));
    ok(run(&state, &["rollback", install.trim()]));
    assert!(!executable.exists());
}

#[test]
fn interrupted_transaction_recovers_and_preserves_user_edits() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("old");
    let target = temp.path().join("new");
    let state = target.join("state");
    fs::create_dir(&source).unwrap();
    fs::write(source.join(".gitconfig"), "exported").unwrap();
    let id = ok(run(
        &state,
        &[
            "migrate",
            "git",
            "--source",
            source.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
        ],
    ));
    let id = id.trim();
    let journal = rusqlite::Connection::open(state.join("journal.sqlite3")).unwrap();
    journal
        .execute("UPDATE operations SET status='running' WHERE id=?1", [id])
        .unwrap();
    let migrated = target.join(".gitconfig");
    assert!(!run(&state, &["doctor"]).status.success());
    fs::write(&migrated, "edited afterwards").unwrap();
    assert!(!run(&state, &["rollback", id]).status.success());
    assert_eq!(fs::read_to_string(&migrated).unwrap(), "edited afterwards");
    fs::rename(&migrated, target.join("saved")).unwrap();
    ok(run(&state, &["rollback", id]));
    ok(run(&state, &["doctor"]));
    assert!(!migrated.exists());
    assert_eq!(
        fs::read_to_string(target.join("saved")).unwrap(),
        "edited afterwards"
    );
}

#[cfg(unix)]
#[test]
fn rejects_a_symlink_in_the_target_profile() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("old");
    let target = temp.path().join("new");
    let state = temp.path().join("state");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&target).unwrap();
    fs::write(source.join(".gitconfig"), "source data").unwrap();
    std::os::unix::fs::symlink(source.join(".gitconfig"), target.join(".gitconfig")).unwrap();
    assert!(
        !run(
            &state,
            &[
                "migrate",
                "git",
                "--source",
                source.to_str().unwrap(),
                "--target",
                target.to_str().unwrap(),
                "--overwrite"
            ]
        )
        .status
        .success()
    );
    assert!(!state.exists());
    assert_eq!(
        fs::read_to_string(source.join(".gitconfig")).unwrap(),
        "source data"
    );
}

#[test]
fn scans_a_mounted_installation_and_profile() {
    let temp = tempfile::tempdir().unwrap();
    let system = temp.path().join("offline");
    let profile = system.join("Users/example");
    let state = temp.path().join("state");
    let binary = system.join("Program Files/Git/cmd/git.exe");
    fs::create_dir_all(binary.parent().unwrap()).unwrap();
    fs::write(binary, "inventory marker").unwrap();
    fs::create_dir_all(&profile).unwrap();
    fs::write(profile.join(".npmrc"), "fund=false").unwrap();
    let output = ok(run(
        &state,
        &[
            "scan",
            "--system",
            system.to_str().unwrap(),
            "--profile",
            profile.to_str().unwrap(),
        ],
    ));
    assert!(
        output
            .lines()
            .any(|line| line.starts_with("git\t") && line.ends_with("git.exe"))
    );
    assert!(
        output
            .lines()
            .any(|line| line.starts_with("node\t") && line.ends_with(".npmrc"))
    );
    assert!(!state.exists());
}

#[cfg(windows)]
#[test]
fn native_powershell_activation_updates_the_session() {
    let temp = tempfile::tempdir().unwrap();
    let source = temp.path().join("source");
    let target = temp.path().join("destination");
    let bundle = temp.path().join("bundle");
    let state = temp.path().join("state");
    let environment = temp.path().join("environment.json");
    fs::create_dir(&source).unwrap();
    fs::write(source.join(".gitconfig"), "[core]\n").unwrap();
    fs::write(
        &environment,
        r#"{"WINPAC_TEST_VALUE":"one \u2019 quote ' $literal"}"#,
    )
    .unwrap();

    ok(run(
        &state,
        &[
            "export",
            "git",
            "--source",
            source.to_str().unwrap(),
            "--bundle",
            bundle.to_str().unwrap(),
            "--environment",
            environment.to_str().unwrap(),
            "--path-entry",
            "tools",
        ],
    ));
    let activation = ok(run(
        &state,
        &[
            "import",
            bundle.to_str().unwrap(),
            "--target",
            target.to_str().unwrap(),
            "--activation",
        ],
    ));
    let script = temp.path().join("activate.ps1");
    let mut contents =
        String::from("$ErrorActionPreference = 'Stop'\n$env:Path = $env:WINPAC_TEST_EXISTING\n");
    contents.push_str(&activation);
    contents.push_str(
        r#"if ($env:Path -cne $env:WINPAC_TEST_EXPECTED) { throw "Unexpected PATH $env:Path" }
$expected = 'one ' + [char]0x2019 + ' quote '' $literal'
if ($env:WINPAC_TEST_VALUE -cne $expected) { throw 'Unexpected environment value' }
"#,
    );
    fs::write(&script, contents).unwrap();

    let tools = target.join("tools");
    let first = tools
        .to_str()
        .unwrap()
        .to_ascii_uppercase()
        .replace('\\', "/");
    let duplicate = format!("{}\\", tools.display());
    let other = temp.path().join("another tool");
    let existing = format!("{first};{duplicate};{}", other.display());
    let expected = format!("{first};{}", other.display());
    ok(Command::new("powershell.exe")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
        ])
        .arg(&script)
        .env("WINPAC_TEST_EXISTING", existing)
        .env("WINPAC_TEST_EXPECTED", expected)
        .output()
        .unwrap());
    assert!(!state.exists());
}

#[test]
fn lists_supported_apps_and_manifest_details() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let catalog = ok(run(&state, &["list"]));
    assert!(catalog.contains("git\tGit"));
    let details = ok(run(&state, &["info", "git"]));
    assert!(details.contains("cmd/git.exe"));
    assert!(details.contains(".gitconfig"));
    assert!(!state.exists());
}

#[cfg(unix)]
#[test]
fn discovery_follows_relative_executable_markers_without_accepting_escaping_links() {
    use std::os::unix::fs::symlink;
    let temp = tempfile::tempdir().unwrap();
    let profile = temp.path();
    let bin = profile.join(".cargo/bin");
    fs::create_dir_all(&bin).unwrap();
    fs::write(bin.join("rustup.exe"), "fixture").unwrap();
    fs::write(profile.join(".npmrc"), "fund=false").unwrap();
    let marker = bin.join("rustc.exe");
    symlink("rustup.exe", &marker).unwrap();
    let state = profile.join("unused-state");
    let args = ["scan", "--profile", profile.to_str().unwrap()];
    assert!(ok(run(&state, &args)).contains("rustc.exe"));
    fs::remove_file(&marker).unwrap();
    symlink("../../.npmrc", &marker).unwrap();
    let result = run(&state, &args);
    assert!(String::from_utf8_lossy(&result.stderr).contains("escapes"));
    let output = ok(result);
    assert!(output.contains("node\t"));
    assert!(!output.contains("rustc.exe"));
    assert!(!state.exists());
}

#[test]
fn silent_quiet_and_verbose_preserve_status_and_journal() {
    let scratch = tempfile::tempdir().unwrap();
    let source = scratch.path().join("source");
    let target = scratch.path().join("target");
    let state = scratch.path().join("state");
    fs::create_dir(&source).unwrap();
    fs::write(source.join(".gitconfig"), "fixture").unwrap();
    let args = [
        "migrate",
        "git",
        "--source",
        source.to_str().unwrap(),
        "--target",
        target.to_str().unwrap(),
    ];
    let mut silent = args.to_vec();
    silent.push("--silent");
    let result = run(&state, &silent);
    assert!(result.status.success());
    assert!(result.stdout.is_empty() && result.stderr.is_empty());
    let logs = ok(run(&state, &["logs"]));
    assert!(logs.contains("applied"));
    assert!(logs.contains(".gitconfig"));
    let invalid = run(&state, &["--silent", "not-a-command"]);
    assert!(!invalid.status.success());
    assert!(invalid.stdout.is_empty() && invalid.stderr.is_empty());

    let other = scratch.path().join("other");
    let mut quiet = args.to_vec();
    quiet[5] = other.to_str().unwrap();
    quiet.push("--quiet");
    let result = run(&state, &quiet);
    assert!(result.status.success());
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(message.contains("transaction"));
    assert!(!message.contains("[1/1]"));
    let diagnostic = scratch.path().join("diagnostic");
    quiet[5] = diagnostic.to_str().unwrap();
    quiet[6] = "-vv";
    let result = run(&state, &quiet);
    assert!(result.status.success());
    let message = String::from_utf8_lossy(&result.stderr);
    assert!(message.contains("sha256"));
    assert!(message.contains("ETA"));
}
