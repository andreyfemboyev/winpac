use anyhow::{Context, Result, ensure};
use std::path::PathBuf;

pub fn state_directory() -> Result<PathBuf> {
    #[cfg(windows)]
    let path = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let path = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")));
    Ok(path
        .context("state location unavailable; specify --state")?
        .join("winpac"))
}

#[cfg(not(windows))]
pub fn registry_inventory() -> Result<Vec<(String, String)>> {
    anyhow::bail!("live Registry discovery requires Windows; provide --system or --profile")
}

#[cfg(windows)]
pub fn registry_inventory() -> Result<Vec<(String, String)>> {
    use std::{io::ErrorKind, process::Command};

    let executable =
        PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot is missing")?)
            .join("System32")
            .join("reg.exe");
    let mut found = Vec::new();
    let mut succeeded = false;
    for hive in ["HKLM", "HKCU"] {
        let root = format!(r"{hive}\Software\Microsoft\Windows\CurrentVersion\Uninstall");
        for view in ["/reg:64", "/reg:32"] {
            let result = Command::new(&executable)
                .args(["query", &root, "/s", "/v", "DisplayName", view])
                .output();
            let output = match result {
                Ok(output) => output,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    return Err(error).context("Windows Registry query executable missing");
                }
                Err(error) => return Err(error.into()),
            };
            if !output.status.success() {
                crate::output::status(format_args!(
                    "Registry query unavailable for {hive} {view}: {}",
                    String::from_utf8_lossy(&output.stderr).trim()
                ));
                continue;
            }
            succeeded = true;
            let response = if output.stdout.starts_with(&[0xff, 0xfe])
                || output
                    .stdout
                    .chunks_exact(2)
                    .take(16)
                    .all(|pair| pair[1] == 0)
            {
                let code_units = output
                    .stdout
                    .chunks_exact(2)
                    .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
                    .collect::<Vec<_>>();
                String::from_utf16_lossy(&code_units)
                    .trim_start_matches('\u{feff}')
                    .to_owned()
            } else {
                String::from_utf8_lossy(&output.stdout).into_owned()
            };
            let mut key = "";
            for line in response.lines().map(str::trim) {
                if line.starts_with("HKEY_") {
                    key = line;
                }
                if let Some((_, name)) = line
                    .strip_prefix("DisplayName")
                    .and_then(|value| value.split_once("REG_SZ"))
                {
                    found.push((name.trim().to_owned(), key.to_owned()));
                }
            }
        }
    }
    ensure!(
        succeeded,
        "no Windows Registry uninstall view could be queried"
    );
    Ok(found)
}

fn path_key(value: &str) -> String {
    let path = value
        .trim()
        .trim_matches('"')
        .replace('/', "\\")
        .to_lowercase();
    let trimmed = path.trim_end_matches('\\');
    if trimmed.len() == 2 && trimmed.ends_with(':') && trimmed.len() != path.len() {
        return format!("{trimmed}\\");
    }
    trimmed.to_owned()
}

fn merge_windows_path(existing: &str, additions: &[String]) -> String {
    let mut seen = std::collections::BTreeSet::new();
    existing
        .split(';')
        .chain(additions.iter().map(String::as_str))
        .filter(|item| {
            let key = path_key(item);
            !key.is_empty() && seen.insert(key)
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn powershell_value(value: &str) -> String {
    // Decimal byte literals keep values out of the PowerShell lexer entirely.
    let bytes = value
        .bytes()
        .map(|byte| byte.to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!("([Text.Encoding]::UTF8.GetString([byte[]]@({bytes})))")
}

pub fn activation(
    entries: &[String],
    variables: &std::collections::BTreeMap<String, String>,
) -> Result<String> {
    let mut script = String::from("# WINPAC PowerShell session activation\n");
    for (name, value) in variables {
        ensure!(
            !name.eq_ignore_ascii_case("PATH")
                && name
                    .as_bytes()
                    .first()
                    .is_some_and(|byte| byte.is_ascii_alphabetic() || *byte == b'_')
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                && !value.contains('\0'),
            "invalid environment variable {name:?}"
        );
        script.push_str(&format!("$env:{name} = {}\n", powershell_value(value)));
    }
    if !entries.is_empty() {
        script.push_str("$env:Path = (& {\n  $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)\n  $paths = @($env:Path -split ';')\n");
        for path in entries {
            ensure!(
                !path.contains([';', '\0', '\n', '\r']),
                "invalid PATH entry {path:?}"
            );
        }
        let paths = merge_windows_path("", entries);
        for path in paths.split(';').filter(|path| !path.is_empty()) {
            script.push_str(&format!("  $paths += {}\n", powershell_value(path)));
        }
        script.push_str("  $(foreach ($entry in $paths) {\n    $key = $entry.Trim().Trim('\"').Replace('/', '\\')\n    if ($key -notmatch '^[A-Za-z]:\\\\+$') { $key = $key.TrimEnd('\\') } else { $key = $key.Substring(0, 3) }\n    if ($key -and $seen.Add($key)) { $entry }\n  }) -join ';'\n})\n");
    }
    Ok(script)
}

pub fn check_runtime(imports: &std::collections::BTreeSet<String>) -> Result<()> {
    #[cfg(windows)]
    ensure!(
        cfg!(target_arch = "x86_64"),
        "deployment requires a native Windows x86_64 build"
    );
    if imports.is_empty() {
        return Ok(());
    }
    #[cfg(windows)]
    {
        let system =
            PathBuf::from(std::env::var_os("SystemRoot").context("SystemRoot is missing")?)
                .join("System32");
        let missing = imports
            .iter()
            .filter(|name| {
                !name.starts_with("api-ms-win-")
                    && !name.starts_with("ext-ms-win-")
                    && !system.join(name).is_file()
            })
            .cloned()
            .collect::<Vec<_>>();
        ensure!(
            missing.is_empty(),
            "DLL imports missing from the package and System32: {}",
            missing.join(", ")
        );
    }
    #[cfg(not(windows))]
    crate::output::error(format_args!(
        "Verify these external DLL imports on the destination Windows system: {}",
        imports.iter().cloned().collect::<Vec<_>>().join(", ")
    ));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn path_entries_are_deduplicated_with_windows_rules() {
        assert_eq!(
            merge_windows_path(
                r"C:\Tools;D:\bin\;C:",
                &[r"c:/tools/".to_owned(), r"C:\".to_owned()]
            ),
            r"C:\Tools;D:\bin\;C:;C:\"
        );
    }
    #[test]
    fn activation_quotes_literal_values() {
        let script = activation(
            &[r"C:\O'Brien\bin".into()],
            &[("TOOL_HOME".into(), "x'; Write-Host nope; '$value".into())].into(),
        )
        .unwrap();
        assert!(
            script
                .contains("GetString([byte[]]@(67,58,92,79,39,66,114,105,101,110,92,98,105,110))")
        );
        assert!(!script.contains("Write-Host nope"));
    }
}
