use crate::{discovery_marker, filesystem, output, platform};
use anyhow::Result;
use std::path::Path;

pub struct Application {
    pub id: &'static str,
    pub name: &'static str,
    pub config: &'static [&'static str],
    pub config_trees: &'static [&'static str],
    pub markers: &'static [&'static str],
    pub portable_entry: Option<&'static str>,
}

pub const APPLICATIONS: &[Application] = &[
    Application {
        id: "vscode",
        name: "Visual Studio Code",
        config: &[
            "AppData/Roaming/Code/User/settings.json",
            "AppData/Roaming/Code/User/keybindings.json",
            "AppData/Roaming/Code/User/tasks.json",
        ],
        config_trees: &[
            "AppData/Roaming/Code/User/snippets",
            "AppData/Roaming/Code/User/profiles",
            ".vscode/extensions",
        ],
        markers: &[
            "Program Files/Microsoft VS Code/Code.exe",
            "AppData/Local/Programs/Microsoft VS Code/Code.exe",
        ],
        portable_entry: Some("Code.exe"),
    },
    Application {
        id: "git",
        name: "Git",
        config: &[
            ".gitconfig",
            ".config/git/config",
            ".config/git/ignore",
            ".config/git/attributes",
        ],
        config_trees: &[],
        markers: &[
            "Program Files/Git/cmd/git.exe",
            "AppData/Local/Programs/Git/cmd/git.exe",
        ],
        portable_entry: Some("cmd/git.exe"),
    },
    Application {
        id: "node",
        name: "Node.js",
        config: &[".npmrc", ".yarnrc", ".yarnrc.yml"],
        config_trees: &[],
        markers: &[
            "Program Files/nodejs/node.exe",
            "AppData/Local/Programs/nodejs/node.exe",
        ],
        portable_entry: Some("node.exe"),
    },
    Application {
        id: "python",
        name: "Python",
        config: &["AppData/Roaming/pip/pip.ini", ".config/pip/pip.conf"],
        config_trees: &[],
        markers: &[
            "Windows/py.exe",
            "AppData/Local/Programs/Python",
            "Program Files/Python313",
            "Program Files/Python314",
        ],
        portable_entry: Some("python.exe"),
    },
    Application {
        id: "rust",
        name: "Rust and rustup",
        config: &[
            ".cargo/config",
            ".cargo/config.toml",
            ".rustup/settings.toml",
        ],
        config_trees: &[],
        markers: &[".cargo/bin/rustup.exe", ".cargo/bin/rustc.exe"],
        portable_entry: None,
    },
    Application {
        id: "powershell",
        name: "PowerShell",
        config: &[
            "Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
            "Documents/PowerShell/profile.ps1",
            "Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
        ],
        config_trees: &[],
        markers: &["Program Files/PowerShell/7/pwsh.exe"],
        portable_entry: Some("pwsh.exe"),
    },
    Application {
        id: "neovim",
        name: "Neovim",
        config: &[],
        config_trees: &["AppData/Local/nvim"],
        markers: &["Program Files/Neovim/bin/nvim.exe"],
        portable_entry: Some("bin/nvim.exe"),
    },
];

pub fn application(id: &str) -> Result<&'static Application> {
    APPLICATIONS
        .iter()
        .find(|app| app.id == id)
        .ok_or_else(|| anyhow::anyhow!("unsupported application {id:?}; use winpac list"))
}

pub fn scan(system: Option<&Path>, profile: Option<&Path>) -> Result<Vec<(String, String)>> {
    let mut found = Vec::new();
    let roots = [system, profile]
        .into_iter()
        .flatten()
        .map(filesystem::absolute)
        .collect::<Result<Vec<_>>>()?;
    for root in &roots {
        filesystem::directory(root)?;
        for app in APPLICATIONS {
            for path in app.markers.iter().chain(app.config).chain(app.config_trees) {
                let candidate = root.join(filesystem::relative(path)?);
                let executable_marker = app.markers.contains(path) && path.ends_with(".exe");
                let evidence = match filesystem::inspect(&candidate) {
                    Ok(metadata) => {
                        Ok(metadata.is_some_and(|entry| !executable_marker || entry.is_file()))
                    }
                    Err(_) if executable_marker => discovery_marker::exists(&candidate),
                    Err(error) => Err(error),
                };
                match evidence {
                    Ok(true) => found.push((app.id.to_owned(), candidate.display().to_string())),
                    Ok(false) => {}
                    Err(error) => output::error(format_args!(
                        "scan: skipped {} candidate {}: {error:#}",
                        app.id,
                        candidate.display()
                    )),
                }
            }
        }
    }
    if roots.is_empty() {
        found.extend(platform::registry_inventory()?);
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}
