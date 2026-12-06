use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct Value {
    pub text: String,
    pub expand: bool,
}

#[derive(Clone, Copy)]
pub enum Action {
    Add,
    Remove,
}

pub struct Request {
    pub directory: String,
    pub action: Action,
}

impl Request {
    pub fn new(directory: &Path, action: Action) -> Result<Self> {
        use anyhow::Context;
        let directory = directory
            .to_str()
            .context("PATH directory must be Unicode")?;
        ensure!(
            !directory.contains([';', '"', '%', '\0', '\r', '\n']),
            "directory cannot be represented safely in user PATH"
        );
        let directory = directory
            .strip_prefix(r"\\?\")
            .unwrap_or(directory)
            .to_owned();
        Ok(Self { directory, action })
    }
}

pub(crate) fn key(value: &str) -> String {
    let value = value.trim().trim_matches('"').replace('/', "\\");
    let value = value.strip_prefix(r"\\?\").unwrap_or(&value);
    let absolute = value.as_bytes().get(1..3) == Some(b":\\");
    if !absolute {
        return value.trim_end_matches('\\').to_lowercase();
    }
    let mut parts = Vec::new();
    for part in value[3..].split('\\') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    format!("{}\\{}", &value[..2], parts.join("\\")).to_lowercase()
}

pub(crate) fn add(
    value: &Option<Value>,
    directory: &str,
    expand: impl Fn(&str) -> String,
) -> Option<Value> {
    let mut next = value.clone().unwrap_or(Value {
        text: String::new(),
        expand: true,
    });
    let wanted = key(directory);
    if next
        .text
        .split(';')
        .any(|entry| key(entry) == wanted || next.expand && key(&expand(entry)) == wanted)
    {
        return None;
    }
    if !next.text.is_empty() {
        next.text.push(';');
    }
    next.text.push_str(directory);
    Some(next)
}

pub(crate) fn remove(value: &Option<Value>, owned: &str) -> Option<Value> {
    let mut next = value.clone()?;
    let mut entries: Vec<_> = next.text.split(';').collect();
    let index = entries.iter().rposition(|entry| *entry == owned)?;
    entries.remove(index);
    next.text = entries.join(";");
    Some(next)
}

#[cfg(windows)]
mod native {
    use super::*;
    use anyhow::{Context, bail};
    use std::{
        io,
        os::windows::ffi::OsStrExt,
        path::Path,
        ptr::{null, null_mut},
    };
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, HANDLE, INVALID_HANDLE_VALUE,
            WAIT_ABANDONED, WAIT_OBJECT_0,
        },
        Storage::FileSystem::{CommitTransaction, CreateTransaction, MoveFileW},
        System::{
            Environment::ExpandEnvironmentStringsW,
            Registry::{
                HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_EXPAND_SZ, REG_SZ,
                RegCloseKey, RegCreateKeyTransactedW, RegDeleteValueW, RegOpenKeyExW,
                RegQueryValueExW, RegSetValueExW,
            },
            Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject},
        },
        UI::WindowsAndMessaging::{
            HWND_BROADCAST, SMTO_ABORTIFHUNG, SendMessageTimeoutW, WM_SETTINGCHANGE,
        },
    };

    fn wide(value: &str) -> Vec<u16> {
        value.encode_utf16().chain([0]).collect()
    }

    fn registry_result(code: u32) -> Result<()> {
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code as i32).into());
        }
        Ok(())
    }

    pub(crate) struct Registry {
        lock: HANDLE,
    }

    struct Key(HKEY);

    struct Transaction(HANDLE);

    impl Drop for Transaction {
        fn drop(&mut self) {
            // Closing the final handle rolls back an uncommitted transaction.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    impl Drop for Key {
        fn drop(&mut self) {
            unsafe {
                RegCloseKey(self.0);
            }
        }
    }

    impl Registry {
        pub fn open() -> Result<Self> {
            // Serialize PATH operations across WINPAC state directories in this Windows session.
            let lock = unsafe { CreateMutexW(null(), 0, wide(r"Local\WINPAC.UserPath").as_ptr()) };
            ensure!(
                !lock.is_null(),
                "create PATH mutex: {}",
                io::Error::last_os_error()
            );
            let status = unsafe { WaitForSingleObject(lock, 5000) };
            if !matches!(status, WAIT_OBJECT_0 | WAIT_ABANDONED) {
                unsafe {
                    CloseHandle(lock);
                }
                bail!("another WINPAC operation is updating the user PATH");
            }
            Ok(Self { lock })
        }

        fn key(transaction: Option<&Transaction>) -> Result<Option<Key>> {
            let mut handle = null_mut();
            let name = wide("Environment");
            let code = if let Some(transaction) = transaction {
                unsafe {
                    RegCreateKeyTransactedW(
                        HKEY_CURRENT_USER,
                        name.as_ptr(),
                        0,
                        null(),
                        0,
                        KEY_QUERY_VALUE | KEY_SET_VALUE,
                        null(),
                        &mut handle,
                        null_mut(),
                        transaction.0,
                        null(),
                    )
                }
            } else {
                unsafe {
                    RegOpenKeyExW(
                        HKEY_CURRENT_USER,
                        name.as_ptr(),
                        0,
                        KEY_QUERY_VALUE,
                        &mut handle,
                    )
                }
            };
            if code == ERROR_FILE_NOT_FOUND && transaction.is_none() {
                return Ok(None);
            }
            registry_result(code).context("open HKCU\\Environment")?;
            Ok(Some(Key(handle)))
        }

        pub fn read(&self) -> Result<Option<Value>> {
            let Some(key) = Self::key(None)? else {
                return Ok(None);
            };
            Self::read_key(&key)
        }

        fn read_key(key: &Key) -> Result<Option<Value>> {
            let name = wide("Path");
            // PATH is bounded and UTF-16. Query type and value together to avoid a sizing race.
            let mut units = vec![0u16; 32768];
            let mut bytes = (units.len() * 2) as u32;
            let mut kind = 0;
            let code = unsafe {
                RegQueryValueExW(
                    key.0,
                    name.as_ptr(),
                    null_mut(),
                    &mut kind,
                    units.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if code == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            ensure!(
                code != ERROR_MORE_DATA,
                "user PATH exceeds the supported Windows length"
            );
            registry_result(code).context("read user PATH")?;
            ensure!(
                matches!(kind, REG_SZ | REG_EXPAND_SZ) && bytes % 2 == 0,
                "user PATH has an unsupported Registry type or encoding"
            );
            let units = &units[..bytes as usize / 2];
            let Some(text) = units.strip_suffix(&[0]) else {
                bail!("user PATH has no terminating NUL")
            };
            ensure!(!text.contains(&0), "user PATH contains an embedded NUL");
            Ok(Some(Value {
                text: String::from_utf16(text)?,
                expand: kind == REG_EXPAND_SZ,
            }))
        }

        pub fn replace(&self, expected: &Option<Value>, desired: &Option<Value>) -> Result<()> {
            let encoded = desired.as_ref().map(|value| wide(&value.text));
            ensure!(
                encoded.as_ref().is_none_or(|value| value.len() <= 32767),
                "resulting user PATH exceeds Windows length limits"
            );
            if expected == desired {
                return Ok(());
            }
            let handle =
                unsafe { CreateTransaction(null_mut(), null_mut(), 0, 0, 0, 5000, null()) };
            ensure!(
                handle != INVALID_HANDLE_VALUE && !handle.is_null(),
                "start Registry transaction: {}",
                io::Error::last_os_error()
            );
            let transaction = Transaction(handle);
            let key = Self::key(Some(&transaction))?.context("open transacted environment key")?;
            ensure!(
                &Self::read_key(&key)? == expected,
                "user PATH changed since it was recorded; refusing to overwrite the change"
            );
            let name = wide("Path");
            let code = if let (Some(value), Some(encoded)) = (desired, encoded) {
                let kind = if value.expand { REG_EXPAND_SZ } else { REG_SZ };
                unsafe {
                    RegSetValueExW(
                        key.0,
                        name.as_ptr(),
                        0,
                        kind,
                        encoded.as_ptr().cast(),
                        (encoded.len() * 2) as u32,
                    )
                }
            } else {
                unsafe { RegDeleteValueW(key.0, name.as_ptr()) }
            };
            registry_result(code).context("write user PATH")?;
            drop(key);
            ensure!(
                unsafe { CommitTransaction(transaction.0) } != 0,
                "commit user PATH update: {}",
                io::Error::last_os_error()
            );
            // Broadcast to existing windows without blocking indefinitely on a hung application.
            unsafe {
                SendMessageTimeoutW(
                    HWND_BROADCAST,
                    WM_SETTINGCHANGE,
                    0,
                    wide("Environment").as_ptr() as isize,
                    SMTO_ABORTIFHUNG,
                    1000,
                    null_mut(),
                );
            }
            ensure!(
                &self.read()? == desired,
                "user PATH changed immediately after WINPAC updated it"
            );
            Ok(())
        }
    }

    impl Drop for Registry {
        fn drop(&mut self) {
            unsafe {
                ReleaseMutex(self.lock);
                CloseHandle(self.lock);
            }
        }
    }

    pub(crate) fn expand(value: &str) -> String {
        let input = wide(value);
        let mut output = vec![0u16; 32768];
        let count = unsafe {
            ExpandEnvironmentStringsW(input.as_ptr(), output.as_mut_ptr(), output.len() as u32)
        };
        if count == 0 || count as usize > output.len() {
            return value.to_owned();
        }
        String::from_utf16_lossy(&output[..count as usize - 1])
    }

    pub(crate) fn retire(source: &Path, destination: &Path) -> Result<()> {
        let from: Vec<_> = source.as_os_str().encode_wide().chain([0]).collect();
        let to: Vec<_> = destination.as_os_str().encode_wide().chain([0]).collect();
        if unsafe { MoveFileW(from.as_ptr(), to.as_ptr()) } == 0 {
            return Err(io::Error::last_os_error())
                .context("move the running executable aside without replacing another file");
        }
        Ok(())
    }
}

#[cfg(windows)]
pub(crate) use native::{Registry, expand, retire};

#[cfg(not(windows))]
pub(crate) struct Registry;
#[cfg(not(windows))]
impl Registry {
    pub fn open() -> Result<Self> {
        anyhow::bail!("user PATH changes require native Windows")
    }
    pub fn read(&self) -> Result<Option<Value>> {
        anyhow::bail!("user PATH changes require native Windows")
    }
    pub fn replace(&self, _: &Option<Value>, _: &Option<Value>) -> Result<()> {
        anyhow::bail!("user PATH changes require native Windows")
    }
}
#[cfg(not(windows))]
pub(crate) fn expand(value: &str) -> String {
    value.to_owned()
}
#[cfg(not(windows))]
pub(crate) fn retire(_: &Path, _: &Path) -> Result<()> {
    anyhow::bail!("self installation requires native Windows")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_management_preserves_unrelated_entries_and_registry_type() {
        let initial = Some(Value {
            text: r#"C:\Original;;"c:/Tools/";C:\Original;%BIN%"#.into(),
            expand: true,
        });
        let expand = |entry: &str| {
            if entry == "%BIN%" {
                r"D:\bin".into()
            } else {
                entry.into()
            }
        };
        assert_eq!(add(&initial, r"C:\TOOLS\.\", expand), None);
        assert_eq!(add(&initial, r"D:\Bin", expand), None);
        let added = add(&initial, r"E:\WINPAC", expand).unwrap();
        assert_eq!(
            added.text,
            format!("{};E:\\WINPAC", initial.as_ref().unwrap().text)
        );
        assert_eq!(remove(&Some(added), r"E:\WINPAC"), initial);
        assert_eq!(remove(&initial, r"E:\WINPAC"), None);
    }
}
