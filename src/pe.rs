use anyhow::{Context, Result, ensure};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

struct Section {
    address: u32,
    raw_size: u32,
    offset: u32,
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn dword(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_at(file: &mut File, offset: u64, bytes: &mut [u8]) -> Result<()> {
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(bytes)?;
    Ok(())
}

fn file_range(sections: &[Section], rva: u32, length: u32) -> Result<(u64, u32)> {
    sections
        .iter()
        .find_map(|section| {
            let start = rva.checked_sub(section.address)?;
            let remaining = section.raw_size.checked_sub(start)?;
            (length <= remaining)
                .then_some((u64::from(section.offset) + u64::from(start), remaining))
        })
        .context("PE data points outside a file-backed section")
}

pub fn imports(path: &Path) -> Result<Vec<String>> {
    let mut file = File::open(path)?;
    let mut dos = [0; 64];
    file.read_exact(&mut dos)?;
    ensure!(&dos[..2] == b"MZ", "missing MZ signature");
    let offset = u64::from(dword(&dos, 60));
    ensure!(offset >= 64, "invalid PE offset");
    let mut coff = [0; 24];
    read_at(&mut file, offset, &mut coff)?;
    ensure!(&coff[..4] == b"PE\0\0", "missing PE signature");
    let mut optional = vec![0; usize::from(word(&coff, 20))];
    ensure!(optional.len() >= 96, "invalid PE optional header");
    file.read_exact(&mut optional)?;
    let section_count = word(&coff, 6);
    ensure!(
        (1..=96).contains(&section_count),
        "invalid PE section count"
    );
    let file_size = file.metadata()?.len();
    let mut sections = Vec::new();
    for _ in 0..section_count {
        let mut section = [0; 40];
        file.read_exact(&mut section)?;
        let raw_size = dword(&section, 16);
        let offset = dword(&section, 20);
        ensure!(
            u64::from(raw_size) + u64::from(offset) <= file_size,
            "PE section is truncated"
        );
        sections.push(Section {
            address: dword(&section, 12),
            raw_size,
            offset,
        });
    }

    let machine = word(&coff, 4);
    let magic = word(&optional, 0);
    let directory_offset = match (machine, magic) {
        (0x8664, 0x20b) => 112,
        (0x014c, 0x10b) => 96,
        _ => anyhow::bail!("requires an x86_64 Windows PE32+ or architecture-neutral .NET binary"),
    };
    ensure!(
        optional.len() >= directory_offset,
        "truncated PE optional header"
    );
    let count = dword(&optional, directory_offset - 4) as usize;
    ensure!(
        count <= (optional.len() - directory_offset) / 8,
        "truncated PE data directory"
    );
    let directory = |index: usize| {
        if index < count {
            let start = directory_offset + index * 8;
            (dword(&optional, start), dword(&optional, start + 4))
        } else {
            (0, 0)
        }
    };
    if machine == 0x014c {
        let (clr, length) = directory(14);
        ensure!(
            clr != 0 && length >= 20,
            "32-bit native binaries are unsupported"
        );
        let (location, _) = file_range(&sections, clr, 20)?;
        let mut header = [0; 20];
        read_at(&mut file, location, &mut header)?;
        let flags = dword(&header, 16);
        ensure!(
            flags & 1 != 0 && flags & 2 == 0,
            ".NET binary requires a 32-bit process"
        );
    }

    let (address, length) = directory(1);
    if address == 0 && length == 0 {
        return Ok(Vec::new());
    }
    ensure!(
        address != 0 && (20..=1_048_576).contains(&length),
        "invalid PE import directory"
    );
    let (offset, _) = file_range(&sections, address, length)?;
    let mut names = Vec::new();
    for index in 0..length / 20 {
        let mut descriptor = [0; 20];
        read_at(&mut file, offset + u64::from(index) * 20, &mut descriptor)?;
        if descriptor.iter().all(|&byte| byte == 0) {
            return Ok(names);
        }
        let name = dword(&descriptor, 12);
        ensure!(name != 0, "missing PE import name");
        let (offset, remaining) = file_range(&sections, name, 1)?;
        let mut bytes = vec![0; remaining.min(256) as usize];
        read_at(&mut file, offset, &mut bytes)?;
        let end = bytes
            .iter()
            .position(|&byte| byte == 0)
            .context("unterminated PE import name")?;
        let name = std::str::from_utf8(&bytes[..end])?.to_ascii_lowercase();
        ensure!(
            !name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')),
            "invalid PE import name"
        );
        names.push(name);
    }
    anyhow::bail!("unterminated PE import directory")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn resolves_import_names_and_rejects_out_of_range_rvas() {
        let temp = tempfile::tempdir().unwrap();
        let executable = temp.path().join("tool.exe");
        let mut bytes = vec![0; 384];
        bytes[..2].copy_from_slice(b"MZ");
        bytes[60..64].copy_from_slice(&64u32.to_le_bytes());
        bytes[64..68].copy_from_slice(b"PE\0\0");
        bytes[68..70].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes[70..72].copy_from_slice(&1u16.to_le_bytes());
        bytes[84..86].copy_from_slice(&128u16.to_le_bytes());
        bytes[88..90].copy_from_slice(&0x20bu16.to_le_bytes());
        bytes[196..200].copy_from_slice(&2u32.to_le_bytes());
        bytes[208..212].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[212..216].copy_from_slice(&40u32.to_le_bytes());
        bytes[228..232].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[232..236].copy_from_slice(&128u32.to_le_bytes());
        bytes[236..240].copy_from_slice(&256u32.to_le_bytes());
        bytes[268..272].copy_from_slice(&0x1028u32.to_le_bytes());
        bytes[296..309].copy_from_slice(b"Kernel32.DLL\0");
        fs::write(&executable, &bytes).unwrap();
        assert_eq!(imports(&executable).unwrap(), ["kernel32.dll"]);
        bytes[268..272].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&executable, &bytes).unwrap();
        assert!(imports(&executable).is_err());
    }
}
