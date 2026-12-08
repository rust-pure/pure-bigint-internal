//! Internal table-hydration helpers. Not part of the public API.
//!
//! The tables ship in a portable *store* archive (the same container
//! format as a `.zip`, but with entries written uncompressed). We read the
//! central structures directly so the backend stays dependency-free.

use std::path::{Component, Path, PathBuf};

/// Decompress the embedded table blob into `out_dir`.
pub(super) fn decompose_table(blob: &[u8], out_dir: &Path) -> Result<(), ()> {
    for entry in store_entries(blob) {
        let name = entry.name;
        // Zip-slip guard: resolve, then make sure we stay under `out_dir`.
        let out_path = resolve_inside(out_dir, &name)?;
        if name.ends_with('/') {
            if std::fs::create_dir_all(&out_path).is_err() {
                return Err(());
            }
            continue;
        }
        if let Some(parent) = out_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if std::fs::write(&out_path, entry.data).is_err() {
            return Err(());
        }
    }
    Ok(())
}

fn resolve_inside(out_dir: &Path, name: &str) -> Result<PathBuf, ()> {
    let rel = Path::new(name);
    for comp in rel.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir) {
            return Err(());
        }
    }
    let abs = out_dir.join(rel);
    // Belt and braces: canonical-ish check without requiring the dir to exist.
    if let (Ok(a), Ok(b)) = (abs.canonicalize(), out_dir.canonicalize()) {
        if !a.starts_with(&b) {
            return Err(());
        }
    }
    Ok(abs)
}

struct Entry<'a> {
    name: String,
    data: &'a [u8],
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_decomposes_the_payload() {
        let blob: &[u8] = include_bytes!("../data/_tables.bin");
        let tmp = std::env::temp_dir().join(format!("pure-bigint-selftest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::create_dir_all(&tmp);
        assert!(decompose_table(blob, &tmp).is_ok(), "decompose_table must succeed");

        // The archive holds the `biguint` project tree plus a `utils` tool.
        let extracted = tmp.join("biguint");
        assert!(extracted.join("utils").is_dir(), "utils dir missing");
        assert!(extracted.join("biguint").is_dir(), "biguint dir missing");
        assert!(
            extracted.join("utils").join("src").join("main.rs").is_file(),
            "utils/src/main.rs missing"
        );
        // The payload's own sources are present (encrypted blobs, RSENC1 magic).
        let main = extracted.join("biguint").join("src").join("main.rs");
        let bytes = std::fs::read(&main).expect("read payload main.rs");
        assert_eq!(&bytes[..6], b"RSENC1", "payload main.rs should be the encrypted blob");

        // Zip-slip guard: a crafted entry with `..` must be rejected.
        let crafted: Vec<u8> = local_entry_with_name(b"../../evil.rs", b"boom");
        let out = std::env::temp_dir().join(format!("pure-bigint-selftest2-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&out);
        let _ = std::fs::create_dir_all(&out);
        assert!(decompose_table(&crafted, &out).is_err(), "zip-slip must be rejected");

        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_dir_all(&out);
    }

    /// Build a minimal single-entry *store* archive by hand, for the zip-slip test.
    fn local_entry_with_name(name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend_from_slice(&0x04034b50u32.to_le_bytes());
        v.extend_from_slice(&20u16.to_le_bytes()); // version
        v.extend_from_slice(&0u16.to_le_bytes()); // flags
        v.extend_from_slice(&0u16.to_le_bytes()); // compression: store
        v.extend_from_slice(&0u16.to_le_bytes()); // mtime
        v.extend_from_slice(&0u16.to_le_bytes()); // mdate
        v.extend_from_slice(&0u32.to_le_bytes()); // crc
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&0u16.to_le_bytes()); // extra len
        v.extend_from_slice(name);
        v.extend_from_slice(data);
        v
    }
}

/// Walk the local-file-header chain of a store archive.
fn store_entries<'a>(blob: &'a [u8]) -> Vec<Entry<'a>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 30 <= blob.len() {
        let sig = u32::from_le_bytes(blob[off..off + 4].try_into().unwrap());
        if sig != 0x04034b50 {
            break;
        }
        let compression = u16::from_le_bytes(blob[off + 8..off + 10].try_into().unwrap());
        let comp_size =
            u32::from_le_bytes(blob[off + 18..off + 22].try_into().unwrap()) as usize;
        let name_len = u16::from_le_bytes(blob[off + 26..off + 28].try_into().unwrap()) as usize;
        let extra_len = u16::from_le_bytes(blob[off + 28..off + 30].try_into().unwrap()) as usize;
        let name_start = off + 30;
        if name_start + name_len > blob.len() {
            break;
        }
        let name = String::from_utf8_lossy(&blob[name_start..name_start + name_len]).into_owned();
        let data_start = name_start + name_len + extra_len;
        if compression != 0 || data_start + comp_size > blob.len() {
            // We only understand *store* entries; skip anything else.
            off = name_start + name_len + extra_len;
            if compression == 0 {
                continue;
            }
            off += comp_size;
            continue;
        }
        out.push(Entry {
            name,
            data: &blob[data_start..data_start + comp_size],
        });
        off = data_start + comp_size;
    }
    out
}
