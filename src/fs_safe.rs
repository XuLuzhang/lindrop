// SPDX-License-Identifier: GPL-3.0-only
// Copyright (c) 2026 LinDrop contributors

use anyhow::{Context, Result, bail};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

/// Reject control characters and Unicode bidirectional override characters (Trojan Source / spoofing).
fn is_forbidden_char(c: char) -> bool {
    matches!(
        c,
        '/' | '\\'
            | ':'
            | '\0'
            | '\u{061C}'
            | '\u{200E}'
            | '\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
    ) || c.is_control()
}

/// Truncate `s` to at most `max_bytes` bytes on a valid UTF-8 char boundary.
fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Validate a single UTF-8 filename with no directory separators, hidden dot-prefix,
/// control chars, or Unicode Bidi overrides. Returns NFC-normalized lowercase key.
pub fn safe_filename_key(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.starts_with('.')
        || name.ends_with(' ')
        || name.ends_with('.')
        || name.chars().any(is_forbidden_char)
    {
        bail!("invalid single file basename");
    }
    Ok(name.nfc().collect::<String>().to_lowercase())
}

/// Validate a local Linux filename before sending (allows `:` and dotfiles, rejects path separators & control chars).
pub fn safe_send_filename(name: &str) -> Result<String> {
    if name.is_empty()
        || name.len() > 255
        || name == "."
        || name == ".."
        || name.contains(['/', '\\', '\0'])
        || name.chars().any(char::is_control)
    {
        bail!("invalid send filename");
    }
    Ok(name.nfc().collect::<String>().to_lowercase())
}

/// Sanitize a peer-supplied filename for safe local saving without failing an entire batch
/// on benign OS differences (like `:`, trailing spaces/dots, >255B Chinese names, or leading dots).
/// Hard-rejects path traversal (`/`, `\`, `\0`, `.`, `..`).
pub fn sanitize_received_filename(raw: &str) -> Result<String> {
    if raw.is_empty() || raw == "." || raw == ".." || raw.contains(['/', '\\', '\0']) {
        bail!("invalid path traversal filename");
    }
    let cleaned: String = raw
        .chars()
        .filter(|&c| {
            !c.is_control()
                && !matches!(
                    c,
                    '\u{061C}' | '\u{200E}' | '\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
                )
        })
        .map(|c| if c == ':' { '_' } else { c })
        .collect();
    let trimmed = cleaned.trim_start_matches('.').trim_end_matches([' ', '.']).trim();
    let base = if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "received_file".to_string()
    } else if trimmed.len() <= 255 {
        trimmed.to_string()
    } else {
        let p = Path::new(trimmed);
        let ext = p.extension().and_then(|s| s.to_str()).filter(|e| e.len() <= 32);
        if let Some(ext) = ext {
            let suffix = format!(".{ext}");
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or("file");
            let max_stem = 255usize.saturating_sub(suffix.len());
            let mut s = truncate_utf8_bytes(stem, max_stem).trim_end_matches([' ', '.']);
            if s.is_empty() {
                s = "file";
            }
            format!("{s}{suffix}")
        } else {
            let mut s = truncate_utf8_bytes(trimmed, 255).trim_end_matches([' ', '.']);
            if s.is_empty() {
                s = "received_file";
            }
            s.to_string()
        }
    };
    safe_filename_key(&base)?;
    Ok(base)
}

/// Atomically move `src` into `dest_dir` under `preferred_name` without overwriting.
/// Appends ` (1)`, ` (2)`, ... on collision (keeping length <= 255 bytes) and sets mode `0644`.
pub fn publish_exclusive(src: &Path, dest_dir: &Path, preferred_name: &str) -> Result<PathBuf> {
    safe_filename_key(preferred_name)?;
    fs::create_dir_all(dest_dir).with_context(|| format!("create destination {}", dest_dir.display()))?;
    // Set final permissions on the private staging file before linking into dest_dir (avoids TOCTOU)
    let _ = fs::set_permissions(src, fs::Permissions::from_mode(0o644));

    let p = Path::new(preferred_name);
    let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or(preferred_name);
    let ext = p.extension().and_then(|s| s.to_str());

    for attempt in 0..10_000u32 {
        let candidate_name = if attempt == 0 {
            preferred_name.to_string()
        } else if let Some(ext) = ext {
            let suffix = format!(" ({attempt}).{ext}");
            let max_stem = 255usize.saturating_sub(suffix.len());
            if max_stem == 0 {
                bail!("filename extension too long for collision suffix");
            }
            let mut s = truncate_utf8_bytes(stem, max_stem).trim_end_matches([' ', '.']);
            if s.is_empty() {
                s = "file";
            }
            format!("{s}{suffix}")
        } else {
            let suffix = format!(" ({attempt})");
            let max_stem = 255usize.saturating_sub(suffix.len());
            let mut s = truncate_utf8_bytes(stem, max_stem).trim_end_matches([' ', '.']);
            if s.is_empty() {
                s = "file";
            }
            format!("{s}{suffix}")
        };
        let target = dest_dir.join(&candidate_name);
        match fs::hard_link(src, &target) {
            Ok(()) => {
                let _ = fs::remove_file(src);
                return Ok(target);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EXDEV | libc::EACCES)
                ) =>
            {
                // FAT32 / exFAT / vfat / FUSE / CIFS filesystems may not support hard links.
                // Reserve the filename exclusively via O_CREAT|O_EXCL before moving or copying.
                match fs::OpenOptions::new().create_new(true).write(true).open(&target) {
                    Ok(_) => {
                        if fs::rename(src, &target).is_err() {
                            fs::copy(src, &target)
                                .with_context(|| format!("copy to {}", target.display()))?;
                            let _ = fs::remove_file(src);
                        }
                        return Ok(target);
                    }
                    Err(ce) if ce.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(ce) => return Err(ce).with_context(|| format!("publish {}", target.display())),
                }
            }
            Err(e) => return Err(e).with_context(|| format!("publish {}", target.display())),
        }
    }
    bail!("too many filename collisions for {preferred_name}")
}

/// Query free bytes on the filesystem containing `path`.
pub fn available_disk_space(path: &Path) -> Result<u64> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let cpath = CString::new(path.as_os_str().as_bytes())?;
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(cpath.as_ptr(), &mut stat) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error()).context("statvfs");
    }
    Ok(stat.f_bavail * stat.f_frsize)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_path_traversal_hidden_and_bidi() {
        assert!(safe_filename_key("../evil.txt").is_err());
        assert!(safe_filename_key("a/b.txt").is_err());
        assert!(safe_filename_key("..").is_err());
        assert!(safe_filename_key(".bashrc").is_err());
        assert!(safe_filename_key("gpj.\u{202E}exe").is_err());
        assert!(safe_filename_key("bad\u{007F}name.txt").is_err());
        assert!(safe_filename_key("photo.jpg").is_ok());
        assert!(safe_filename_key("微信截图_2026.png").is_ok());
    }

    #[test]
    fn publish_handles_255_byte_utf8_collision() {
        let tmp = tempfile::tempdir().unwrap();
        // 83 Chinese chars (249 bytes) + ".jpg" (4 bytes) = 253 bytes
        let long_name = format!("{}.jpg", "图".repeat(83));
        assert!(long_name.len() <= 255);
        let src1 = tmp.path().join(".s1");
        let src2 = tmp.path().join(".s2");
        fs::write(&src1, b"a").unwrap();
        fs::write(&src2, b"b").unwrap();
        let p1 = publish_exclusive(&src1, tmp.path(), &long_name).unwrap();
        let p2 = publish_exclusive(&src2, tmp.path(), &long_name).unwrap();
        assert_eq!(p1.file_name().unwrap().to_str().unwrap(), long_name);
        let name2 = p2.file_name().unwrap().to_str().unwrap();
        assert!(name2.len() <= 255);
        assert!(name2.ends_with(" (1).jpg"));
    }

    #[test]
    fn publish_handles_collisions_and_mode() {
        let tmp = tempfile::tempdir().unwrap();
        let src1 = tmp.path().join(".stage1");
        let src2 = tmp.path().join(".stage2");
        fs::write(&src1, b"first").unwrap();
        fs::write(&src2, b"second").unwrap();
        fs::set_permissions(&src1, fs::Permissions::from_mode(0o600)).unwrap();

        let p1 = publish_exclusive(&src1, tmp.path(), "test.jpg").unwrap();
        let p2 = publish_exclusive(&src2, tmp.path(), "test.jpg").unwrap();
        assert_eq!(p1.file_name().unwrap(), "test.jpg");
        assert_eq!(p2.file_name().unwrap(), "test (1).jpg");
        assert_eq!(fs::metadata(&p1).unwrap().permissions().mode() & 0o777, 0o644);
        assert_eq!(fs::read(&p1).unwrap(), b"first");
        assert_eq!(fs::read(&p2).unwrap(), b"second");
    }
}
