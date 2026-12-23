//! Small helpers: process execution, hashing, git, time formatting.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};

/// Run a command, inheriting stdio; fail on non-zero exit.
pub fn run(cmd: &mut Command) -> Result<()> {
    eprintln!("+ {}", display(cmd));
    let st = cmd.status().with_context(|| format!("spawn {}", display(cmd)))?;
    if !st.success() {
        bail!("{} failed: {st}", display(cmd));
    }
    Ok(())
}

/// Run a command and capture stdout (stderr inherited).
pub fn output(cmd: &mut Command) -> Result<String> {
    let out = cmd.stderr(Stdio::inherit()).output().with_context(|| format!("spawn {}", display(cmd)))?;
    if !out.status.success() {
        bail!("{} failed: {}", display(cmd), out.status);
    }
    Ok(String::from_utf8(out.stdout)?.trim_end().to_string())
}

fn display(cmd: &Command) -> String {
    let mut s = cmd.get_program().to_string_lossy().into_owned();
    for a in cmd.get_args() {
        s.push(' ');
        s.push_str(&a.to_string_lossy());
    }
    s
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(sha256(bytes))
}

pub fn sha256_file(p: &Path) -> Result<String> {
    Ok(sha256_hex(&fs::read(p).with_context(|| format!("read {}", p.display()))?))
}

/// Content hash of a directory tree: sha256 over the sorted lines
/// `<relative path>\0<sha256(file)>\n`, skipping `exclude` (relative paths).
pub fn sha256_tree(root: &Path, exclude: &[&str]) -> Result<String> {
    let mut files = Vec::new();
    collect(root, root, &mut files)?;
    files.sort();
    let mut listing = Vec::new();
    for rel in files {
        if exclude.contains(&rel.as_str()) {
            continue;
        }
        listing.extend_from_slice(rel.as_bytes());
        listing.push(0);
        listing.extend_from_slice(sha256_file(&root.join(&rel))?.as_bytes());
        listing.push(b'\n');
    }
    Ok(sha256_hex(&listing))
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<String>) -> Result<()> {
    for e in fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        let ft = e.file_type()?;
        if ft.is_dir() {
            collect(root, &p, out)?;
        } else if ft.is_file() {
            out.push(p.strip_prefix(root)?.to_string_lossy().replace('\\', "/"));
        }
    }
    Ok(())
}

pub fn git(root: &Path, args: &[&str]) -> Result<String> {
    output(Command::new("git").arg("-C").arg(root).args(args))
}

pub struct GitInfo {
    pub commit: String,
    pub source_date_epoch: u64,
    pub dirty: bool,
}

pub fn git_info(root: &Path) -> Result<GitInfo> {
    let commit = git(root, &["rev-parse", "HEAD"])?;
    let source_date_epoch = git(root, &["log", "-1", "--format=%ct", "HEAD"])?.parse()?;
    let dirty = !git(root, &["status", "--porcelain", "--", "."])?.is_empty();
    Ok(GitInfo { commit, source_date_epoch, dirty })
}

/// `YYYY-MM-DDTHH:MM:SSZ` for a Unix timestamp (proleptic Gregorian, UTC).
pub fn rfc3339(secs: u64) -> String {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    // Howard Hinnant's civil_from_days.
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, (rem % 3600) / 60, rem % 60)
}

/// Write `v` as pretty JSON with a trailing newline (serde_json maps are key-sorted).
pub fn write_json(p: &Path, v: &serde_json::Value) -> Result<()> {
    let mut s = serde_json::to_string_pretty(v)?;
    s.push('\n');
    fs::write(p, s).with_context(|| format!("write {}", p.display()))
}

pub fn read_json<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    serde_json::from_slice(&fs::read(p).with_context(|| format!("read {}", p.display()))?)
        .with_context(|| format!("parse {}", p.display()))
}

pub fn dist(root: &Path) -> Result<PathBuf> {
    let d = root.join("dist");
    fs::create_dir_all(&d)?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc3339_known_values() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951782400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1765800000), "2025-12-15T12:00:00Z");
    }
}
