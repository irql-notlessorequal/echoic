// echoic, a recursive DNS resolver.
// Copyright (C) IRQL_NOT_LESS_OR_EQUAL
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::SystemTime;

use anyhow::{Context, bail};

pub const MAX_WEB_FILES: usize = 10_000;
pub const MAX_WEB_FILE_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_WEB_TOTAL_BYTES: usize = 64 * 1024 * 1024;

pub(crate) const FNV_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME: u64 = 0x0000_0100_0000_01b3;

#[derive(Clone)]
pub struct WebFile {
    pub bytes: axum::body::Bytes,
    pub content_type: &'static str,
    pub etag: String,
}

pub struct WebSnapshot {
    files: HashMap<String, WebFile>,
    index_html: Option<String>,
    fingerprint: WebFingerprint,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileFingerprint {
    pub len: u64,
    pub modified: SystemTime,
    pub inode: u64,
}

pub type WebFingerprint = BTreeMap<String, FileFingerprint>;

#[derive(Clone, Copy)]
struct WebLimits {
    max_files: usize,
    max_file_bytes: usize,
    max_total_bytes: usize,
}

impl Default for WebLimits {
    fn default() -> Self {
        Self {
            max_files: MAX_WEB_FILES,
            max_file_bytes: MAX_WEB_FILE_BYTES,
            max_total_bytes: MAX_WEB_TOTAL_BYTES,
        }
    }
}

pub(crate) fn fnv1a(mut hash: u64, bytes: &[u8]) -> u64 {
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

pub(crate) fn content_etag(bytes: &[u8]) -> String {
    format!("\"{:x}-{:x}\"", bytes.len(), fnv1a(FNV_OFFSET_BASIS, bytes))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LoadMode {
    Full,
    Validate,
    Fingerprint,
}

impl WebSnapshot {
    pub fn load(root: &Path) -> anyhow::Result<Arc<Self>> {
        Self::load_with_limits(root, WebLimits::default(), LoadMode::Full)
    }

    pub fn validate(root: &Path) -> anyhow::Result<()> {
        Self::validate_with_limits(root, WebLimits::default())
    }

    pub fn fingerprint_of(root: &Path) -> anyhow::Result<WebFingerprint> {
        let snapshot = Self::load_with_limits(root, WebLimits::default(), LoadMode::Fingerprint)?;
        Ok(snapshot.fingerprint().clone())
    }

    pub fn fingerprint(&self) -> &WebFingerprint {
        &self.fingerprint
    }

    fn validate_with_limits(root: &Path, limits: WebLimits) -> anyhow::Result<()> {
        Self::load_with_limits(root, limits, LoadMode::Validate)?;
        Ok(())
    }

    fn load_with_limits(
        root: &Path,
        limits: WebLimits,
        mode: LoadMode,
    ) -> anyhow::Result<Arc<Self>> {
        let canonical_root = fs::canonicalize(root)
            .with_context(|| format!("web root {} is not accessible", root.display()))?;
        if !canonical_root.is_dir() {
            bail!("web root {} is not a directory", root.display());
        }
        let mut state = LoadState {
            limits,
            mode,
            canonical_root: canonical_root.clone(),
            files: HashMap::new(),
            index_html: None,
            fingerprint: BTreeMap::new(),
            total_bytes: 0,
            file_count: 0,
        };
        state.walk(&canonical_root, "", &mut vec![canonical_root.clone()])?;
        Ok(Arc::new(Self {
            files: state.files,
            index_html: state.index_html,
            fingerprint: state.fingerprint,
        }))
    }

    pub fn get(&self, relative: &str) -> Option<&WebFile> {
        self.files.get(relative)
    }

    pub fn index_html(&self) -> Option<&str> {
        self.index_html.as_deref()
    }
}

struct LoadState {
    limits: WebLimits,
    mode: LoadMode,
    canonical_root: PathBuf,
    files: HashMap<String, WebFile>,
    index_html: Option<String>,
    fingerprint: WebFingerprint,
    total_bytes: usize,
    file_count: usize,
}

impl LoadState {
    fn walk(
        &mut self,
        dir: &Path,
        prefix: &str,
        ancestors: &mut Vec<PathBuf>,
    ) -> anyhow::Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)
            .with_context(|| format!("failed to read directory {}", dir.display()))?
            .collect::<Result<_, _>>()
            .with_context(|| format!("failed to read directory {}", dir.display()))?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let name = entry.file_name().into_string().map_err(|name| {
                anyhow::anyhow!(
                    "web root contains a file with a non-UTF-8 name: {}",
                    name.to_string_lossy()
                )
            })?;
            let relative = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let path = entry.path();
            let file_type = entry
                .file_type()
                .with_context(|| format!("failed to inspect {}", path.display()))?;
            let resolved = if file_type.is_symlink() {
                let target = fs::canonicalize(&path)
                    .with_context(|| format!("failed to resolve {}", path.display()))?;
                if !target.starts_with(&self.canonical_root) {
                    bail!(
                        "web root entry {} resolves outside the web root",
                        path.display()
                    );
                }
                target
            } else {
                path.clone()
            };
            let metadata = fs::metadata(&resolved)
                .with_context(|| format!("failed to inspect {}", path.display()))?;
            if metadata.is_dir() {
                if ancestors.contains(&resolved) {
                    bail!("web root contains a directory cycle at {}", relative);
                }
                ancestors.push(resolved.clone());
                let result = self.walk(&resolved, &relative, ancestors);
                ancestors.pop();
                result?;
            } else if metadata.is_file() {
                self.load_file(&resolved, &relative, &metadata)?;
            } else {
                bail!("web root entry {} is not a regular file", relative);
            }
        }
        Ok(())
    }

    fn load_file(
        &mut self,
        path: &Path,
        relative: &str,
        metadata: &fs::Metadata,
    ) -> anyhow::Result<()> {
        if self.file_count >= self.limits.max_files {
            bail!("web root exceeds {} files", self.limits.max_files);
        }
        self.file_count += 1;
        if metadata.len() > self.limits.max_file_bytes as u64 {
            bail!(
                "web root file {} exceeds {} bytes",
                relative,
                self.limits.max_file_bytes
            );
        }
        if self.mode != LoadMode::Validate {
            self.fingerprint.insert(
                relative.to_owned(),
                FileFingerprint {
                    len: metadata.len(),
                    modified: metadata
                        .modified()
                        .with_context(|| format!("failed to inspect {}", path.display()))?,
                    inode: std::os::unix::fs::MetadataExt::ino(metadata),
                },
            );
        }
        if self.mode != LoadMode::Full {
            self.add_total(metadata.len() as usize)?;
            if self.mode == LoadMode::Validate && relative == "index.html" {
                let bytes = read_bounded(path, self.limits.max_file_bytes)
                    .with_context(|| format!("failed to read {}", path.display()))?;
                String::from_utf8(bytes)
                    .map_err(|_| anyhow::anyhow!("web root index.html is not valid UTF-8"))?;
            }
            return Ok(());
        }
        let bytes = read_bounded(path, self.limits.max_file_bytes)
            .with_context(|| format!("failed to read {}", path.display()))?;
        if bytes.len() > self.limits.max_file_bytes {
            bail!(
                "web root file {} exceeds {} bytes",
                relative,
                self.limits.max_file_bytes
            );
        }
        self.add_total(bytes.len())?;
        if relative == "index.html" {
            let text = String::from_utf8(bytes)
                .map_err(|_| anyhow::anyhow!("web root index.html is not valid UTF-8"))?;
            self.index_html = Some(text);
        } else {
            let etag = content_etag(&bytes);
            self.files.insert(
                relative.to_owned(),
                WebFile {
                    bytes: axum::body::Bytes::from(bytes),
                    content_type: content_type(relative),
                    etag,
                },
            );
        }
        Ok(())
    }

    fn add_total(&mut self, bytes: usize) -> anyhow::Result<()> {
        self.total_bytes = self
            .total_bytes
            .checked_add(bytes)
            .ok_or_else(|| anyhow::anyhow!("web root size overflow"))?;
        if self.total_bytes > self.limits.max_total_bytes {
            bail!(
                "web root exceeds {} total bytes",
                self.limits.max_total_bytes
            );
        }
        Ok(())
    }
}

fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn content_type(relative: &str) -> &'static str {
    let extension = relative.rsplit_once('.').map(|(_, ext)| ext);
    match extension.map(str::to_ascii_lowercase).as_deref() {
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("txt") => "text/plain; charset=utf-8",
        Some("md") => "text/markdown; charset=utf-8",
        Some("json") => "application/json",
        Some("xml") => "application/xml",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpg" | "jpeg") => "image/jpeg",
        Some("gif") => "image/gif",
        Some("ico") => "image/x-icon",
        Some("webp") => "image/webp",
        Some("avif") => "image/avif",
        Some("woff") => "font/woff",
        Some("woff2") => "font/woff2",
        Some("ttf") => "font/ttf",
        Some("pdf") => "application/pdf",
        Some("wasm") => "application/wasm",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn test_limits() -> WebLimits {
        WebLimits {
            max_files: 4,
            max_file_bytes: 8,
            max_total_bytes: 12,
        }
    }

    #[test]
    fn loads_nested_and_well_known_files() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path();
        fs::write(root.join("index.html"), "<h1>{{hostname}}</h1>").unwrap();
        fs::create_dir_all(root.join(".well-known")).unwrap();
        fs::write(root.join(".well-known/security.txt"), "policy").unwrap();
        fs::create_dir_all(root.join("assets")).unwrap();
        fs::write(root.join("assets/data.bin"), [0_u8, 1, 2, 255]).unwrap();

        let snapshot = WebSnapshot::load(root).unwrap();
        assert_eq!(snapshot.index_html(), Some("<h1>{{hostname}}</h1>"));
        assert!(snapshot.get("index.html").is_none());
        let security = snapshot
            .get(".well-known/security.txt")
            .expect("security.txt");
        assert_eq!(security.bytes.as_ref(), b"policy");
        assert_eq!(security.content_type, "text/plain; charset=utf-8");
        let binary = snapshot.get("assets/data.bin").expect("data.bin");
        assert_eq!(binary.bytes.as_ref(), [0_u8, 1, 2, 255]);
        assert_eq!(binary.content_type, "application/octet-stream");
        assert!(snapshot.get("missing.txt").is_none());
    }

    #[test]
    fn content_types_follow_extensions() {
        assert_eq!(content_type("a/b.HTML"), "text/html; charset=utf-8");
        assert_eq!(content_type("app.js"), "text/javascript; charset=utf-8");
        assert_eq!(content_type("img.PNG"), "image/png");
        assert_eq!(content_type("no-extension"), "application/octet-stream");
        assert_eq!(
            content_type(".well-known/security.txt"),
            "text/plain; charset=utf-8"
        );
    }

    #[test]
    fn rejects_missing_root_and_file_root() {
        let directory = tempfile::tempdir().unwrap();
        assert!(WebSnapshot::load(&directory.path().join("missing")).is_err());
        let file = directory.path().join("file.txt");
        fs::write(&file, "x").unwrap();
        assert!(WebSnapshot::load(&file).is_err());
    }

    #[test]
    fn enforces_file_and_total_limits() {
        let oversized = tempfile::tempdir().unwrap();
        fs::write(oversized.path().join("big.txt"), "123456789").unwrap();
        assert!(
            WebSnapshot::load_with_limits(oversized.path(), test_limits(), LoadMode::Full).is_err()
        );

        let total = tempfile::tempdir().unwrap();
        fs::write(total.path().join("a.txt"), "123456").unwrap();
        fs::write(total.path().join("b.txt"), "1234567").unwrap();
        assert!(
            WebSnapshot::load_with_limits(total.path(), test_limits(), LoadMode::Full).is_err()
        );
    }

    #[test]
    fn fingerprint_detects_content_changes() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("a.txt"), "one").unwrap();
        let before = WebSnapshot::fingerprint_of(directory.path()).unwrap();
        let snapshot = WebSnapshot::load(directory.path()).unwrap();
        assert_eq!(snapshot.fingerprint(), &before);
        fs::write(directory.path().join("a.txt"), "one-two").unwrap();
        let after = WebSnapshot::fingerprint_of(directory.path()).unwrap();
        assert_ne!(before, after);
    }

    #[test]
    fn root_without_index_loads() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("robots.txt"), "x").unwrap();
        let snapshot = WebSnapshot::load(directory.path()).unwrap();
        assert!(snapshot.index_html().is_none());
    }

    #[test]
    fn validate_mode_enforces_limits_without_loading() {
        let oversized = tempfile::tempdir().unwrap();
        fs::write(oversized.path().join("big.txt"), "123456789").unwrap();
        assert!(WebSnapshot::validate_with_limits(oversized.path(), test_limits()).is_err());

        let bad_index = tempfile::tempdir().unwrap();
        fs::write(bad_index.path().join("index.html"), [0xff_u8]).unwrap();
        assert!(WebSnapshot::validate_with_limits(bad_index.path(), test_limits()).is_err());

        let valid = tempfile::tempdir().unwrap();
        fs::write(valid.path().join("a.txt"), "ok").unwrap();
        WebSnapshot::validate_with_limits(valid.path(), test_limits()).unwrap();
    }

    #[test]
    fn rejects_non_utf8_index() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("index.html"), [0xff_u8]).unwrap();
        assert!(WebSnapshot::load(directory.path()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_inside_root_loads_and_escape_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("real.txt"), "real").unwrap();
        std::os::unix::fs::symlink("real.txt", root.join("link.txt")).unwrap();
        let snapshot = WebSnapshot::load(&root).unwrap();
        assert_eq!(
            snapshot.get("link.txt").expect("link").bytes.as_ref(),
            b"real"
        );

        let outside = directory.path().join("outside.txt");
        fs::write(&outside, "secret").unwrap();
        std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();
        assert!(WebSnapshot::load(&root).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn directory_alias_loads_and_ancestor_cycle_is_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().join("root");
        fs::create_dir_all(root.join("real")).unwrap();
        fs::write(root.join("real/page.txt"), "page").unwrap();
        std::os::unix::fs::symlink("real", root.join("alias")).unwrap();
        let snapshot = WebSnapshot::load(&root).unwrap();
        assert_eq!(
            snapshot
                .get("alias/page.txt")
                .expect("alias page")
                .bytes
                .as_ref(),
            b"page"
        );
        assert_eq!(
            snapshot
                .get("real/page.txt")
                .expect("real page")
                .bytes
                .as_ref(),
            b"page"
        );

        std::os::unix::fs::symlink(&root, root.join("real/loop")).unwrap();
        assert!(WebSnapshot::load(&root).is_err());
    }
}
