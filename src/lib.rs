// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-backup-deduplication: content-defined chunking +
//! content-addressed chunk store (restic/borg-style, no deps).
//!
//! Files are split with a gear-hash CDC (FastCDC-style rolling
//! fingerprint, ~10KB average chunks, 2KB min / 64KB max), each chunk
//! SHA-256'd and stored once under `<repo>/chunks/<hh>/<hex>`.
//! Manifests (`<repo>/manifests/<name>.tsv`) record per-file chunk hash
//! lists, so identical chunks across files/snapshots are stored once.
//!
//! Env overrides: `SIGMAOS_DEDUP_NOW`, `SIGMAOS_DEDUP_REPO`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

// ================= SHA-256 (pure Rust) =================

const SHA_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn rotr(x: u32, n: u32) -> u32 {
    x.rotate_right(n)
}

/// SHA-256 of `data` → 32 bytes.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    // padded message
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = data.to_vec();
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());
    for block in msg.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
            let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA_K[i])
                .wrapping_add(w[i]);
            let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, v) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
    }
    out
}

/// Hex SHA-256.
pub fn sha256_hex(data: &[u8]) -> String {
    sha256(data).iter().map(|b| format!("{b:02x}")).collect()
}

// ================= gear CDC =================

const GEAR_SEED: u64 = 0x9e3779b97f4a7c15;

/// Deterministic 256-entry gear table (splitmix64 stream).
fn gear_table() -> [u64; 256] {
    let mut t = [0u64; 256];
    let mut x = GEAR_SEED;
    for slot in t.iter_mut() {
        // splitmix64
        x = x.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        *slot = z ^ (z >> 31);
    }
    t
}

const CHUNK_MIN: usize = 2048;
const CHUNK_MAX: usize = 65536;
const CHUNK_MASK: u64 = 0x1fff; // ~8KiB average boundary probability

/// Content-defined chunk boundaries of `data` → (start,end) ranges.
/// Gear-hash rolling fingerprint; boundary when `(fp & MASK) == 0`
/// after CHUNK_MIN, forced at CHUNK_MAX.
pub fn cdc_chunks(data: &[u8]) -> Vec<(usize, usize)> {
    if data.is_empty() {
        return Vec::new();
    }
    if data.len() <= CHUNK_MIN {
        return vec![(0, data.len())];
    }
    let gear = gear_table();
    let mut chunks = Vec::new();
    let mut start = 0usize;
    let mut fp: u64 = 0;
    let mut i = 0usize;
    while i < data.len() {
        fp = fp.wrapping_shl(1).wrapping_add(gear[data[i] as usize]);
        let len = i + 1 - start;
        if len >= CHUNK_MIN && ((fp & CHUNK_MASK) == 0 || len >= CHUNK_MAX) {
            chunks.push((start, i + 1));
            start = i + 1;
            fp = 0;
        }
        i += 1;
    }
    if start < data.len() {
        chunks.push((start, data.len()));
    }
    chunks
}

// ================= repo layout =================

/// Repo root helpers.
pub fn chunks_dir(repo: &Path) -> PathBuf {
    repo.join("chunks")
}

pub fn manifests_dir(repo: &Path) -> PathBuf {
    repo.join("manifests")
}

/// Path of a chunk payload: `chunks/<hh>/<hex>`.
pub fn chunk_path(repo: &Path, hash_hex: &str) -> PathBuf {
    chunks_dir(repo).join(&hash_hex[..2]).join(hash_hex)
}

// ================= manifests =================

/// One file's chunk list inside a manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileRecord {
    /// Relative path.
    pub path: String,
    /// File size.
    pub size: u64,
    /// Chunk hashes in order.
    pub chunks: Vec<String>,
}

/// A backup manifest.
#[derive(Debug, Clone, PartialEq)]
pub struct Manifest {
    /// Manifest name.
    pub name: String,
    /// Source root it was taken from.
    pub source: String,
    /// File records.
    pub files: Vec<FileRecord>,
}

/// Render manifest TSV:
/// `M\t<name>\t<source>` header, then `F\t<path>\t<size>\t<h1>,<h2>,...`
pub fn render_manifest(m: &Manifest) -> String {
    let mut s = String::new();
    s.push_str(&format!("M\t{}\t{}\n", m.name, m.source));
    for f in &m.files {
        s.push_str(&format!(
            "F\t{}\t{}\t{}\n",
            f.path,
            f.size,
            f.chunks.join(",")
        ));
    }
    s
}

/// Parse manifest TSV.
pub fn parse_manifest(text: &str) -> io::Result<Manifest> {
    let mut name = String::new();
    let mut source = String::new();
    let mut files = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let mut it = line.split('\t');
        match it.next() {
            Some("M") => {
                name = it.next().unwrap_or("").to_string();
                source = it.next().unwrap_or("").to_string();
            }
            Some("F") => {
                let path = it.next().unwrap_or("").to_string();
                let size = it.next().unwrap_or("0").parse().unwrap_or(0);
                let hashes = it.next().unwrap_or("");
                let chunks: Vec<String> = if hashes.is_empty() {
                    Vec::new()
                } else {
                    hashes.split(',').map(|s| s.to_string()).collect()
                };
                files.push(FileRecord { path, size, chunks });
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("bad manifest line {}: {line}", i + 1),
                ));
            }
        }
    }
    if name.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "no M header"));
    }
    Ok(Manifest {
        name,
        source,
        files,
    })
}

/// Manifest path.
pub fn manifest_path(repo: &Path, name: &str) -> PathBuf {
    manifests_dir(repo).join(format!("{name}.tsv"))
}

/// List manifest names sorted.
pub fn list_manifests(repo: &Path) -> io::Result<Vec<String>> {
    let mut names = Vec::new();
    match fs::read_dir(manifests_dir(repo)) {
        Ok(entries) => {
            for e in entries.flatten() {
                let p = e.path();
                if p.extension().is_some_and(|x| x == "tsv") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        names.push(stem.to_string());
                    }
                }
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    names.sort();
    Ok(names)
}

/// Load a manifest by name.
pub fn load_manifest(repo: &Path, name: &str) -> io::Result<Manifest> {
    if name.contains('/') || name.contains("..") {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad manifest name",
        ));
    }
    parse_manifest(&fs::read_to_string(manifest_path(repo, name))?)
}

// ================= backup =================

/// Stats from a backup run.
#[derive(Debug, Default)]
pub struct BackupStats {
    /// Files processed.
    pub files: usize,
    /// Total bytes scanned.
    pub bytes_scanned: u64,
    /// Chunks stored (new unique).
    pub chunks_stored: usize,
    /// Chunk bytes stored.
    pub bytes_stored: u64,
    /// Chunks already present (dedup hits).
    pub chunks_deduped: usize,
}

fn valid_relpath(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\t')
        && !rel.contains('\n')
        && !rel.split('/').any(|c| c == ".." || c.is_empty())
}

/// Recursively collect regular files under `src` → (relpath, abspath).
fn collect_files(src: &Path, excludes: &[String]) -> io::Result<Vec<(String, PathBuf)>> {
    let mut out = Vec::new();
    let mut stack = vec![src.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for e in fs::read_dir(&dir)?.flatten() {
            let p = e.path();
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(p);
            } else if ft.is_file() {
                let Ok(rel) = p.strip_prefix(src) else {
                    continue;
                };
                let rel = rel.to_string_lossy().replace('\\', "/");
                if excludes.iter().any(|ex| rel.contains(ex.as_str())) {
                    continue;
                }
                if valid_relpath(&rel) {
                    out.push((rel, p));
                }
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Store a chunk if absent; returns (hex_hash, was_new).
fn store_chunk(repo: &Path, data: &[u8]) -> io::Result<(String, bool)> {
    let hash = sha256_hex(data);
    let dst = chunk_path(repo, &hash);
    if dst.exists() {
        return Ok((hash, false));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    // write via temp+rename for crash safety
    let tmp = dst.with_extension("tmp");
    fs::write(&tmp, data)?;
    fs::rename(&tmp, &dst)?;
    Ok((hash, true))
}

/// Run a dedup backup of `src` into `repo` under manifest `name`.
pub fn backup(
    src: &Path,
    repo: &Path,
    name: &str,
    excludes: &[String],
) -> io::Result<(Manifest, BackupStats)> {
    if name.contains('/') || name.contains("..") || name.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "bad manifest name",
        ));
    }
    fs::create_dir_all(chunks_dir(repo))?;
    fs::create_dir_all(manifests_dir(repo))?;
    let files = collect_files(src, excludes)?;
    let mut stats = BackupStats::default();
    let mut records = Vec::with_capacity(files.len());
    let mut buf = Vec::new();
    for (rel, path) in &files {
        let data = fs::read(path)?;
        stats.files += 1;
        stats.bytes_scanned += data.len() as u64;
        let mut hashes = Vec::new();
        for (s, e) in cdc_chunks(&data) {
            buf.clear();
            buf.extend_from_slice(&data[s..e]);
            let (hex, is_new) = store_chunk(repo, &buf)?;
            if is_new {
                stats.chunks_stored += 1;
                stats.bytes_stored += (e - s) as u64;
            } else {
                stats.chunks_deduped += 1;
            }
            hashes.push(hex);
        }
        records.push(FileRecord {
            path: rel.clone(),
            size: data.len() as u64,
            chunks: hashes,
        });
    }
    let m = Manifest {
        name: name.to_string(),
        source: src.display().to_string(),
        files: records,
    };
    fs::write(manifest_path(repo, name), render_manifest(&m))?;
    Ok((m, stats))
}

/// Timestamp for auto-named manifests.
pub fn timestamp() -> String {
    if let Ok(t) = std::env::var("SIGMAOS_DEDUP_NOW") {
        return t;
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    civil(secs)
}

fn civil(secs: u64) -> String {
    let days = secs / 86400;
    let rem = secs % 86400;
    let (h, m, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days as i64 + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let yr = if mo <= 2 { y + 1 } else { y };
    format!("{yr:04}{mo:02}{d:02}-{h:02}{m:02}{s:02}")
}

// ================= restore / verify / gc =================

/// Restore a manifest into `dest`.
pub fn restore(repo: &Path, name: &str, dest: &Path) -> io::Result<usize> {
    let m = load_manifest(repo, name)?;
    fs::create_dir_all(dest)?;
    let mut n = 0;
    for f in &m.files {
        if !valid_relpath(&f.path) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsafe path in manifest: {}", f.path),
            ));
        }
        let out = dest.join(&f.path);
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut w = fs::File::create(&out)?;
        let mut written = 0u64;
        for h in &f.chunks {
            let p = chunk_path(repo, h);
            let mut data = Vec::new();
            fs::File::open(&p)
                .map_err(|e| io::Error::new(e.kind(), format!("missing chunk {h}: {e}")))?
                .read_to_end(&mut data)?;
            w.write_all(&data)?;
            written += data.len() as u64;
        }
        if written != f.size {
            return Err(io::Error::other(format!(
                "size mismatch for {}: {} != {}",
                f.path, written, f.size
            )));
        }
        n += 1;
    }
    Ok(n)
}

/// Verify a manifest: all chunks exist; returns (chunks_ok, chunks_missing).
pub fn verify(repo: &Path, name: &str) -> io::Result<(usize, usize)> {
    let m = load_manifest(repo, name)?;
    let mut ok = 0;
    let mut missing = 0;
    let mut seen = BTreeSet::new();
    for f in &m.files {
        for h in &f.chunks {
            if !seen.insert(h.clone()) {
                continue;
            }
            if chunk_path(repo, h).exists() {
                ok += 1;
            } else {
                missing += 1;
            }
        }
    }
    Ok((ok, missing))
}

/// Garbage-collect unreferenced chunks across all manifests.
/// Returns (chunks_deleted, bytes_freed).
pub fn gc(repo: &Path) -> io::Result<(usize, u64)> {
    let mut referenced: BTreeSet<String> = BTreeSet::new();
    for name in list_manifests(repo)? {
        let m = load_manifest(repo, &name)?;
        for f in &m.files {
            for h in &f.chunks {
                referenced.insert(h.clone());
            }
        }
    }
    let mut deleted = 0usize;
    let mut freed = 0u64;
    // walk chunks dir
    let cdir = chunks_dir(repo);
    let mut stack = vec![cdir.clone()];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(hex) = p.file_name().and_then(|s| s.to_str()) {
                if !referenced.contains(hex) {
                    freed += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
                    let _ = fs::remove_file(&p);
                    deleted += 1;
                }
            }
        }
    }
    // remove empty chunk prefix dirs
    if let Ok(entries) = fs::read_dir(&cdir) {
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir()
                && fs::read_dir(&p)
                    .map(|mut i| i.next().is_none())
                    .unwrap_or(false)
            {
                let _ = fs::remove_dir(&p);
            }
        }
    }
    Ok((deleted, freed))
}

/// Repo status: manifest count, chunk count, total chunk bytes.
pub fn status(repo: &Path) -> io::Result<(usize, usize, u64)> {
    let manifests = list_manifests(repo)?.len();
    let mut chunks = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![chunks_dir(repo)];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                chunks += 1;
                bytes += fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            }
        }
    }
    Ok((manifests, chunks, bytes))
}

/// Dedup stats summary for a manifest (unique vs total chunk refs).
pub fn manifest_stats(repo: &Path, name: &str) -> io::Result<(usize, usize)> {
    let m = load_manifest(repo, name)?;
    let mut total = 0usize;
    let mut unique = BTreeSet::new();
    for f in &m.files {
        total += f.chunks.len();
        for h in &f.chunks {
            unique.insert(h.clone());
        }
    }
    Ok((total, unique.len()))
}

/// Per-file listing for a manifest.
pub fn files_of(repo: &Path, name: &str) -> io::Result<Vec<FileRecord>> {
    Ok(load_manifest(repo, name)?.files)
}

/// Chunk listing of repo grouped by prefix (for `chunks` cmd).
pub fn chunk_listing(repo: &Path) -> io::Result<BTreeMap<String, usize>> {
    let mut map = BTreeMap::new();
    let mut stack = vec![chunks_dir(repo)];
    while let Some(d) = stack.pop() {
        let Ok(entries) = fs::read_dir(&d) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else if let Some(hex) = p.file_name().and_then(|s| s.to_str()) {
                let prefix = hex[..2].to_string();
                *map.entry(prefix).or_insert(0) += 1;
            }
        }
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn sha256_known_vectors() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"hello world"),
            "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
        );
    }

    #[test]
    fn cdc_basic_properties() {
        // empty + tiny
        assert!(cdc_chunks(&[]).is_empty());
        assert_eq!(cdc_chunks(b"tiny"), vec![(0, 4)]);
        // large pseudo-random data → multiple chunks, all within bounds
        // (xorshift64 stream — periodic data would be degenerate for CDC)
        let mut state = 0x1234_5678_9abc_def0u64;
        let data: Vec<u8> = (0..200_000)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let chunks = cdc_chunks(&data);
        assert!(chunks.len() > 5);
        let mut covered = 0;
        for (s, e) in &chunks {
            assert!(e > s);
            assert!(e - s <= CHUNK_MAX);
            covered += e - s;
        }
        assert_eq!(covered, data.len());
        // boundaries contiguous
        for w in chunks.windows(2) {
            assert_eq!(w[0].1, w[1].0);
        }
    }

    #[test]
    fn cdc_deterministic() {
        let data: Vec<u8> = (0..50_000).map(|i| (i % 251) as u8).collect();
        assert_eq!(cdc_chunks(&data), cdc_chunks(&data));
    }

    #[test]
    fn manifest_roundtrip() {
        let m = Manifest {
            name: "snap1".into(),
            source: "/src".into(),
            files: vec![FileRecord {
                path: "a/b.txt".into(),
                size: 10,
                chunks: vec!["aa".into(), "bb".into()],
            }],
        };
        let parsed = parse_manifest(&render_manifest(&m)).unwrap();
        assert_eq!(parsed, m);
    }

    #[test]
    fn backup_dedup_restore_e2e() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("sigmaos-dedup-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let repo = root.join("repo");
        let out = root.join("out");
        fs::create_dir_all(&src).unwrap();

        // file A: 100KB pseudo-random; file B: same content (full dedup)
        let mut st = 0xdead_beef_cafe_f00du64;
        let patterned: Vec<u8> = (0..100_000)
            .map(|_| {
                st ^= st << 13;
                st ^= st >> 7;
                st ^= st << 17;
                st as u8
            })
            .collect();
        fs::write(src.join("a.bin"), &patterned).unwrap();
        fs::write(src.join("b.bin"), &patterned).unwrap();
        // file C: shares first half with A (partial dedup)
        let mut c = patterned[..50_000].to_vec();
        c.extend_from_slice(b"TAIL-DIFFERENT");
        fs::write(src.join("c.bin"), &c).unwrap();

        std::env::set_var("SIGMAOS_DEDUP_NOW", "20240101-000000");
        let (_m, stats) = backup(&src, &repo, "snap1", &[]).unwrap();
        assert_eq!(stats.files, 3);
        // b.bin should be 100% dedup hits
        assert!(stats.chunks_deduped > 0);
        assert!(stats.chunks_stored < stats.chunks_deduped + stats.chunks_stored);

        // restore and compare
        restore(&repo, "snap1", &out).unwrap();
        assert_eq!(fs::read(out.join("a.bin")).unwrap(), patterned);
        assert_eq!(fs::read(out.join("b.bin")).unwrap(), patterned);
        assert_eq!(fs::read(out.join("c.bin")).unwrap(), c);

        // second backup after small change → almost all dedup
        std::thread::sleep(std::time::Duration::from_millis(10));
        let mut patterned2 = patterned.clone();
        patterned2[500] ^= 0xff; // single-byte change → only ~1-2 chunks differ
        fs::write(src.join("a.bin"), &patterned2).unwrap();
        std::env::set_var("SIGMAOS_DEDUP_NOW", "20240101-010000");
        let (_, stats2) = backup(&src, &repo, "snap2", &[]).unwrap();
        // snap2 stores far fewer new chunks than snap1
        assert!(stats2.chunks_stored < stats.chunks_stored);
        assert!(stats2.chunks_deduped > stats2.chunks_stored);

        restore(&repo, "snap2", &root.join("out2")).unwrap();
        assert_eq!(fs::read(root.join("out2/a.bin")).unwrap(), patterned2);

        // verify + gc keeps everything (both manifests reference chunks)
        let (ok, missing) = verify(&repo, "snap2").unwrap();
        assert_eq!(missing, 0);
        assert!(ok > 0);
        let (del, _) = gc(&repo).unwrap();
        assert_eq!(del, 0); // nothing unreferenced

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn gc_removes_orphans() {
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let root = std::env::temp_dir().join(format!("sigmaos-dedup-gc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let src = root.join("src");
        let repo = root.join("repo");
        fs::create_dir_all(&src).unwrap();
        fs::write(src.join("x"), b"orphan-me").unwrap();
        backup(&src, &repo, "s1", &[]).unwrap();
        // write a stray chunk manually
        let stray = repo.join("chunks/ff/deadbeef");
        fs::create_dir_all(stray.parent().unwrap()).unwrap();
        fs::write(&stray, b"junk").unwrap();
        let (del, freed) = gc(&repo).unwrap();
        assert_eq!(del, 1);
        assert_eq!(freed, 4);
        assert!(!stray.exists());
        let _ = fs::remove_dir_all(&root);
    }
}
