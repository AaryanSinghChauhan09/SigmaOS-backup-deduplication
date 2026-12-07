//! SigmaOS-backup-deduplication — CLI over the chunk store.
//!
//! Commands:
//!   backup <src> <repo> [name] [--exclude PAT]...   dedup backup
//!   restore <repo> <manifest> <dest>                restore
//!   verify <repo> <manifest>                        verify chunks
//!   list <repo>                                     list manifests
//!   files <repo> <manifest>                         list files+chunks
//!   status <repo>                                   repo stats
//!   chunks <repo>                                   chunk count by prefix
//!   gc <repo>                                       delete unreferenced chunks
//!
//! `repo` defaults to $SIGMAOS_DEDUP_REPO or
//! ~/.local/share/sigmaos/backup-dedup/repo.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use backup_deduplication::{
    backup, chunk_listing, files_of, gc, list_manifests, manifest_stats, restore, status,
    timestamp, verify,
};

fn fail(msg: impl std::fmt::Display) -> ExitCode {
    eprintln!("sigmaos-dedup: {msg}");
    ExitCode::from(1)
}

fn usage() -> ExitCode {
    eprintln!("usage: sigmaos-dedup <backup|restore|verify|list|files|status|chunks|gc> ...");
    ExitCode::from(2)
}

fn default_repo() -> PathBuf {
    std::env::var("SIGMAOS_DEDUP_REPO")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            std::env::var("HOME")
                .map(|h| PathBuf::from(h).join(".local/share/sigmaos/backup-dedup/repo"))
                .unwrap_or_else(|_| PathBuf::from("/tmp/sigmaos-dedup-repo"))
        })
}

/// Extract --exclude PAT / --exclude=PAT pairs from args.
fn excludes_of(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if let Some(v) = args[i].strip_prefix("--exclude=") {
            out.push(v.to_string());
            i += 1;
        } else if args[i] == "--exclude" {
            if let Some(v) = args.get(i + 1) {
                out.push(v.clone());
                i += 2;
            } else {
                i += 1;
            }
        } else {
            i += 1;
        }
    }
    out
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first() else {
        return usage();
    };
    match cmd.as_str() {
        "backup" => {
            let (Some(src), Some(repo_s)) = (args.get(1), args.get(2)) else {
                return usage();
            };
            // optional manifest name = first positional after repo that
            // isn't an --exclude flag or its value
            let mut name = None;
            let mut i = 3;
            while i < args.len() {
                match args[i].as_str() {
                    "--exclude" => i += 2,
                    a if a.starts_with("--exclude=") => i += 1,
                    a if a.starts_with("--") => i += 1,
                    a => {
                        name = Some(a.to_string());
                        break;
                    }
                }
            }
            let name = name.unwrap_or_else(timestamp);
            let excludes = excludes_of(&args);
            match backup(Path::new(src), Path::new(repo_s), &name, &excludes) {
                Ok((m, stats)) => {
                    println!(
                        "{}: {} files, {} scanned, {} chunks stored ({} B), {} deduped",
                        m.name,
                        stats.files,
                        stats.bytes_scanned,
                        stats.chunks_stored,
                        stats.bytes_stored,
                        stats.chunks_deduped
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("backup failed: {e}")),
            }
        }
        "restore" => {
            let (Some(repo_s), Some(name), Some(dest)) = (args.get(1), args.get(2), args.get(3))
            else {
                return usage();
            };
            match restore(Path::new(repo_s), name, Path::new(dest)) {
                Ok(n) => {
                    println!("restored {n} files -> {dest}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("restore failed: {e}")),
            }
        }
        "verify" => {
            let (Some(repo_s), Some(name)) = (args.get(1), args.get(2)) else {
                return usage();
            };
            match verify(Path::new(repo_s), name) {
                Ok((ok, missing)) => {
                    println!("{ok} chunks ok, {missing} missing");
                    if missing == 0 {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => fail(format!("verify failed: {e}")),
            }
        }
        "list" => {
            let repo = args.get(1).map(PathBuf::from).unwrap_or_else(default_repo);
            match list_manifests(&repo) {
                Ok(names) => {
                    for n in names {
                        match manifest_stats(&repo, &n) {
                            Ok((total, unique)) => {
                                println!("{n}\t{total} chunk-refs\t{unique} unique")
                            }
                            Err(_) => println!("{n}"),
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("cannot list: {e}")),
            }
        }
        "files" => {
            let (Some(repo_s), Some(name)) = (args.get(1), args.get(2)) else {
                return usage();
            };
            match files_of(Path::new(repo_s), name) {
                Ok(files) => {
                    for f in files {
                        println!("{}\t{} B\t{} chunks", f.path, f.size, f.chunks.len());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("cannot list files: {e}")),
            }
        }
        "status" => {
            let repo = args.get(1).map(PathBuf::from).unwrap_or_else(default_repo);
            match status(&repo) {
                Ok((manifests, chunks, bytes)) => {
                    println!("manifests: {manifests}");
                    println!("chunks:    {chunks}");
                    println!("chunk bytes:{bytes}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("status failed: {e}")),
            }
        }
        "chunks" => {
            let repo = args.get(1).map(PathBuf::from).unwrap_or_else(default_repo);
            match chunk_listing(&repo) {
                Ok(map) => {
                    let total: usize = map.values().sum();
                    for (prefix, n) in map {
                        println!("{prefix}*: {n}");
                    }
                    println!("total: {total}");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("chunks failed: {e}")),
            }
        }
        "gc" => {
            let repo = args.get(1).map(PathBuf::from).unwrap_or_else(default_repo);
            match gc(&repo) {
                Ok((deleted, freed)) => {
                    println!("deleted {deleted} chunks, freed {freed} bytes");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(format!("gc failed: {e}")),
            }
        }
        _ => usage(),
    }
}
