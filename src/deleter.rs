use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use crate::model::{DeleteMode, DeleteReport, DeleteTarget};

const RECYCLE_BATCH_SIZE: usize = 64;
const VERIFY_BUF_SIZE: usize = 65536;

fn compute_blake3_hex(path: &Path, cancel: &AtomicBool) -> std::io::Result<Option<String>> {
    let mut file = File::open(path)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; VERIFY_BUF_SIZE];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(Some(hasher.finalize().to_hex().to_string()))
}

enum ValidationOutcome {
    Valid,
    Cancelled,
    Rejected(String),
}

fn verify_peer_intact(
    peer: &Path,
    expected_size: u64,
    expected_hash: &str,
    verified_peers: &mut HashMap<(PathBuf, String), bool>,
    cancel: &AtomicBool,
) -> Option<bool> {
    let key = (peer.to_path_buf(), expected_hash.to_string());
    if let Some(&cached) = verified_peers.get(&key) {
        return Some(cached);
    }

    let ok = match std::fs::symlink_metadata(peer) {
        Ok(m) if !m.file_type().is_symlink() && m.file_type().is_file() && m.len() == expected_size => {
            match compute_blake3_hex(peer, cancel) {
                Ok(Some(actual_hash)) => actual_hash == expected_hash,
                Ok(None) => return None,
                Err(_) => false,
            }
        }
        _ => false,
    };

    verified_peers.insert(key, ok);
    Some(ok)
}

fn validate_target(
    target: &DeleteTarget,
    verified_peers: &mut HashMap<(PathBuf, String), bool>,
    cancel: &AtomicBool,
) -> ValidationOutcome {
    if cancel.load(Ordering::Relaxed) {
        return ValidationOutcome::Cancelled;
    }

    let meta = match std::fs::symlink_metadata(&target.path) {
        Ok(m) => m,
        Err(e) => return ValidationOutcome::Rejected(format!("No accesible: {e}")),
    };

    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return ValidationOutcome::Rejected(
            "Omitido: la ruta ya no es un archivo regular".to_string(),
        );
    }

    if meta.len() != target.expected_size {
        return ValidationOutcome::Rejected(
            "Omitido: el tamaño del archivo cambió tras el escaneo".to_string(),
        );
    }

    if meta.modified().ok() != target.expected_modified {
        match compute_blake3_hex(&target.path, cancel) {
            Ok(Some(actual_hash)) => {
                if actual_hash != target.expected_hash {
                    return ValidationOutcome::Rejected(
                        "Omitido: el contenido del archivo cambió tras el escaneo".to_string(),
                    );
                }
            }
            Ok(None) => return ValidationOutcome::Cancelled,
            Err(e) => {
                return ValidationOutcome::Rejected(format!(
                    "No se pudo verificar contenido: {e}"
                ));
            }
        }
    }

    if !target.allow_delete_all {
        let mut has_intact_peer = false;
        for peer in target.unselected_peers.iter() {
            match verify_peer_intact(
                peer,
                target.expected_size,
                &target.expected_hash,
                verified_peers,
                cancel,
            ) {
                Some(true) => {
                    has_intact_peer = true;
                    break;
                }
                Some(false) => continue,
                None => return ValidationOutcome::Cancelled,
            }
        }
        if !has_intact_peer {
            return ValidationOutcome::Rejected(
                "Omitido por seguridad: ninguna copia conservada conserva el contenido original intacto"
                    .to_string(),
            );
        }
    }

    ValidationOutcome::Valid
}

pub fn delete_files(
    targets: Vec<DeleteTarget>,
    mode: DeleteMode,
    progress: &Arc<AtomicUsize>,
    cancel: &Arc<AtomicBool>,
) -> DeleteReport {
    delete_files_impl(
        targets,
        mode,
        progress,
        cancel,
        |paths| trash::delete_all(paths).map_err(|e| e.to_string()),
        |path| trash::delete(path).map_err(|e| e.to_string()),
        |_| {},
    )
}

fn delete_files_impl<FA, FO, FV>(
    targets: Vec<DeleteTarget>,
    mode: DeleteMode,
    progress: &Arc<AtomicUsize>,
    cancel: &Arc<AtomicBool>,
    mut delete_all_fn: FA,
    mut delete_one_fn: FO,
    mut after_validate: FV,
) -> DeleteReport
where
    FA: FnMut(&[&Path]) -> Result<(), String>,
    FO: FnMut(&Path) -> Result<(), String>,
    FV: FnMut(usize),
{
    let mut deleted_paths = Vec::new();
    let mut freed_bytes = 0u64;
    let mut errors = Vec::new();
    let mut processed = 0usize;
    let mut cancelled = false;
    let mut verified_peers: HashMap<(PathBuf, String), bool> = HashMap::new();

    match mode {
        DeleteMode::Permanent => {
            for target in targets {
                match validate_target(&target, &mut verified_peers, cancel) {
                    ValidationOutcome::Cancelled => {
                        cancelled = true;
                        break;
                    }
                    ValidationOutcome::Rejected(err) => {
                        errors.push((target.path, err));
                    }
                    ValidationOutcome::Valid => match std::fs::remove_file(&target.path) {
                        Ok(()) => {
                            freed_bytes = freed_bytes.saturating_add(target.expected_size);
                            deleted_paths.push(target.path);
                        }
                        Err(err) => {
                            errors.push((target.path, err.to_string()));
                        }
                    },
                }
                processed += 1;
                progress.store(processed, Ordering::Relaxed);
                after_validate(processed);
            }
        }
        DeleteMode::RecycleBin => {
            for chunk in targets.chunks(RECYCLE_BATCH_SIZE) {
                if cancel.load(Ordering::Relaxed) {
                    cancelled = true;
                    break;
                }

                let mut valid_batch: Vec<(PathBuf, u64)> = Vec::with_capacity(chunk.len());
                for (i, target) in chunk.iter().enumerate() {
                    match validate_target(target, &mut verified_peers, cancel) {
                        ValidationOutcome::Cancelled => {
                            cancelled = true;
                            break;
                        }
                        ValidationOutcome::Rejected(err) => {
                            errors.push((target.path.clone(), err));
                            processed += 1;
                            progress.store(processed, Ordering::Relaxed);
                        }
                        ValidationOutcome::Valid => {
                            valid_batch.push((target.path.clone(), target.expected_size));
                        }
                    }
                    after_validate(i);
                }

                if cancelled {
                    break;
                }
                if valid_batch.is_empty() {
                    continue;
                }

                let paths_only: Vec<&Path> = valid_batch.iter().map(|(p, _)| p.as_path()).collect();
                match delete_all_fn(&paths_only) {
                    Ok(()) => {
                        let batch_len = valid_batch.len();
                        for (path, size) in valid_batch {
                            freed_bytes = freed_bytes.saturating_add(size);
                            deleted_paths.push(path);
                        }
                        processed += batch_len;
                        progress.store(processed, Ordering::Relaxed);
                    }
                    Err(_) => {
                        // Reconcile already-recycled files even if cancelled mid-batch
                        for (path, size) in valid_batch {
                            match std::fs::symlink_metadata(&path) {
                                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                                    freed_bytes = freed_bytes.saturating_add(size);
                                    deleted_paths.push(path);
                                    processed += 1;
                                    progress.store(processed, Ordering::Relaxed);
                                    continue;
                                }
                                _ => {}
                            }
                            if cancel.load(Ordering::Relaxed) {
                                cancelled = true;
                                continue;
                            }
                            match delete_one_fn(&path) {
                                Ok(()) => {
                                    freed_bytes = freed_bytes.saturating_add(size);
                                    deleted_paths.push(path);
                                }
                                Err(err) => {
                                    errors.push((path, err));
                                }
                            }
                            processed += 1;
                            progress.store(processed, Ordering::Relaxed);
                        }
                    }
                }

                if cancelled {
                    break;
                }
            }
        }
    }

    DeleteReport {
        deleted_paths,
        freed_bytes,
        errors,
        mode,
        cancelled,
    }
}

#[cfg(windows)]
pub fn reveal_in_explorer(path: &Path) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;
    use windows_sys::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows_sys::Win32::UI::Shell::{ILCreateFromPathW, ILFree, SHOpenFolderAndSelectItems};

    let owned_path = path.to_path_buf();

    std::thread::spawn(move || unsafe {
        let target = crate::model::display_clean_path(
            &std::fs::canonicalize(&owned_path).unwrap_or(owned_path),
        );

        let hr = CoInitializeEx(
            ptr::null(),
            (COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
        );
        let com_inited = hr >= 0;
        if com_inited {
            let wide: Vec<u16> = OsStr::new(&target)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            let pidl = ILCreateFromPathW(wide.as_ptr());
            if !pidl.is_null() {
                SHOpenFolderAndSelectItems(pidl as *const _, 0, ptr::null(), 0);
                ILFree(pidl as *const _);
            }
            CoUninitialize();
        }
    });
}

#[cfg(not(windows))]
pub fn reveal_in_explorer(path: &Path) {
    if let Some(parent) = path.parent() {
        let _ = std::process::Command::new("xdg-open").arg(parent).spawn();
    }
}

#[cfg(windows)]
pub fn list_available_drives() -> Vec<PathBuf> {
    use windows_sys::Win32::Storage::FileSystem::GetLogicalDrives;
    let mask = unsafe { GetLogicalDrives() };
    let mut drives = Vec::new();
    for i in 0..26u32 {
        if (mask & (1 << i)) != 0 {
            let letter = (b'A' + i as u8) as char;
            drives.push(PathBuf::from(format!("{letter}:\\")));
        }
    }
    drives
}

#[cfg(not(windows))]
pub fn list_available_drives() -> Vec<PathBuf> {
    vec![PathBuf::from("/")]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn make_target(path: &Path, data: &[u8], peer: Option<&Path>, allow_all: bool) -> DeleteTarget {
        let meta = fs::metadata(path).unwrap();
        DeleteTarget {
            path: path.to_path_buf(),
            expected_size: data.len() as u64,
            expected_modified: meta.modified().ok(),
            expected_hash: blake3::hash(data).to_hex().to_string(),
            allow_delete_all: allow_all,
            unselected_peers: Arc::new(peer.map(|p| vec![p.to_path_buf()]).unwrap_or_default()),
        }
    }

    #[test]
    fn delete_permanent_removes_selected_and_reports_missing() {
        let dir = TempDir::new().unwrap();
        let keep = dir.path().join("keep.txt");
        let remove = dir.path().join("remove.txt");
        let missing = dir.path().join("does_not_exist.txt");

        fs::write(&keep, b"12345").unwrap();
        fs::write(&remove, b"12345").unwrap();

        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let t_remove = make_target(&remove, b"12345", Some(&keep), false);
        let t_missing = DeleteTarget {
            path: missing.clone(),
            expected_size: 5,
            expected_modified: None,
            expected_hash: blake3::hash(b"12345").to_hex().to_string(),
            allow_delete_all: false,
            unselected_peers: Arc::new(vec![keep.clone()]),
        };

        let report = delete_files(
            vec![t_remove, t_missing],
            DeleteMode::Permanent,
            &progress,
            &cancel,
        );

        assert_eq!(report.deleted_paths, vec![remove.clone()]);
        assert_eq!(report.freed_bytes, 5);
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.errors[0].0, missing);
        assert!(!report.cancelled);
        assert!(keep.exists());
        assert!(!remove.exists());
        assert_eq!(progress.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn toctou_skips_size_change_and_missing_peer() {
        let dir = TempDir::new().unwrap();
        let keep = dir.path().join("keep.txt");
        let changed_size = dir.path().join("changed_size.txt");
        let no_peer = dir.path().join("no_peer.txt");
        let allow_all = dir.path().join("allow_all.txt");

        fs::write(&keep, b"hello").unwrap();
        fs::write(&changed_size, b"hello").unwrap();
        fs::write(&no_peer, b"hello").unwrap();
        fs::write(&allow_all, b"hello").unwrap();

        let t_size = make_target(&changed_size, b"hello", Some(&keep), false);
        let missing_peer = dir.path().join("gone_peer.txt");
        let t_no_peer = make_target(&no_peer, b"hello", Some(&missing_peer), false);
        let t_allow_all = make_target(&allow_all, b"hello", None, true);

        fs::write(&changed_size, b"hello modified!").unwrap();

        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let report = delete_files(
            vec![t_size, t_no_peer, t_allow_all],
            DeleteMode::Permanent,
            &progress,
            &cancel,
        );

        assert_eq!(report.deleted_paths, vec![allow_all.clone()]);
        assert_eq!(report.errors.len(), 2);
        assert!(changed_size.exists());
        assert!(no_peer.exists());
        assert!(!allow_all.exists());
    }

    #[test]
    fn toctou_skips_same_size_modified_content() {
        let dir = TempDir::new().unwrap();
        let keep = dir.path().join("keep.txt");
        let edited = dir.path().join("edited.txt");

        fs::write(&keep, b"12345").unwrap();
        fs::write(&edited, b"12345").unwrap();

        let mut target = make_target(&edited, b"12345", Some(&keep), false);
        target.expected_modified = Some(std::time::SystemTime::UNIX_EPOCH);
        fs::write(&edited, b"99999").unwrap();

        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let report = delete_files(vec![target], DeleteMode::Permanent, &progress, &cancel);

        assert!(report.deleted_paths.is_empty());
        assert_eq!(report.errors.len(), 1);
        assert!(edited.exists());
    }

    #[test]
    fn toctou_aborts_when_kept_peer_modified_same_size() {
        let dir = TempDir::new().unwrap();
        let keep = dir.path().join("keep.txt");
        let remove = dir.path().join("remove.txt");

        fs::write(&keep, b"hello").unwrap();
        fs::write(&remove, b"hello").unwrap();

        let target = make_target(&remove, b"hello", Some(&keep), false);
        // Modify the KEPT peer with the EXACT same size
        fs::write(&keep, b"world").unwrap();

        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let report = delete_files(vec![target], DeleteMode::Permanent, &progress, &cancel);

        assert!(report.deleted_paths.is_empty());
        assert_eq!(report.errors.len(), 1);
        assert!(remove.exists());
        assert!(keep.exists());
    }

    #[test]
    fn recycle_bin_cancel_during_validation_does_not_call_delete_all() {
        let dir = TempDir::new().unwrap();
        let keep = dir.path().join("keep.txt");
        let a = dir.path().join("a.txt");
        let b = dir.path().join("b.txt");
        fs::write(&keep, b"abc").unwrap();
        fs::write(&a, b"abc").unwrap();
        fs::write(&b, b"abc").unwrap();

        let targets = vec![
            make_target(&a, b"abc", Some(&keep), false),
            make_target(&b, b"abc", Some(&keep), false),
        ];
        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut delete_all_called = false;

        let report = delete_files_impl(
            targets,
            DeleteMode::RecycleBin,
            &progress,
            &cancel,
            |_paths| {
                delete_all_called = true;
                Ok(())
            },
            |_path| Ok(()),
            |idx| {
                if idx == 0 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        );

        assert!(report.cancelled);
        assert!(!delete_all_called);
        assert!(report.deleted_paths.is_empty());
        assert!(a.exists());
        assert!(b.exists());
    }

    #[test]
    fn delete_respects_cancel_flag() {
        let dir = TempDir::new().unwrap();
        let keep = dir.path().join("keep.txt");
        let remove = dir.path().join("remove.txt");
        fs::write(&keep, b"abc").unwrap();
        fs::write(&remove, b"abc").unwrap();

        let target = make_target(&remove, b"abc", Some(&keep), false);
        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(true));

        let report = delete_files(vec![target], DeleteMode::Permanent, &progress, &cancel);
        assert!(report.cancelled);
        assert!(report.deleted_paths.is_empty());
        assert!(remove.exists());
    }
}
