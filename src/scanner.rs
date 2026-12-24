use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Instant, SystemTime};

use rayon::prelude::*;

use crate::model::{
    display_clean_path, format_system_time, DuplicateFile, DuplicateGroup, ScanOptions, ScanPhase,
    ScanProgress, ScanResult,
};

const PARTIAL_CHUNK_SIZE: usize = 8192;
const SMALL_FILE_THRESHOLD: u64 = (PARTIAL_CHUNK_SIZE * 2) as u64;
const FULL_HASH_BUF_SIZE: usize = 65536;
const MAX_STORED_ERRORS: usize = 200;

#[cfg(windows)]
const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;
#[cfg(windows)]
const FILE_ATTRIBUTE_SYSTEM: u32 = 0x4;
#[cfg(windows)]
const FILE_ATTRIBUTE_OFFLINE: u32 = 0x0000_1000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x0004_0000;
#[cfg(windows)]
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x0040_0000;

type FileId = (u64, u64);
type PathWithTimes = (PathBuf, Option<SystemTime>, Option<SystemTime>);

fn is_always_skipped_dir_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "$recycle.bin" || lower == "system volume information"
}

pub fn is_protected_os_or_program_dir(path: &Path) -> bool {
    let clean = display_clean_path(path);
    let without_drive = if clean.len() >= 3
        && clean.as_bytes()[0].is_ascii_alphabetic()
        && clean.as_bytes()[1] == b':'
        && (clean.as_bytes()[2] == b'\\' || clean.as_bytes()[2] == b'/')
    {
        &clean[3..]
    } else {
        clean.as_str()
    };

    let parts: Vec<String> = without_drive
        .split(|c| c == '\\' || c == '/')
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect();

    if parts.is_empty() {
        return false;
    }

    const PROTECTED_ROOT_DIRS: [&str; 10] = [
        "windows",
        "program files",
        "program files (x86)",
        "programdata",
        "recovery",
        "perflogs",
        "msocache",
        "$winreagent",
        "boot",
        "efi",
    ];
    if PROTECTED_ROOT_DIRS.contains(&parts[0].as_str()) {
        return true;
    }

    if parts[0] == "windowsapps" {
        return true;
    }

    if parts.len() >= 5
        && parts[0] == "users"
        && parts[2] == "appdata"
        && parts[3] == "local"
        && (parts[4] == "programs" || parts[4] == "microsoft")
    {
        return true;
    }

    false
}

#[cfg(windows)]
fn is_hidden_or_system(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    let attrs = meta.file_attributes();
    (attrs & (FILE_ATTRIBUTE_HIDDEN | FILE_ATTRIBUTE_SYSTEM)) != 0
}

#[cfg(not(windows))]
fn is_hidden_or_system(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(windows)]
fn is_cloud_file(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    let attrs = meta.file_attributes();
    (attrs
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS))
        != 0
}

#[cfg(not(windows))]
fn is_cloud_file(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(windows)]
fn get_physical_file_id(file: &File) -> Option<FileId> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    unsafe {
        let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
        let ok = GetFileInformationByHandle(file.as_raw_handle() as HANDLE, &mut info);
        if ok == 0 {
            return None;
        }
        let file_index = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
        if info.dwVolumeSerialNumber == 0 || file_index == 0 || file_index == u64::MAX {
            return None;
        }
        Some((info.dwVolumeSerialNumber as u64, file_index))
    }
}

#[cfg(unix)]
fn get_physical_file_id(file: &File) -> Option<FileId> {
    use std::os::unix::fs::MetadataExt;
    file.metadata().ok().map(|m| (m.dev(), m.ino()))
}

#[cfg(not(any(windows, unix)))]
fn get_physical_file_id(_file: &File) -> Option<FileId> {
    None
}

fn push_error(errors: &mut Vec<String>, progress: &ScanProgress, msg: String) {
    progress.errors_count.fetch_add(1, Ordering::Relaxed);
    if errors.len() < MAX_STORED_ERRORS {
        errors.push(msg);
    }
}

fn deduplicate_roots(
    roots: &[PathBuf],
    protect_os: bool,
    errors: &mut Vec<String>,
    progress: &ScanProgress,
) -> Vec<PathBuf> {
    let mut resolved: Vec<PathBuf> = Vec::new();
    for root in roots {
        if !root.exists() {
            push_error(
                errors,
                progress,
                format!("La ruta no existe o no es accesible: {}", root.display()),
            );
            continue;
        }
        let canonical = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        if protect_os && is_protected_os_or_program_dir(&canonical) {
            push_error(
                errors,
                progress,
                format!(
                    "Carpeta protegida omitida (Windows/programas): {}. Desmarca «Proteger Windows y programas» si realmente deseas analizarla.",
                    display_clean_path(&canonical)
                ),
            );
            continue;
        }
        resolved.push(canonical);
    }

    resolved.sort_by(|a, b| {
        a.components()
            .count()
            .cmp(&b.components().count())
            .then_with(|| a.cmp(b))
    });

    let mut unique: Vec<PathBuf> = Vec::new();
    for candidate in resolved {
        if unique.iter().any(|existing| candidate.starts_with(existing)) {
            continue;
        }
        unique.push(candidate);
    }
    unique
}

struct WalkState {
    by_size: HashMap<u64, Vec<PathWithTimes>>,
    errors: Vec<String>,
}

#[derive(Clone, Copy)]
struct WalkCfg {
    effective_min_size: u64,
    skip_hs: bool,
    skip_cloud: bool,
    protect_os: bool,
}

fn walk_one_dir<'scope>(
    scope: &rayon::Scope<'scope>,
    dir: PathBuf,
    cfg: WalkCfg,
    state: &'scope Mutex<WalkState>,
    progress: &'scope ScanProgress,
    cancel: &'scope AtomicBool,
) {
    if cancel.load(Ordering::Relaxed) {
        return;
    }

    let entries = match std::fs::read_dir(&dir) {
        Ok(rd) => rd,
        Err(err) => {
            if let Ok(mut st) = state.lock() {
                push_error(
                    &mut st.errors,
                    progress,
                    format!("{}: {err}", display_clean_path(&dir)),
                );
            }
            return;
        }
    };

    let mut local_files: Vec<(u64, PathBuf, Option<SystemTime>, Option<SystemTime>)> = Vec::new();
    let mut local_subdirs: Vec<PathBuf> = Vec::new();
    let mut local_errors: Vec<String> = Vec::new();
    let mut local_file_count = 0u64;
    let mut local_bytes = 0u64;

    for entry_res in entries {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entry = match entry_res {
            Ok(e) => e,
            Err(err) => {
                local_errors.push(format!("{}: {err}", display_clean_path(&dir)));
                continue;
            }
        };

        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(err) => {
                local_errors.push(format!("{}: {err}", display_clean_path(&entry.path())));
                continue;
            }
        };

        // Never follow symlinks or NTFS junctions
        if ft.is_symlink() {
            continue;
        }

        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        if ft.is_dir() {
            if is_always_skipped_dir_name(&name_str) {
                continue;
            }
            if cfg.skip_hs && name_str.starts_with('.') {
                continue;
            }
            let sub_path = entry.path();
            if cfg.protect_os && is_protected_os_or_program_dir(&sub_path) {
                continue;
            }
            if cfg.skip_hs {
                // On Windows, DirEntry::metadata() uses cached WIN32_FIND_DATAW (zero extra syscall)
                if let Ok(meta) = entry.metadata() {
                    if is_hidden_or_system(&meta) {
                        continue;
                    }
                }
            }
            local_subdirs.push(sub_path);
        } else if ft.is_file() {
            if cfg.skip_hs && name_str.starts_with('.') {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(err) => {
                    local_errors.push(format!("{}: {err}", display_clean_path(&entry.path())));
                    continue;
                }
            };
            if cfg.skip_hs && is_hidden_or_system(&meta) {
                continue;
            }
            if cfg.skip_cloud && is_cloud_file(&meta) {
                continue;
            }

            let size = meta.len();
            local_file_count += 1;
            local_bytes = local_bytes.saturating_add(size);

            if size >= cfg.effective_min_size {
                local_files.push((
                    size,
                    entry.path(),
                    meta.modified().ok(),
                    meta.created().ok(),
                ));
            }
        }
    }

    if local_file_count > 0 {
        progress
            .files_scanned
            .fetch_add(local_file_count, Ordering::Relaxed);
        progress
            .bytes_scanned
            .fetch_add(local_bytes, Ordering::Relaxed);
    }

    if !local_files.is_empty() || !local_errors.is_empty() {
        if let Ok(mut st) = state.lock() {
            for (size, path, modified, created) in local_files {
                st.by_size
                    .entry(size)
                    .or_default()
                    .push((path, modified, created));
            }
            for msg in local_errors {
                push_error(&mut st.errors, progress, msg);
            }
        }
    }

    for sub in local_subdirs {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        scope.spawn(move |s| {
            walk_one_dir(s, sub, cfg, state, progress, cancel);
        });
    }
}

#[derive(Debug)]
enum PartialHashOutcome {
    Cancelled,
    Hashed {
        actual_size: u64,
        hash: [u8; 32],
        is_full: bool,
        file_id: Option<FileId>,
        was_stale: bool,
    },
    Skipped(String),
}

#[derive(Debug)]
enum FullHashOutcome {
    Cancelled,
    Hashed([u8; 32]),
    Skipped(String),
}

fn compute_partial_or_full_hash(
    path: &Path,
    expected_size: u64,
    effective_min_size: u64,
    cancel: &AtomicBool,
) -> io::Result<PartialHashOutcome> {
    if cancel.load(Ordering::Relaxed) {
        return Ok(PartialHashOutcome::Cancelled);
    }

    let mut file = File::open(path)?;
    let actual_size = file.metadata()?.len();
    let was_stale = actual_size != expected_size;
    if was_stale && actual_size < effective_min_size {
        return Ok(PartialHashOutcome::Skipped(format!(
            "tamaño cambió de {expected_size} B a {actual_size} B (por debajo del mínimo)"
        )));
    }
    let file_id = get_physical_file_id(&file);
    let mut hasher = blake3::Hasher::new();

    if actual_size <= SMALL_FILE_THRESHOLD {
        let mut buf = [0u8; SMALL_FILE_THRESHOLD as usize];
        let mut total_read = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Ok(PartialHashOutcome::Cancelled);
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_read = total_read.saturating_add(n as u64);
            if total_read > actual_size {
                return Ok(PartialHashOutcome::Skipped(
                    "archivo modificado durante la lectura".to_string(),
                ));
            }
            hasher.update(&buf[..n]);
        }
        if total_read != actual_size {
            return Ok(PartialHashOutcome::Skipped(
                "archivo modificado durante la lectura".to_string(),
            ));
        }
        return Ok(PartialHashOutcome::Hashed {
            actual_size,
            hash: *hasher.finalize().as_bytes(),
            is_full: true,
            file_id,
            was_stale,
        });
    }

    let mut head = [0u8; PARTIAL_CHUNK_SIZE];
    file.read_exact(&mut head)?;
    hasher.update(&head);

    file.seek(SeekFrom::Start(actual_size - PARTIAL_CHUNK_SIZE as u64))?;
    let mut tail = [0u8; PARTIAL_CHUNK_SIZE];
    file.read_exact(&mut tail)?;
    hasher.update(&tail);

    if file.metadata()?.len() != actual_size {
        return Ok(PartialHashOutcome::Skipped(
            "archivo modificado durante la lectura".to_string(),
        ));
    }

    Ok(PartialHashOutcome::Hashed {
        actual_size,
        hash: *hasher.finalize().as_bytes(),
        is_full: false,
        file_id,
        was_stale,
    })
}

fn compute_full_hash(
    path: &Path,
    expected_size: u64,
    cancel: &AtomicBool,
) -> io::Result<FullHashOutcome> {
    let mut file = File::open(path)?;
    let actual_size = file.metadata()?.len();
    if actual_size != expected_size {
        return Ok(FullHashOutcome::Skipped(format!(
            "tamaño cambió de {expected_size} B a {actual_size} B durante la verificación completa"
        )));
    }
    let mut hasher = blake3::Hasher::new();
    let mut buf = [0u8; FULL_HASH_BUF_SIZE];
    let mut total_read = 0u64;

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Ok(FullHashOutcome::Cancelled);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read = total_read.saturating_add(n as u64);
        if total_read > expected_size {
            return Ok(FullHashOutcome::Skipped(
                "archivo modificado durante la verificación completa".to_string(),
            ));
        }
        hasher.update(&buf[..n]);
    }

    if total_read != expected_size {
        return Ok(FullHashOutcome::Skipped(
            "archivo modificado durante la verificación completa".to_string(),
        ));
    }

    Ok(FullHashOutcome::Hashed(*hasher.finalize().as_bytes()))
}

fn build_duplicate_file(
    path: PathBuf,
    modified: Option<SystemTime>,
    created: Option<SystemTime>,
) -> DuplicateFile {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| display_clean_path(&path));
    let parent = path
        .parent()
        .map(display_clean_path)
        .unwrap_or_default();
    let modified_str = format_system_time(modified);
    let search_key = display_clean_path(&path).to_lowercase();

    DuplicateFile {
        path,
        name,
        parent,
        modified,
        created,
        modified_str,
        search_key,
        selected: false,
    }
}

pub fn scan_duplicates(
    options: &ScanOptions,
    progress: &Arc<ScanProgress>,
    cancel: &Arc<AtomicBool>,
) -> ScanResult {
    let start = Instant::now();
    let mut errors: Vec<String> = Vec::new();
    let effective_min_size = if options.include_empty {
        0
    } else {
        options.min_size.max(1)
    };
    let cfg = WalkCfg {
        effective_min_size,
        skip_hs: options.skip_hidden_and_system,
        skip_cloud: options.skip_cloud_files,
        protect_os: options.protect_os_and_programs,
    };

    // Stage 1: Deduplicate/protect roots & parallel directory walk using cached DirEntry metadata
    progress.set_phase(ScanPhase::Walking);
    let roots = deduplicate_roots(&options.roots, cfg.protect_os, &mut errors, progress);

    let walk_state = Mutex::new(WalkState {
        by_size: HashMap::new(),
        errors,
    });

    if !roots.is_empty() && !cancel.load(Ordering::Relaxed) {
        rayon::scope(|scope| {
            for root in roots {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                scope.spawn(|s| {
                    walk_one_dir(s, root, cfg, &walk_state, progress, cancel);
                });
            }
        });
    }

    let WalkState {
        mut by_size,
        mut errors,
    } = walk_state.into_inner().expect("walk state mutex poisoned");

    let files_scanned = progress.files_scanned.load(Ordering::Relaxed);
    let total_bytes_scanned = progress.bytes_scanned.load(Ordering::Relaxed);

    if cancel.load(Ordering::Relaxed) {
        progress.set_phase(ScanPhase::Cancelled);
        return ScanResult {
            groups: Vec::new(),
            files_scanned,
            total_bytes_scanned,
            total_errors: progress.errors_count.load(Ordering::Relaxed),
            errors,
            elapsed: start.elapsed(),
            cancelled: true,
        };
    }

    by_size.retain(|_, paths| paths.len() >= 2);
    let size_candidates: Vec<(u64, PathBuf, Option<SystemTime>, Option<SystemTime>)> = by_size
        .into_iter()
        .flat_map(|(size, paths)| paths.into_iter().map(move |(p, m, c)| (size, p, m, c)))
        .collect();

    progress
        .size_candidates
        .store(size_candidates.len(), Ordering::Relaxed);

    if size_candidates.is_empty() {
        progress.set_phase(ScanPhase::Done);
        return ScanResult {
            groups: Vec::new(),
            files_scanned,
            total_bytes_scanned,
            total_errors: progress.errors_count.load(Ordering::Relaxed),
            errors,
            elapsed: start.elapsed(),
            cancelled: false,
        };
    }

    // Stage 2: Parallel partial hash (or full hash directly for files <= 16 KB) + hardlink ID
    progress.hashed_files.store(0, Ordering::Relaxed);
    progress
        .total_to_hash
        .store(size_candidates.len(), Ordering::Relaxed);
    progress.set_phase(ScanPhase::PartialHashing);

    enum PartialResultItem {
        Cancelled,
        Hashed {
            actual_size: u64,
            hash: [u8; 32],
            is_full: bool,
            file_id: Option<FileId>,
            path: PathBuf,
            modified: Option<SystemTime>,
            created: Option<SystemTime>,
            stale_notice: Option<String>,
        },
        Error(String),
    }

    let partial_results: Vec<PartialResultItem> = size_candidates
        .into_par_iter()
        .map(|(expected_size, path, modified, created)| {
            if cancel.load(Ordering::Relaxed) {
                return PartialResultItem::Cancelled;
            }
            let res = compute_partial_or_full_hash(&path, expected_size, effective_min_size, cancel);
            progress.hashed_files.fetch_add(1, Ordering::Relaxed);
            match res {
                Ok(PartialHashOutcome::Hashed {
                    actual_size,
                    hash,
                    is_full,
                    file_id,
                    was_stale,
                }) => {
                    let stale_notice = if was_stale {
                        Some(format!(
                            "{}: tamaño en directorio desactualizado ({expected_size} B → real {actual_size} B); reagrupado por tamaño real",
                            display_clean_path(&path)
                        ))
                    } else {
                        None
                    };
                    PartialResultItem::Hashed {
                        actual_size,
                        hash,
                        is_full,
                        file_id,
                        path,
                        modified,
                        created,
                        stale_notice,
                    }
                }
                Ok(PartialHashOutcome::Skipped(reason)) => PartialResultItem::Error(format!(
                    "{}: omitido ({reason})",
                    display_clean_path(&path)
                )),
                Ok(PartialHashOutcome::Cancelled) => PartialResultItem::Cancelled,
                Err(err) => PartialResultItem::Error(format!(
                    "{}: {err}",
                    display_clean_path(&path)
                )),
            }
        })
        .collect();

    if cancel.load(Ordering::Relaxed) {
        progress.set_phase(ScanPhase::Cancelled);
        return ScanResult {
            groups: Vec::new(),
            files_scanned,
            total_bytes_scanned,
            total_errors: progress.errors_count.load(Ordering::Relaxed),
            errors,
            elapsed: start.elapsed(),
            cancelled: true,
        };
    }

    type BucketEntry = (Option<FileId>, PathBuf, Option<SystemTime>, Option<SystemTime>);
    let mut partial_buckets: HashMap<(u64, [u8; 32]), (bool, Vec<BucketEntry>)> = HashMap::new();
    for item in partial_results {
        match item {
            PartialResultItem::Hashed {
                actual_size,
                hash,
                is_full,
                file_id,
                path,
                modified,
                created,
                stale_notice,
            } => {
                if let Some(notice) = stale_notice {
                    push_error(&mut errors, progress, notice);
                }
                let entry = partial_buckets
                    .entry((actual_size, hash))
                    .or_insert_with(|| (is_full, Vec::new()));
                entry.1.push((file_id, path, modified, created));
            }
            PartialResultItem::Cancelled => {}
            PartialResultItem::Error(msg) => push_error(&mut errors, progress, msg),
        }
    }

    let mut confirmed_buckets: Vec<(u64, [u8; 32], Vec<PathWithTimes>)> = Vec::new();
    let mut full_hash_candidates: Vec<(u64, PathBuf, Option<SystemTime>, Option<SystemTime>)> =
        Vec::new();

    for ((size, hash), (is_full, mut entries)) in partial_buckets {
        entries.sort_by(|a, b| a.1.cmp(&b.1));
        let mut seen_ids: HashSet<FileId> = HashSet::new();
        let mut unique_paths: Vec<PathWithTimes> = Vec::new();
        for (file_id, path, modified, created) in entries {
            if let Some(fid) = file_id {
                if !seen_ids.insert(fid) {
                    continue;
                }
            }
            unique_paths.push((path, modified, created));
        }

        if unique_paths.len() < 2 {
            continue;
        }

        if is_full {
            confirmed_buckets.push((size, hash, unique_paths));
        } else {
            for (path, modified, created) in unique_paths {
                full_hash_candidates.push((size, path, modified, created));
            }
        }
    }

    progress
        .partial_candidates
        .store(full_hash_candidates.len(), Ordering::Relaxed);

    // Stage 3: Parallel full BLAKE3 hash for large partial-hash matches
    if !full_hash_candidates.is_empty() {
        progress.hashed_files.store(0, Ordering::Relaxed);
        progress
            .total_to_hash
            .store(full_hash_candidates.len(), Ordering::Relaxed);
        progress.set_phase(ScanPhase::FullHashing);

        type FullItem = (u64, [u8; 32], PathBuf, Option<SystemTime>, Option<SystemTime>);
        let full_results: Vec<Result<Option<FullItem>, String>> = full_hash_candidates
            .into_par_iter()
            .map(|(size, path, modified, created)| {
                if cancel.load(Ordering::Relaxed) {
                    return Ok(None);
                }
                let res = compute_full_hash(&path, size, cancel);
                progress.hashed_files.fetch_add(1, Ordering::Relaxed);
                match res {
                    Ok(FullHashOutcome::Hashed(hash)) => {
                        Ok(Some((size, hash, path, modified, created)))
                    }
                    Ok(FullHashOutcome::Skipped(reason)) => Err(format!(
                        "{}: omitido ({reason})",
                        display_clean_path(&path)
                    )),
                    Ok(FullHashOutcome::Cancelled) => Ok(None),
                    Err(err) => Err(format!("{}: {err}", display_clean_path(&path))),
                }
            })
            .collect();

        if cancel.load(Ordering::Relaxed) {
            progress.set_phase(ScanPhase::Cancelled);
            return ScanResult {
                groups: Vec::new(),
                files_scanned,
                total_bytes_scanned,
                total_errors: progress.errors_count.load(Ordering::Relaxed),
                errors,
                elapsed: start.elapsed(),
                cancelled: true,
            };
        }

        let mut full_buckets: HashMap<(u64, [u8; 32]), Vec<PathWithTimes>> = HashMap::new();
        for item in full_results {
            match item {
                Ok(Some((size, hash, path, modified, created))) => {
                    full_buckets
                        .entry((size, hash))
                        .or_default()
                        .push((path, modified, created));
                }
                Ok(None) => {}
                Err(msg) => push_error(&mut errors, progress, msg),
            }
        }

        for ((size, hash), paths) in full_buckets {
            if paths.len() >= 2 {
                confirmed_buckets.push((size, hash, paths));
            }
        }
    }

    // Stage 4: Build groups, sort deterministically, and assign stable IDs
    let mut groups: Vec<DuplicateGroup> = confirmed_buckets
        .into_iter()
        .map(|(size, hash_bytes, paths)| {
            let hash = blake3::Hash::from_bytes(hash_bytes).to_hex().to_string();
            let short_hash = hash[..12].to_string();
            let mut files: Vec<DuplicateFile> = paths
                .into_iter()
                .map(|(p, m, c)| build_duplicate_file(p, m, c))
                .collect();
            files.sort_by(|a, b| a.modified.cmp(&b.modified).then_with(|| a.path.cmp(&b.path)));
            DuplicateGroup {
                id: 0,
                hash,
                short_hash,
                size,
                files,
            }
        })
        .collect();

    groups.sort_by(|a, b| {
        b.wasted_bytes()
            .cmp(&a.wasted_bytes())
            .then_with(|| b.size.cmp(&a.size))
            .then_with(|| a.hash.cmp(&b.hash))
    });
    for (id, group) in groups.iter_mut().enumerate() {
        group.id = id;
    }

    progress.set_phase(ScanPhase::Done);

    ScanResult {
        groups,
        files_scanned,
        total_bytes_scanned,
        total_errors: progress.errors_count.load(Ordering::Relaxed),
        errors,
        elapsed: start.elapsed(),
        cancelled: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    fn run_scan(root: &Path, options: ScanOptions) -> ScanResult {
        let mut opts = options;
        opts.roots = vec![root.to_path_buf()];
        let progress = Arc::new(ScanProgress::new());
        let cancel = Arc::new(AtomicBool::new(false));
        scan_duplicates(&opts, &progress, &cancel)
    }

    #[test]
    fn detects_duplicates_across_nested_dirs() {
        let dir = TempDir::new().unwrap();
        let sub = dir.path().join("a").join("b");
        fs::create_dir_all(&sub).unwrap();

        let content = b"hola mundo duplicado ".repeat(2000);
        fs::write(dir.path().join("orig.bin"), &content).unwrap();
        fs::write(sub.join("copy.bin"), &content).unwrap();
        fs::write(dir.path().join("unique.bin"), b"archivo unico distinto").unwrap();

        let res = run_scan(dir.path(), ScanOptions::default());
        assert!(!res.cancelled);
        assert_eq!(res.groups.len(), 1);
        assert_eq!(res.groups[0].files.len(), 2);
        assert_eq!(res.groups[0].size, content.len() as u64);
    }

    #[test]
    fn rejects_partial_hash_collision() {
        let dir = TempDir::new().unwrap();
        let size = 40 * 1024;
        let mut a = vec![0xAAu8; size];
        let mut b = vec![0xAAu8; size];
        a[20 * 1024] = 0x11;
        b[20 * 1024] = 0x22;

        fs::write(dir.path().join("file_a.dat"), &a).unwrap();
        fs::write(dir.path().join("file_b.dat"), &b).unwrap();

        let res = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(res.groups.len(), 0);
    }

    #[test]
    fn small_file_threshold_boundary() {
        let dir = TempDir::new().unwrap();
        for size in [16_383usize, 16_384, 16_385] {
            let mut a = vec![0x55u8; size];
            let mut b = vec![0x55u8; size];
            a[8_192] = 0x01;
            b[8_192] = 0x02;
            fs::write(dir.path().join(format!("a_{size}.bin")), &a).unwrap();
            fs::write(dir.path().join(format!("b_{size}.bin")), &b).unwrap();
        }
        let res = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(res.groups.len(), 0);
    }

    #[test]
    fn detects_small_file_duplicates_fast_path() {
        let dir = TempDir::new().unwrap();
        let small = b"small duplicate payload";
        assert!((small.len() as u64) <= SMALL_FILE_THRESHOLD);
        fs::write(dir.path().join("s1.txt"), small).unwrap();
        fs::write(dir.path().join("s2.txt"), small).unwrap();
        fs::write(dir.path().join("s3.txt"), b"small different payload").unwrap();

        let res = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(res.groups.len(), 1);
        assert_eq!(res.groups[0].files.len(), 2);
    }

    #[test]
    fn respects_min_size_and_include_empty() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("empty1.txt"), b"").unwrap();
        fs::write(dir.path().join("empty2.txt"), b"").unwrap();
        fs::write(dir.path().join("tiny1.txt"), b"abc").unwrap();
        fs::write(dir.path().join("tiny2.txt"), b"abc").unwrap();

        let default_res = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(default_res.groups.len(), 1);
        assert_eq!(default_res.groups[0].size, 3);

        let with_empty = run_scan(
            dir.path(),
            ScanOptions {
                include_empty: true,
                min_size: 0,
                ..Default::default()
            },
        );
        assert_eq!(with_empty.groups.len(), 2);

        let min_100 = run_scan(
            dir.path(),
            ScanOptions {
                include_empty: false,
                min_size: 100,
                ..Default::default()
            },
        );
        assert_eq!(min_100.groups.len(), 0);
    }

    #[test]
    fn always_skips_recycle_bin_and_svi_even_when_hidden_enabled() {
        let dir = TempDir::new().unwrap();
        let recycle = dir.path().join("$RECYCLE.BIN");
        let svi = dir.path().join("System Volume Information");
        let hidden = dir.path().join(".hidden");
        fs::create_dir_all(&recycle).unwrap();
        fs::create_dir_all(&svi).unwrap();
        fs::create_dir_all(&hidden).unwrap();

        let data = b"same content inside skipped dirs";
        fs::write(dir.path().join("real.txt"), data).unwrap();
        fs::write(recycle.join("recycled.txt"), data).unwrap();
        fs::write(svi.join("sysinfo.txt"), data).unwrap();
        fs::write(hidden.join("dot.txt"), data).unwrap();

        let skipped = run_scan(
            dir.path(),
            ScanOptions {
                skip_hidden_and_system: true,
                ..Default::default()
            },
        );
        assert_eq!(skipped.groups.len(), 0);

        let included = run_scan(
            dir.path(),
            ScanOptions {
                skip_hidden_and_system: false,
                ..Default::default()
            },
        );
        assert_eq!(included.groups.len(), 1);
        assert_eq!(included.groups[0].files.len(), 2);
    }

    #[test]
    fn deduplicates_hardlinks() {
        let dir = TempDir::new().unwrap();
        let orig = dir.path().join("orig.bin");
        let link = dir.path().join("link.bin");
        let copy = dir.path().join("real_copy.bin");
        let data = b"hardlink payload data ".repeat(1000);

        fs::write(&orig, &data).unwrap();
        fs::hard_link(&orig, &link).unwrap();

        let only_links = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(only_links.groups.len(), 0);

        fs::write(&copy, &data).unwrap();
        let with_copy = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(with_copy.groups.len(), 1);
        assert_eq!(with_copy.groups[0].files.len(), 2);
    }

    #[test]
    fn deduplicates_overlapping_and_duplicate_roots() {
        let dir = TempDir::new().unwrap();
        let sub = dir.path().join("sub");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("only_one.txt"), b"unique file content").unwrap();

        let opts = ScanOptions {
            roots: vec![dir.path().to_path_buf(), dir.path().to_path_buf(), sub],
            ..Default::default()
        };
        let progress = Arc::new(ScanProgress::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let res = scan_duplicates(&opts, &progress, &cancel);
        assert_eq!(res.groups.len(), 0);
        assert_eq!(res.files_scanned, 1);
    }

    #[test]
    fn duplicate_file_strips_verbatim_prefix_for_display_and_search() {
        let dir = TempDir::new().unwrap();
        let f1 = dir.path().join("dup1.txt");
        let f2 = dir.path().join("dup2.txt");
        fs::write(&f1, b"verbatim test payload").unwrap();
        fs::write(&f2, b"verbatim test payload").unwrap();

        let res = run_scan(dir.path(), ScanOptions::default());
        assert_eq!(res.groups.len(), 1);
        for file in &res.groups[0].files {
            assert!(!file.parent.starts_with(r"\\?\"));
            assert!(!file.search_key.starts_with(r"\\?\"));
        }
    }

    #[test]
    fn test_protected_os_and_program_dirs() {
        assert!(is_protected_os_or_program_dir(Path::new(r"C:\Windows")));
        assert!(is_protected_os_or_program_dir(Path::new(r"C:\Program Files")));
        assert!(is_protected_os_or_program_dir(Path::new(r"C:\Program Files (x86)\Git")));
        assert!(is_protected_os_or_program_dir(Path::new(r"C:\ProgramData")));
        assert!(is_protected_os_or_program_dir(Path::new(
            r"C:\Users\example\AppData\Local\Programs\Git"
        )));
        assert!(is_protected_os_or_program_dir(Path::new(r"D:\WindowsApps")));
        assert!(!is_protected_os_or_program_dir(Path::new(r"C:\Users\example\Documents")));
        assert!(!is_protected_os_or_program_dir(Path::new(r"D:\Fotos\Windows")));
    }

    #[test]
    fn rejects_protected_root_with_error_when_protection_enabled() {
        let protected = PathBuf::from(r"C:\Windows");
        if !protected.exists() {
            return;
        }
        let progress = ScanProgress::new();
        let mut errors = Vec::new();
        let unique = deduplicate_roots(&[protected], true, &mut errors, &progress);
        assert!(unique.is_empty());
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("protegida"));
    }

    #[test]
    fn stale_directory_size_regroups_with_actual_size_and_reports() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("changed.bin");
        let real_data = b"actual content after hardlink write";
        fs::write(&path, real_data).unwrap();
        let real_len = real_data.len() as u64;
        let expected_hash = *blake3::hash(real_data).as_bytes();
        let cancel = AtomicBool::new(false);

        // Stale size (1000) differs from real size (35), still >= min_size (1)
        let outcome = compute_partial_or_full_hash(&path, 1000, 1, &cancel).unwrap();
        match outcome {
            PartialHashOutcome::Hashed {
                actual_size,
                hash,
                is_full,
                was_stale,
                ..
            } => {
                assert_eq!(actual_size, real_len);
                assert_eq!(hash, expected_hash);
                assert!(is_full);
                assert!(was_stale);
            }
            other => panic!("Expected Hashed with was_stale=true, got {other:?}"),
        }

        // Stale size (1000) drops below min_size (100) -> explicitly Skipped (never silently dropped)
        let skipped = compute_partial_or_full_hash(&path, 1000, 100, &cancel).unwrap();
        match skipped {
            PartialHashOutcome::Skipped(reason) => {
                assert!(reason.contains("tamaño cambió"));
            }
            other => panic!("Expected Skipped, got {other:?}"),
        }
    }

    #[test]
    fn cancellation_stops_scan_cleanly() {
        let dir = TempDir::new().unwrap();
        fs::write(dir.path().join("a.txt"), b"hello").unwrap();
        fs::write(dir.path().join("b.txt"), b"hello").unwrap();

        let opts = ScanOptions {
            roots: vec![dir.path().to_path_buf()],
            ..Default::default()
        };
        let progress = Arc::new(ScanProgress::new());
        let cancel = Arc::new(AtomicBool::new(true));
        let res = scan_duplicates(&opts, &progress, &cancel);
        assert!(res.cancelled);
        assert_eq!(progress.phase(), ScanPhase::Cancelled);
        assert!(res.groups.is_empty());
    }
}
