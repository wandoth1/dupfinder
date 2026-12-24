use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicU8, AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use chrono::{DateTime, Local};

#[derive(Debug, Clone)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub name: String,
    pub parent: String,
    pub modified: Option<SystemTime>,
    pub created: Option<SystemTime>,
    pub modified_str: String,
    pub search_key: String,
    pub selected: bool,
}

#[derive(Debug, Clone)]
pub struct DuplicateGroup {
    pub id: usize,
    pub hash: String,
    pub short_hash: String,
    pub size: u64,
    pub files: Vec<DuplicateFile>,
}

impl DuplicateGroup {
    pub fn wasted_bytes(&self) -> u64 {
        self.size
            .saturating_mul(self.files.len().saturating_sub(1) as u64)
    }

    pub fn selected_count(&self) -> usize {
        self.files.iter().filter(|f| f.selected).count()
    }

    pub fn all_selected(&self) -> bool {
        !self.files.is_empty() && self.files.iter().all(|f| f.selected)
    }

    pub fn selected_bytes(&self) -> u64 {
        self.size.saturating_mul(self.selected_count() as u64)
    }
}

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub roots: Vec<PathBuf>,
    pub min_size: u64,
    pub include_empty: bool,
    pub skip_hidden_and_system: bool,
    pub skip_cloud_files: bool,
    pub protect_os_and_programs: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            roots: Vec::new(),
            min_size: 1,
            include_empty: false,
            skip_hidden_and_system: true,
            skip_cloud_files: true,
            protect_os_and_programs: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ScanPhase {
    Idle = 0,
    Walking = 1,
    PartialHashing = 2,
    FullHashing = 3,
    Done = 4,
    Cancelled = 5,
}

impl ScanPhase {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Walking,
            2 => Self::PartialHashing,
            3 => Self::FullHashing,
            4 => Self::Done,
            5 => Self::Cancelled,
            _ => Self::Idle,
        }
    }

    pub fn label_es(self) -> &'static str {
        match self {
            Self::Idle => "En espera",
            Self::Walking => "Recorriendo carpetas y agrupando por tamaño...",
            Self::PartialHashing => "Calculando hash parcial (inicio y final)...",
            Self::FullHashing => "Verificando contenido completo con BLAKE3...",
            Self::Done => "Escaneo completado",
            Self::Cancelled => "Escaneo cancelado",
        }
    }
}

#[derive(Debug, Default)]
pub struct ScanProgress {
    phase: AtomicU8,
    pub files_scanned: AtomicU64,
    pub bytes_scanned: AtomicU64,
    pub size_candidates: AtomicUsize,
    pub partial_candidates: AtomicUsize,
    pub hashed_files: AtomicUsize,
    pub total_to_hash: AtomicUsize,
    pub errors_count: AtomicUsize,
}

impl ScanProgress {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_phase(&self, phase: ScanPhase) {
        self.phase.store(phase as u8, Ordering::Release);
    }

    pub fn phase(&self) -> ScanPhase {
        ScanPhase::from_u8(self.phase.load(Ordering::Acquire))
    }
}

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub groups: Vec<DuplicateGroup>,
    pub files_scanned: u64,
    pub total_bytes_scanned: u64,
    pub errors: Vec<String>,
    pub total_errors: usize,
    pub elapsed: Duration,
    pub cancelled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SortOrder {
    WastedDesc,
    SizeDesc,
    CopiesDesc,
    NameAsc,
}

impl SortOrder {
    pub const ALL: [SortOrder; 4] = [
        Self::WastedDesc,
        Self::SizeDesc,
        Self::CopiesDesc,
        Self::NameAsc,
    ];

    pub fn label_es(self) -> &'static str {
        match self {
            Self::WastedDesc => "Espacio recuperable",
            Self::SizeDesc => "Tamaño por archivo",
            Self::CopiesDesc => "Número de copias",
            Self::NameAsc => "Nombre (A-Z)",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeleteMode {
    RecycleBin,
    Permanent,
}

#[derive(Debug, Clone)]
pub struct DeleteTarget {
    pub path: PathBuf,
    pub expected_size: u64,
    pub expected_modified: Option<SystemTime>,
    pub expected_hash: String,
    pub allow_delete_all: bool,
    pub unselected_peers: std::sync::Arc<Vec<PathBuf>>,
}

pub fn is_executable_or_system_file(path: &std::path::Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "exe"
            | "dll"
            | "sys"
            | "ocx"
            | "drv"
            | "cpl"
            | "msi"
            | "scr"
            | "com"
            | "bat"
            | "cmd"
            | "ps1"
    )
}

#[derive(Debug, Clone)]
pub struct DeleteReport {
    pub deleted_paths: Vec<PathBuf>,
    pub freed_bytes: u64,
    pub errors: Vec<(PathBuf, String)>,
    pub mode: DeleteMode,
    pub cancelled: bool,
}

pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64;
    let mut unit = 0usize;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    // Promote when rounding would display 1024 in the current unit
    if unit < UNITS.len() - 1 && value >= 1023.5 {
        value /= 1024.0;
        unit += 1;
    }
    if value >= 99.95 {
        format!("{value:.0} {}", UNITS[unit])
    } else if value >= 9.995 {
        format!("{value:.1} {}", UNITS[unit])
    } else {
        format!("{value:.2} {}", UNITS[unit])
    }
}

pub fn normalize_user_input_path(raw: &str) -> String {
    let mut s = raw.trim();
    loop {
        let trimmed = s.trim_matches('"').trim();
        if trimmed.len() == s.len() {
            break;
        }
        s = trimmed;
    }
    let bytes = s.as_bytes();
    if bytes.len() == 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return format!("{s}\\");
    }
    s.to_string()
}

pub fn common_dir_prefix(paths: &[String]) -> String {
    if paths.len() < 2 {
        return String::new();
    }
    let first_chars: Vec<char> = paths[0].chars().collect();
    let mut shared_len = first_chars.len();

    for path in &paths[1..] {
        let matched = first_chars[..shared_len]
            .iter()
            .zip(path.chars())
            .take_while(|(a, b)| **a == *b)
            .count();
        shared_len = matched;
        if shared_len == 0 {
            return String::new();
        }
    }

    let last_sep = first_chars[..shared_len]
        .iter()
        .rposition(|&c| c == '\\' || c == '/');
    match last_sep {
        Some(idx) => first_chars[..=idx].iter().collect(),
        None => String::new(),
    }
}

pub fn truncate_path_in_group(path: &str, common_prefix: &str, max_chars: usize) -> String {
    let total_chars = path.chars().count();
    if total_chars <= max_chars || max_chars < 7 {
        return path.to_string();
    }

    if common_prefix.is_empty() || !path.starts_with(common_prefix) {
        return middle_truncate_path(path, max_chars);
    }

    let prefix_chars: Vec<char> = common_prefix.chars().collect();
    let rest_str = &path[common_prefix.len()..];
    let rest_chars: Vec<char> = rest_str.chars().collect();

    if let Some(sep1) = rest_chars.iter().position(|&c| c == '\\' || c == '/') {
        let sep = rest_chars[sep1];
        let distinct_dir: String = rest_chars[..sep1].iter().collect();
        let after_dir_chars = &rest_chars[sep1 + 1..];
        let after_dir: String = after_dir_chars.iter().collect();

        let (mid_connector, filename) =
            if let Some(last_sep) = after_dir_chars.iter().rposition(|&c| c == '\\' || c == '/') {
                let name: String = after_dir_chars[last_sep + 1..].iter().collect();
                (format!("{sep}...{sep}"), name)
            } else {
                (sep.to_string(), after_dir.clone())
            };

        // Case A: full common prefix + distinct dir + ... + filename fits
        let candidate_full = format!("{common_prefix}{distinct_dir}{mid_connector}{filename}");
        if candidate_full.chars().count() <= max_chars {
            return candidate_full;
        }

        // Case B: inicio...\PrimeraCarpetaDistinta\...\archivo.ext (or ...\PrimeraCarpetaDistinta\...\archivo.ext)
        let fixed_suffix = format!("{sep}{distinct_dir}{mid_connector}{filename}");
        let fixed_len = fixed_suffix.chars().count();
        if fixed_len + 6 <= max_chars {
            let head_len = (max_chars - 3 - fixed_len).min(prefix_chars.len());
            let head: String = prefix_chars[..head_len].iter().collect();
            return format!("{head}...{fixed_suffix}");
        }
        if fixed_len + 3 <= max_chars {
            return format!("...{fixed_suffix}");
        }

        // Case C: ...\PrimeraCarpetaDistinta\<middle-truncated remainder keeping filename end>
        let anchor = format!("...{sep}{distinct_dir}{sep}");
        let anchor_len = anchor.chars().count();
        if anchor_len + 7 <= max_chars {
            let rem = max_chars - anchor_len;
            let head_rem = (rem - 3) / 3;
            let tail_rem = rem - 3 - head_rem;
            let r_head: String = after_dir_chars[..head_rem].iter().collect();
            let r_tail: String = after_dir_chars[after_dir_chars.len() - tail_rem..].iter().collect();
            return format!("{anchor}{r_head}...{r_tail}");
        }

        // Extreme fallback when distinct_dir itself is longer than max_chars
        let lead = format!("...{sep}");
        let lead_len = lead.chars().count();
        if lead_len + 6 <= max_chars {
            let budget = max_chars - lead_len - 3;
            let d_chars: Vec<char> = distinct_dir.chars().collect();
            let f_chars: Vec<char> = filename.chars().collect();
            let d_take = (budget / 2).min(d_chars.len());
            let f_take = (budget - d_take).min(f_chars.len());
            let d_part: String = d_chars[..d_take].iter().collect();
            let f_part: String = f_chars[f_chars.len() - f_take..].iter().collect();
            return format!("{lead}{d_part}...{f_part}");
        }
        return middle_truncate_path(path, max_chars);
    }

    // Copies live in the same directory with different filenames
    let fixed_suffix = format!("{sep_str}{rest_str}", sep_str = if prefix_chars.last() == Some(&'/') { "/" } else { "\\" });
    let fixed_len = fixed_suffix.chars().count();
    if fixed_len + 6 <= max_chars {
        let head_len = (max_chars - 3 - fixed_len).min(prefix_chars.len());
        let head: String = prefix_chars[..head_len].iter().collect();
        return format!("{head}...{fixed_suffix}");
    }
    let lead = if prefix_chars.last() == Some(&'/') {
        ".../"
    } else {
        "...\\"
    };
    let rem = max_chars.saturating_sub(lead.chars().count());
    let truncated_rest = middle_truncate_path(rest_str, rem);
    format!("{lead}{truncated_rest}")
}

pub fn middle_truncate_path(path: &str, max_chars: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= max_chars || max_chars < 7 {
        return path.to_string();
    }

    if let Some(sep_idx) = chars.iter().rposition(|&c| c == '\\' || c == '/') {
        let tail_len = chars.len() - sep_idx;
        if tail_len + 6 <= max_chars {
            let head_len = max_chars - 3 - tail_len;
            let mut out = String::with_capacity(max_chars + 4);
            out.extend(&chars[..head_len]);
            out.push_str("...");
            out.extend(&chars[sep_idx..]);
            return out;
        }
    }

    let head_len = (max_chars - 3) / 2;
    let tail_len = max_chars - 3 - head_len;
    let mut out = String::with_capacity(max_chars + 4);
    out.extend(&chars[..head_len]);
    out.push_str("...");
    out.extend(&chars[chars.len() - tail_len..]);
    out
}

pub fn display_clean_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{rest}");
        }
        if let Some(rest) = raw.strip_prefix(r"\\?\") {
            return rest.to_string();
        }
    }
    raw.into_owned()
}

pub fn format_system_time(time: Option<SystemTime>) -> String {
    match time {
        Some(t) => {
            let dt: DateTime<Local> = DateTime::from(t);
            dt.format("%Y-%m-%d %H:%M").to_string()
        }
        None => "Fecha desconocida".to_string(),
    }
}

fn cmp_opt_time_asc(a: Option<SystemTime>, b: Option<SystemTime>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(ta), Some(tb)) => ta.cmp(&tb),
        (Some(_), None) => std::cmp::Ordering::Less,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

fn cmp_opt_time_for_newest(a: Option<SystemTime>, b: Option<SystemTime>) -> std::cmp::Ordering {
    match (a, b) {
        (Some(ta), Some(tb)) => ta.cmp(&tb),
        (Some(_), None) => std::cmp::Ordering::Greater,
        (None, Some(_)) => std::cmp::Ordering::Less,
        (None, None) => std::cmp::Ordering::Equal,
    }
}

pub fn apply_keep_oldest_indices(
    groups: &mut [DuplicateGroup],
    indices: &[usize],
    filter_query: Option<&str>,
) {
    let fq = filter_query.map(str::trim).filter(|q| !q.is_empty());
    for &idx in indices {
        let Some(group) = groups.get_mut(idx) else {
            continue;
        };
        if group.files.is_empty() {
            continue;
        }
        let keep_idx = group
            .files
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                cmp_opt_time_asc(a.modified, b.modified)
                    .then_with(|| cmp_opt_time_asc(a.created, b.created))
                    .then_with(|| a.path.cmp(&b.path))
            })
            .map(|(i, _)| i)
            .unwrap_or(0);

        for (i, file) in group.files.iter_mut().enumerate() {
            let matches = fq.map_or(true, |q| file.search_key.contains(q));
            file.selected = i != keep_idx && matches;
        }
    }
}

pub fn apply_keep_newest_indices(
    groups: &mut [DuplicateGroup],
    indices: &[usize],
    filter_query: Option<&str>,
) {
    let fq = filter_query.map(str::trim).filter(|q| !q.is_empty());
    for &idx in indices {
        let Some(group) = groups.get_mut(idx) else {
            continue;
        };
        if group.files.is_empty() {
            continue;
        }
        // Intentionally do NOT reverse path tie-breaker so oldest and newest keep distinct files on full ties
        let keep_idx = group
            .files
            .iter()
            .enumerate()
            .max_by(|(_, a), (_, b)| {
                cmp_opt_time_for_newest(a.modified, b.modified)
                    .then_with(|| cmp_opt_time_for_newest(a.created, b.created))
                    .then_with(|| a.path.cmp(&b.path))
            })
            .map(|(i, _)| i)
            .unwrap_or(0);

        for (i, file) in group.files.iter_mut().enumerate() {
            let matches = fq.map_or(true, |q| file.search_key.contains(q));
            file.selected = i != keep_idx && matches;
        }
    }
}

pub fn apply_keep_shortest_path_indices(
    groups: &mut [DuplicateGroup],
    indices: &[usize],
    filter_query: Option<&str>,
) {
    let fq = filter_query.map(str::trim).filter(|q| !q.is_empty());
    for &idx in indices {
        let Some(group) = groups.get_mut(idx) else {
            continue;
        };
        if group.files.is_empty() {
            continue;
        }
        let keep_idx = group
            .files
            .iter()
            .enumerate()
            .min_by(|(_, a), (_, b)| {
                let ka = (
                    a.path.components().count(),
                    a.path.to_string_lossy().chars().count(),
                    &a.path,
                );
                let kb = (
                    b.path.components().count(),
                    b.path.to_string_lossy().chars().count(),
                    &b.path,
                );
                ka.cmp(&kb)
            })
            .map(|(i, _)| i)
            .unwrap_or(0);

        for (i, file) in group.files.iter_mut().enumerate() {
            let matches = fq.map_or(true, |q| file.search_key.contains(q));
            file.selected = i != keep_idx && matches;
        }
    }
}

pub fn clear_selection_indices(
    groups: &mut [DuplicateGroup],
    indices: &[usize],
    filter_query: Option<&str>,
) {
    let fq = filter_query.map(str::trim).filter(|q| !q.is_empty());
    for &idx in indices {
        if let Some(group) = groups.get_mut(idx) {
            for file in &mut group.files {
                if fq.map_or(true, |q| file.search_key.contains(q)) {
                    file.selected = false;
                }
            }
        }
    }
}

#[cfg(test)]
pub fn apply_keep_oldest(groups: &mut [DuplicateGroup]) {
    let all: Vec<usize> = (0..groups.len()).collect();
    apply_keep_oldest_indices(groups, &all, None);
}

#[cfg(test)]
pub fn apply_keep_newest(groups: &mut [DuplicateGroup]) {
    let all: Vec<usize> = (0..groups.len()).collect();
    apply_keep_newest_indices(groups, &all, None);
}

#[cfg(test)]
pub fn apply_keep_shortest_path(groups: &mut [DuplicateGroup]) {
    let all: Vec<usize> = (0..groups.len()).collect();
    apply_keep_shortest_path_indices(groups, &all, None);
}

#[cfg(test)]
pub fn clear_selection(groups: &mut [DuplicateGroup]) {
    let all: Vec<usize> = (0..groups.len()).collect();
    clear_selection_indices(groups, &all, None);
}

pub fn prune_deleted(groups: &mut Vec<DuplicateGroup>, deleted: &HashSet<PathBuf>) {
    if deleted.is_empty() {
        return;
    }
    for group in groups.iter_mut() {
        group.files.retain(|f| !deleted.contains(&f.path));
    }
    groups.retain(|g| g.files.len() >= 2);
}

pub fn sort_groups(groups: &mut [DuplicateGroup], order: SortOrder) {
    match order {
        SortOrder::WastedDesc => groups.sort_by(|a, b| {
            b.wasted_bytes()
                .cmp(&a.wasted_bytes())
                .then_with(|| b.size.cmp(&a.size))
                .then_with(|| a.hash.cmp(&b.hash))
        }),
        SortOrder::SizeDesc => groups.sort_by(|a, b| {
            b.size
                .cmp(&a.size)
                .then_with(|| b.wasted_bytes().cmp(&a.wasted_bytes()))
                .then_with(|| a.hash.cmp(&b.hash))
        }),
        SortOrder::CopiesDesc => groups.sort_by(|a, b| {
            b.files
                .len()
                .cmp(&a.files.len())
                .then_with(|| b.wasted_bytes().cmp(&a.wasted_bytes()))
                .then_with(|| a.hash.cmp(&b.hash))
        }),
        SortOrder::NameAsc => groups.sort_by(|a, b| {
            let na = a
                .files
                .first()
                .map(|f| f.name.to_lowercase())
                .unwrap_or_default();
            let nb = b
                .files
                .first()
                .map(|f| f.name.to_lowercase())
                .unwrap_or_default();
            na.cmp(&nb)
                .then_with(|| b.wasted_bytes().cmp(&a.wasted_bytes()))
                .then_with(|| a.hash.cmp(&b.hash))
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_file(path: &str, name: &str, parent: &str, modified: Option<SystemTime>) -> DuplicateFile {
        make_file_with_created(path, name, parent, modified, None)
    }

    fn make_file_with_created(
        path: &str,
        name: &str,
        parent: &str,
        modified: Option<SystemTime>,
        created: Option<SystemTime>,
    ) -> DuplicateFile {
        DuplicateFile {
            path: PathBuf::from(path),
            name: name.to_string(),
            parent: parent.to_string(),
            modified,
            created,
            modified_str: format_system_time(modified),
            search_key: path.to_lowercase(),
            selected: false,
        }
    }

    fn sample_group() -> DuplicateGroup {
        let base = SystemTime::UNIX_EPOCH;
        DuplicateGroup {
            id: 1,
            hash: "abcdef0123456789".to_string(),
            short_hash: "abcdef012345".to_string(),
            size: 1000,
            files: vec![
                make_file(
                    r"C:\very\long\nested\folder\file.txt",
                    "file.txt",
                    r"C:\very\long\nested\folder",
                    Some(base + Duration::from_secs(300)),
                ),
                make_file(
                    r"C:\a\file.txt",
                    "file.txt",
                    r"C:\a",
                    Some(base + Duration::from_secs(200)),
                ),
                make_file(
                    r"C:\medium\folder\file.txt",
                    "file.txt",
                    r"C:\medium\folder",
                    Some(base + Duration::from_secs(100)),
                ),
            ],
        }
    }

    #[test]
    fn test_format_bytes_and_rounding_boundaries() {
        assert_eq!(format_bytes(0), "0 B");
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1024), "1.00 KB");
        assert_eq!(format_bytes(10 * 1024), "10.0 KB");
        assert_eq!(format_bytes(512 * 1024), "512 KB");
        assert_eq!(format_bytes(1024 * 1024), "1.00 MB");
        assert_eq!(format_bytes(2 * 1024 * 1024 * 1024), "2.00 GB");
        assert_eq!(format_bytes(1_048_575), "1.00 MB");
        assert_eq!(format_bytes(102_395), "100 KB");
        assert_eq!(format_bytes(10_235), "10.0 KB");
    }

    #[test]
    fn test_smart_selection_keeps_exactly_one() {
        let mut groups = vec![sample_group()];

        apply_keep_oldest(&mut groups);
        assert!(!groups[0].files[2].selected);
        assert!(groups[0].files[0].selected);
        assert!(groups[0].files[1].selected);
        assert_eq!(groups[0].selected_count(), 2);

        apply_keep_newest(&mut groups);
        assert!(!groups[0].files[0].selected);
        assert!(groups[0].files[1].selected);
        assert!(groups[0].files[2].selected);
        assert_eq!(groups[0].selected_count(), 2);

        apply_keep_shortest_path(&mut groups);
        assert!(!groups[0].files[1].selected);
        assert!(groups[0].files[0].selected);
        assert!(groups[0].files[2].selected);
        assert_eq!(groups[0].selected_count(), 2);

        clear_selection(&mut groups);
        assert_eq!(groups[0].selected_count(), 0);
    }

    #[test]
    fn test_shortest_path_handles_unicode_and_depth() {
        let mut groups = vec![DuplicateGroup {
            id: 0,
            hash: "0000".to_string(),
            short_hash: "0000".to_string(),
            size: 10,
            files: vec![
                make_file(r"D:\a\b\c\d.txt", "d.txt", r"D:\a\b\c", None),
                make_file(r"D:\año\ía.txt", "ía.txt", r"D:\año", None),
            ],
        }];
        apply_keep_shortest_path(&mut groups);
        assert!(!groups[0].files[1].selected);
        assert!(groups[0].files[0].selected);
    }

    #[test]
    fn test_normalize_user_input_path() {
        assert_eq!(normalize_user_input_path("D:"), r"D:\");
        assert_eq!(normalize_user_input_path("c:"), r"c:\");
        assert_eq!(normalize_user_input_path(r#" "D:\Fotos" "#), r"D:\Fotos");
        assert_eq!(normalize_user_input_path(r#""c:""#), r"c:\");
        assert_eq!(normalize_user_input_path(r"D:\"), r"D:\");
        assert_eq!(
            normalize_user_input_path(r"D:\Fotos 'viejas'"),
            r"D:\Fotos 'viejas'"
        );
        assert_eq!(
            normalize_user_input_path(r#""D:\Fotos 'viejas'""#),
            r"D:\Fotos 'viejas'"
        );
        assert_eq!(normalize_user_input_path(r"'viejas'"), r"'viejas'");
    }

    #[test]
    fn test_clear_selection_visible_group_unchecks_non_matching_files() {
        let base = SystemTime::UNIX_EPOCH;
        let mut visible = DuplicateGroup {
            id: 0,
            hash: "0001".to_string(),
            short_hash: "0001".to_string(),
            size: 100,
            files: vec![
                make_file(
                    r"C:\Importante\doc.pdf",
                    "doc.pdf",
                    r"C:\Importante",
                    Some(base + Duration::from_secs(10)),
                ),
                make_file(
                    r"C:\Backup\doc.pdf",
                    "doc.pdf",
                    r"C:\Backup",
                    Some(base + Duration::from_secs(30)),
                ),
            ],
        };
        visible.files[0].selected = true;
        visible.files[1].selected = true;

        let mut hidden = sample_group();
        hidden.id = 1;
        hidden.hash = "0002".to_string();
        hidden.files[0].selected = true;

        let mut groups = vec![visible, hidden];
        clear_selection_indices(&mut groups, &[0], None);

        assert_eq!(groups[0].selected_count(), 0);
        assert_eq!(groups[1].selected_count(), 1);
    }

    #[test]
    fn test_selection_indices_only_marks_matching_files_in_group() {
        let base = SystemTime::UNIX_EPOCH;
        let mut groups = vec![DuplicateGroup {
            id: 0,
            hash: "0001".to_string(),
            short_hash: "0001".to_string(),
            size: 100,
            files: vec![
                make_file(r"C:\Importante\doc.pdf", "doc.pdf", r"C:\Importante", Some(base + Duration::from_secs(10))),
                make_file(r"C:\Backup\doc.pdf", "doc.pdf", r"C:\Backup", Some(base + Duration::from_secs(30))),
                make_file(r"C:\Descargas\doc.pdf", "doc.pdf", r"C:\Descargas", Some(base + Duration::from_secs(20))),
            ],
        }];

        apply_keep_oldest_indices(&mut groups, &[0], Some("backup"));
        assert!(!groups[0].files[0].selected); // Importante (kept)
        assert!(groups[0].files[1].selected); // Backup (matches filter)
        assert!(!groups[0].files[2].selected); // Descargas (does NOT match filter)
    }

    #[test]
    fn test_selection_indices_only_touches_filtered_groups() {
        let mut groups = vec![sample_group(), sample_group()];
        groups[1].id = 2;
        groups[1].hash = "ffff".to_string();

        apply_keep_oldest_indices(&mut groups, &[1], None);
        assert_eq!(groups[0].selected_count(), 0);
        assert_eq!(groups[1].selected_count(), 2);

        clear_selection_indices(&mut groups, &[1], None);
        assert_eq!(groups[1].selected_count(), 0);
    }

    #[test]
    fn test_oldest_and_newest_differ_when_modified_equal() {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1000);
        // Same modified time, different created times (typical copy on Windows)
        let mut g_created = vec![DuplicateGroup {
            id: 0,
            hash: "aaa".to_string(),
            short_hash: "aaa".to_string(),
            size: 100,
            files: vec![
                make_file_with_created(
                    r"C:\copy\a.txt",
                    "a.txt",
                    r"C:\copy",
                    Some(base),
                    Some(base + Duration::from_secs(50)),
                ),
                make_file_with_created(
                    r"C:\orig\z.txt",
                    "z.txt",
                    r"C:\orig",
                    Some(base),
                    Some(base),
                ),
            ],
        }];
        apply_keep_oldest(&mut g_created);
        assert!(!g_created[0].files[1].selected); // older created kept
        apply_keep_newest(&mut g_created);
        assert!(!g_created[0].files[0].selected); // newer created kept

        // Both modified and created identical -> still keep different files
        let mut g_tied = vec![DuplicateGroup {
            id: 1,
            hash: "bbb".to_string(),
            short_hash: "bbb".to_string(),
            size: 100,
            files: vec![
                make_file_with_created(r"C:\a\file.txt", "file.txt", r"C:\a", Some(base), Some(base)),
                make_file_with_created(r"C:\b\file.txt", "file.txt", r"C:\b", Some(base), Some(base)),
            ],
        }];
        apply_keep_oldest(&mut g_tied);
        let kept_oldest = g_tied[0].files.iter().position(|f| !f.selected).unwrap();
        apply_keep_newest(&mut g_tied);
        let kept_newest = g_tied[0].files.iter().position(|f| !f.selected).unwrap();
        assert_ne!(kept_oldest, kept_newest);
    }

    #[test]
    fn test_is_executable_or_system_file() {
        assert!(is_executable_or_system_file(std::path::Path::new(r"C:\app\git.exe")));
        assert!(is_executable_or_system_file(std::path::Path::new(r"C:\app\lib.DLL")));
        assert!(is_executable_or_system_file(std::path::Path::new(r"C:\app\drv.sys")));
        assert!(!is_executable_or_system_file(std::path::Path::new(r"C:\fotos\img.jpg")));
        assert!(!is_executable_or_system_file(std::path::Path::new(r"C:\docs\readme")));
    }

    #[test]
    fn test_truncate_path_in_group_originales_vs_backup() {
        let long_name =
            "documento_especificacion_tecnica_proyecto_duplicados_revision_final_2026_v01.pdf";
        assert_eq!(long_name.chars().count(), 80);

        for (label, fname) in [("short", "informe.pdf"), ("80ch", long_name)] {
            let p_orig = format!(
                r"D:\ArchivoGeneral\ProyectosEmpresa\Anio2026\DocumentacionCompartida\Originales\Trimestre4\Final\{fname}"
            );
            let p_bak = format!(
                r"D:\ArchivoGeneral\ProyectosEmpresa\Anio2026\DocumentacionCompartida\Backup\Trimestre4\Final\{fname}"
            );
            let paths = vec![p_orig.clone(), p_bak.clone()];
            let prefix = common_dir_prefix(&paths);
            assert_eq!(
                prefix,
                r"D:\ArchivoGeneral\ProyectosEmpresa\Anio2026\DocumentacionCompartida\"
            );

            for max_chars in [73usize, 113usize] {
                let t_orig = truncate_path_in_group(&p_orig, &prefix, max_chars);
                let t_bak = truncate_path_in_group(&p_bak, &prefix, max_chars);
                assert_ne!(
                    t_orig, t_bak,
                    "truncated copies must differ ({label}, max={max_chars}): {t_orig} vs {t_bak}"
                );
                assert!(
                    t_orig.contains("Originales"),
                    "missing Originales ({label}, max={max_chars}): {t_orig}"
                );
                assert!(
                    t_bak.contains("Backup"),
                    "missing Backup ({label}, max={max_chars}): {t_bak}"
                );
                assert!(
                    t_orig.ends_with(".pdf") && t_bak.ends_with(".pdf"),
                    "missing extension ({label}, max={max_chars}): {t_orig} | {t_bak}"
                );
                assert!(
                    t_orig.chars().count() <= max_chars && t_bak.chars().count() <= max_chars,
                    "exceeded {max_chars} ({label}): {} | {}",
                    t_orig.chars().count(),
                    t_bak.chars().count()
                );
            }
        }
    }

    #[test]
    fn test_middle_truncate_path() {
        assert_eq!(middle_truncate_path(r"D:\a\b.txt", 40), r"D:\a\b.txt");
        let deep = r"D:\Proyectos\Documentos\2026\CarpetaMuyLarga\informe_final.pdf";
        let trunc = middle_truncate_path(deep, 35);
        assert!(trunc.starts_with(r"D:\Proyectos"));
        assert!(trunc.contains("..."));
        assert!(trunc.ends_with(r"\informe_final.pdf"));
        assert!(trunc.chars().count() <= 35);

        let long_name = r"D:\a\nombre_de_archivo_extremadamente_largo_sin_espacios_ni_barras.bin";
        let trunc_long = middle_truncate_path(long_name, 25);
        assert!(trunc_long.contains("..."));
        assert!(trunc_long.ends_with(".bin"));
        assert_eq!(trunc_long.chars().count(), 25);

        let unicode = r"D:\Años\Subcarpeta日本語\archivo_ñ_测试.txt";
        let trunc_uni = middle_truncate_path(unicode, 28);
        assert!(trunc_uni.contains("..."));
        assert!(trunc_uni.ends_with(r"\archivo_ñ_测试.txt"));
        assert!(trunc_uni.chars().count() <= 28);
    }

    #[test]
    fn test_display_clean_path() {
        #[cfg(windows)]
        {
            assert_eq!(
                display_clean_path(std::path::Path::new(r"\\?\D:\Fotos\a.jpg")),
                r"D:\Fotos\a.jpg"
            );
            assert_eq!(
                display_clean_path(std::path::Path::new(r"\\?\UNC\nas\share\a.jpg")),
                r"\\nas\share\a.jpg"
            );
        }
        assert_eq!(
            display_clean_path(std::path::Path::new(r"D:\Fotos\a.jpg")),
            r"D:\Fotos\a.jpg"
        );
    }

    #[test]
    fn test_prune_deleted_and_resort() {
        let g1 = sample_group(); // 3 copies * 1000 => 2000 wasted
        let mut g2 = sample_group();
        g2.id = 2;
        g2.hash = "0000000000000000".to_string();
        g2.size = 1500; // 3 copies * 1500 => 3000 wasted

        let mut groups = vec![g1, g2];
        sort_groups(&mut groups, SortOrder::WastedDesc);
        assert_eq!(groups[0].hash, "0000000000000000");

        let mut deleted = HashSet::new();
        deleted.insert(PathBuf::from(r"C:\very\long\nested\folder\file.txt"));
        prune_deleted(&mut groups, &deleted);
        sort_groups(&mut groups, SortOrder::WastedDesc);
        assert_eq!(groups[0].files.len(), 2);
        assert_eq!(groups[0].wasted_bytes(), 1500);
        assert_eq!(groups[1].wasted_bytes(), 1000);

        deleted.insert(PathBuf::from(r"C:\a\file.txt"));
        prune_deleted(&mut groups, &deleted);
        assert!(groups.is_empty());
    }
}
