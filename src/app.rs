use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText};

use crate::deleter::{delete_files, list_available_drives, reveal_in_explorer};
use crate::model::{
    apply_keep_newest_indices, apply_keep_oldest_indices, apply_keep_shortest_path_indices,
    clear_selection_indices, common_dir_prefix, display_clean_path, format_bytes,
    is_executable_or_system_file, normalize_user_input_path, prune_deleted, sort_groups,
    truncate_path_in_group, DeleteMode, DeleteReport, DeleteTarget, DuplicateGroup, ScanOptions,
    ScanPhase, ScanProgress, ScanResult, SortOrder,
};
use crate::scanner::{is_protected_os_or_program_dir, scan_duplicates};

const GROUPS_PER_PAGE: usize = 50;
const INITIAL_FILES_SHOWN_PER_GROUP: usize = 20;

#[derive(Clone, Copy, PartialEq, Eq)]
enum MinSizePreset {
    NonEmpty,
    Kb1,
    Kb100,
    Mb1,
    Mb10,
    Mb100,
    IncludeEmpty,
}

impl MinSizePreset {
    const ALL: [MinSizePreset; 7] = [
        Self::NonEmpty,
        Self::Kb1,
        Self::Kb100,
        Self::Mb1,
        Self::Mb10,
        Self::Mb100,
        Self::IncludeEmpty,
    ];

    fn label_es(self) -> &'static str {
        match self {
            Self::NonEmpty => "> 0 B",
            Self::Kb1 => ">= 1 KB",
            Self::Kb100 => ">= 100 KB",
            Self::Mb1 => ">= 1 MB",
            Self::Mb10 => ">= 10 MB",
            Self::Mb100 => ">= 100 MB",
            Self::IncludeEmpty => "Todos (incl. 0 B)",
        }
    }

    fn to_options(self) -> (u64, bool) {
        match self {
            Self::NonEmpty => (1, false),
            Self::Kb1 => (1024, false),
            Self::Kb100 => (100 * 1024, false),
            Self::Mb1 => (1024 * 1024, false),
            Self::Mb10 => (10 * 1024 * 1024, false),
            Self::Mb100 => (100 * 1024 * 1024, false),
            Self::IncludeEmpty => (0, true),
        }
    }
}

struct ActiveScan {
    rx: Receiver<Result<ScanResult, String>>,
    progress: Arc<ScanProgress>,
    cancel: Arc<AtomicBool>,
    started_at: Instant,
}

struct ActiveDelete {
    rx: Receiver<Result<DeleteReport, String>>,
    progress: Arc<AtomicUsize>,
    cancel: Arc<AtomicBool>,
    total: usize,
}

#[derive(Default)]
struct CachedStats {
    total_dup_files: usize,
    total_wasted: u64,
    visible_sel_count: usize,
    visible_sel_bytes: u64,
    visible_all_sel_groups: usize,
    visible_exec_sel_count: usize,
    hidden_sel_count: usize,
}

pub struct DupFinderApp {
    available_drives: Vec<PathBuf>,
    target_path: String,
    min_size_preset: MinSizePreset,
    skip_hidden_and_system: bool,
    skip_cloud_files: bool,
    protect_os_and_programs: bool,

    active_scan: Option<ActiveScan>,
    active_delete: Option<ActiveDelete>,
    active_picker: Option<Receiver<Option<PathBuf>>>,

    groups: Vec<DuplicateGroup>,
    filtered_indices: Vec<usize>,
    cached_stats: CachedStats,
    cache_dirty: bool,
    expanded_groups: HashSet<usize>,

    has_scanned: bool,
    last_files_scanned: u64,
    last_bytes_scanned: u64,
    last_elapsed: Duration,
    last_cancelled: bool,
    scan_errors: Vec<String>,
    scan_total_errors: usize,
    show_errors: bool,

    filter_text: String,
    sort_order: SortOrder,
    current_page: usize,

    delete_mode: DeleteMode,
    confirm_modal_open: bool,
    status_message: Option<(String, bool)>,
    ui_error: Option<String>,
}

#[cfg(windows)]
fn is_valid_font_header(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    matches!(
        &bytes[..4],
        [0x00, 0x01, 0x00, 0x00] | b"OTTO" | b"ttcf" | b"true"
    )
}

#[cfg(windows)]
fn configure_system_fallback_fonts(ctx: &egui::Context) {
    let fonts_dir = std::env::var_os("SystemRoot")
        .map(|r| PathBuf::from(r).join("Fonts"))
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows\Fonts"));

    let groups: [(&str, &[&str]); 5] = [
        ("win_segoe", &["segoeui.ttf", "tahoma.ttf"]),
        ("win_thai", &["LeelawUI.ttf", "tahoma.ttf"]),
        (
            "win_jp",
            &["YuGothR.ttc", "YuGothM.ttc", "msgothic.ttc", "meiryo.ttc"],
        ),
        ("win_kr", &["malgun.ttf"]),
        ("win_cn", &["msyh.ttc", "simsun.ttc"]),
    ];

    let mut fonts = egui::FontDefinitions::default();
    let mut loaded_paths: HashSet<PathBuf> = HashSet::new();
    let mut added_names: Vec<String> = Vec::new();

    for (key, candidates) in groups {
        for filename in candidates {
            let path = fonts_dir.join(filename);
            if loaded_paths.contains(&path) || !path.is_file() {
                continue;
            }
            if let Ok(bytes) = std::fs::read(&path) {
                if is_valid_font_header(&bytes) {
                    loaded_paths.insert(path);
                    fonts
                        .font_data
                        .insert(key.to_owned(), Arc::new(egui::FontData::from_owned(bytes)));
                    added_names.push(key.to_owned());
                    break;
                }
            }
        }
    }

    if !added_names.is_empty() {
        for family in [egui::FontFamily::Proportional, egui::FontFamily::Monospace] {
            if let Some(list) = fonts.families.get_mut(&family) {
                for name in &added_names {
                    list.push(name.clone());
                }
            }
        }
        ctx.set_fonts(fonts);
    }
}

#[cfg(not(windows))]
fn configure_system_fallback_fonts(_ctx: &egui::Context) {}

impl DupFinderApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        configure_system_fallback_fonts(&cc.egui_ctx);
        let available_drives = list_available_drives();
        let default_path = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(|p| PathBuf::from(p).to_string_lossy().into_owned())
            .unwrap_or_default();

        Self {
            available_drives,
            target_path: default_path,
            min_size_preset: MinSizePreset::NonEmpty,
            skip_hidden_and_system: true,
            skip_cloud_files: true,
            protect_os_and_programs: true,
            active_scan: None,
            active_delete: None,
            active_picker: None,
            groups: Vec::new(),
            filtered_indices: Vec::new(),
            cached_stats: CachedStats::default(),
            cache_dirty: false,
            expanded_groups: HashSet::new(),
            has_scanned: false,
            last_files_scanned: 0,
            last_bytes_scanned: 0,
            last_elapsed: Duration::ZERO,
            last_cancelled: false,
            scan_errors: Vec::new(),
            scan_total_errors: 0,
            show_errors: false,
            filter_text: String::new(),
            sort_order: SortOrder::WastedDesc,
            current_page: 0,
            delete_mode: DeleteMode::RecycleBin,
            confirm_modal_open: false,
            status_message: None,
            ui_error: None,
        }
    }

    fn is_busy(&self) -> bool {
        self.active_scan.is_some() || self.active_delete.is_some()
    }

    fn rebuild_cache_if_dirty(&mut self) {
        if !self.cache_dirty {
            return;
        }
        let query = self.filter_text.trim().to_lowercase();
        let mut is_visible = vec![false; self.groups.len()];
        self.filtered_indices.clear();
        for (i, g) in self.groups.iter().enumerate() {
            let matches = query.is_empty() || g.files.iter().any(|f| f.search_key.contains(&query));
            if matches {
                is_visible[i] = true;
                self.filtered_indices.push(i);
            }
        }

        let mut stats = CachedStats::default();
        for (i, g) in self.groups.iter().enumerate() {
            stats.total_dup_files += g.files.len().saturating_sub(1);
            stats.total_wasted = stats.total_wasted.saturating_add(g.wasted_bytes());
            let sc = g.selected_count();
            if is_visible[i] {
                stats.visible_sel_count += sc;
                stats.visible_sel_bytes = stats.visible_sel_bytes.saturating_add(g.selected_bytes());
                if g.all_selected() {
                    stats.visible_all_sel_groups += 1;
                }
                stats.visible_exec_sel_count += g
                    .files
                    .iter()
                    .filter(|f| f.selected && is_executable_or_system_file(&f.path))
                    .count();
            } else {
                stats.hidden_sel_count += sc;
            }
        }
        self.cached_stats = stats;
        self.cache_dirty = false;
    }

    fn clear_hidden_selections(&mut self) {
        let visible_set: HashSet<usize> = self.filtered_indices.iter().copied().collect();
        for (i, g) in self.groups.iter_mut().enumerate() {
            if !visible_set.contains(&i) {
                for f in &mut g.files {
                    f.selected = false;
                }
            }
        }
        self.cache_dirty = true;
    }

    fn start_folder_picker(&mut self) {
        if self.active_picker.is_some() || self.is_busy() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            let picked = rfd::FileDialog::new().pick_folder();
            let _ = tx.send(picked);
        });
        self.active_picker = Some(rx);
    }

    fn start_scan(&mut self) {
        if self.is_busy() {
            return;
        }
        let normalized = normalize_user_input_path(&self.target_path);
        if normalized.is_empty() {
            self.ui_error = Some("Introduce o elige una carpeta o unidad válida.".to_string());
            return;
        }
        self.target_path = normalized;
        let root = PathBuf::from(&self.target_path);

        self.ui_error = None;
        self.status_message = None;
        self.confirm_modal_open = false;
        self.current_page = 0;

        let (min_size, include_empty) = self.min_size_preset.to_options();
        let options = ScanOptions {
            roots: vec![root],
            min_size,
            include_empty,
            skip_hidden_and_system: self.skip_hidden_and_system,
            skip_cloud_files: self.skip_cloud_files,
            protect_os_and_programs: self.protect_os_and_programs,
        };

        let progress = Arc::new(ScanProgress::new());
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();

        let thread_progress = Arc::clone(&progress);
        let thread_cancel = Arc::clone(&cancel);
        thread::spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| {
                scan_duplicates(&options, &thread_progress, &thread_cancel)
            }))
            .map_err(|_| "Error interno inesperado durante el escaneo.".to_string());
            let _ = tx.send(res);
        });

        self.active_scan = Some(ActiveScan {
            rx,
            progress,
            cancel,
            started_at: Instant::now(),
        });
    }

    fn cancel_scan(&mut self) {
        if let Some(scan) = &self.active_scan {
            scan.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn cancel_delete(&mut self) {
        if let Some(del) = &self.active_delete {
            del.cancel.store(true, Ordering::Relaxed);
        }
    }

    fn start_delete(&mut self) {
        if self.is_busy() {
            return;
        }
        // Strictly scope deletion to visible (filtered) groups
        let mut targets: Vec<DeleteTarget> = Vec::new();
        for &idx in &self.filtered_indices {
            let g = &self.groups[idx];
            let allow_all = g.all_selected();
            let unselected_peers: Arc<Vec<PathBuf>> = Arc::new(
                g.files
                    .iter()
                    .filter(|f| !f.selected)
                    .map(|f| f.path.clone())
                    .collect(),
            );
            for f in g.files.iter().filter(|f| f.selected) {
                targets.push(DeleteTarget {
                    path: f.path.clone(),
                    expected_size: g.size,
                    expected_modified: f.modified,
                    expected_hash: g.hash.clone(),
                    allow_delete_all: allow_all,
                    unselected_peers: Arc::clone(&unselected_peers),
                });
            }
        }

        if targets.is_empty() {
            self.confirm_modal_open = false;
            return;
        }

        let total = targets.len();
        let mode = self.delete_mode;
        let progress = Arc::new(AtomicUsize::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let thread_progress = Arc::clone(&progress);
        let thread_cancel = Arc::clone(&cancel);

        self.confirm_modal_open = false;
        self.status_message = None;

        thread::spawn(move || {
            let res = catch_unwind(AssertUnwindSafe(|| {
                delete_files(targets, mode, &thread_progress, &thread_cancel)
            }))
            .map_err(|_| "Error interno inesperado durante la eliminación.".to_string());
            let _ = tx.send(res);
        });

        self.active_delete = Some(ActiveDelete {
            rx,
            progress,
            cancel,
            total,
        });
    }

    fn handle_close_request(&mut self, ctx: &egui::Context) {
        if ctx.input(|i| i.viewport().close_requested()) {
            if let Some(del) = &self.active_delete {
                del.cancel.store(true, Ordering::Relaxed);
                self.status_message = Some((
                    "Cancelando el borrado en curso antes de cerrar la ventana...".to_string(),
                    true,
                ));
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else if let Some(scan) = &self.active_scan {
                scan.cancel.store(true, Ordering::Relaxed);
            }
        }
    }

    fn poll_background_tasks(&mut self, ctx: &egui::Context) {
        let mut picker_done = false;
        if let Some(rx) = &self.active_picker {
            match rx.try_recv() {
                Ok(maybe_path) => {
                    picker_done = true;
                    if let Some(folder) = maybe_path {
                        self.target_path = folder.to_string_lossy().into_owned();
                        self.ui_error = None;
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    picker_done = true;
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if picker_done {
            self.active_picker = None;
        }

        let mut finished_scan: Option<Result<ScanResult, String>> = None;
        if let Some(scan) = &self.active_scan {
            match scan.rx.try_recv() {
                Ok(res) => finished_scan = Some(res),
                Err(TryRecvError::Disconnected) => {
                    finished_scan = Some(Err(
                        "El hilo de escaneo se cerró inesperadamente.".to_string(),
                    ));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(scan_outcome) = finished_scan {
            self.active_scan = None;
            match scan_outcome {
                Ok(res) => {
                    self.groups = res.groups;
                    sort_groups(&mut self.groups, self.sort_order);
                    self.expanded_groups.clear();
                    self.has_scanned = true;
                    self.last_files_scanned = res.files_scanned;
                    self.last_bytes_scanned = res.total_bytes_scanned;
                    self.last_elapsed = res.elapsed;
                    self.last_cancelled = res.cancelled;
                    self.scan_errors = res.errors;
                    self.scan_total_errors = res.total_errors;
                    self.show_errors =
                        self.groups.is_empty() && res.files_scanned == 0 && res.total_errors > 0;
                    self.current_page = 0;
                    self.cache_dirty = true;
                }
                Err(msg) => {
                    self.ui_error = Some(msg);
                }
            }
        }

        let mut finished_delete: Option<Result<DeleteReport, String>> = None;
        if let Some(del) = &self.active_delete {
            match del.rx.try_recv() {
                Ok(res) => finished_delete = Some(res),
                Err(TryRecvError::Disconnected) => {
                    finished_delete = Some(Err(
                        "El hilo de eliminación se cerró inesperadamente.".to_string(),
                    ));
                }
                Err(TryRecvError::Empty) => {}
            }
        }
        if let Some(del_outcome) = finished_delete {
            self.active_delete = None;
            match del_outcome {
                Ok(report) => {
                    let deleted_set: HashSet<PathBuf> =
                        report.deleted_paths.iter().cloned().collect();
                    let count = deleted_set.len();
                    prune_deleted(&mut self.groups, &deleted_set);
                    sort_groups(&mut self.groups, self.sort_order);
                    self.cache_dirty = true;

                    let (verb, space_label) = match report.mode {
                        DeleteMode::RecycleBin => {
                            ("enviados a la Papelera", "movidos a la Papelera")
                        }
                        DeleteMode::Permanent => ("eliminados permanentemente", "liberados"),
                    };
                    let cancel_note = if report.cancelled {
                        " (Operación cancelada por el usuario)."
                    } else {
                        "."
                    };
                    if report.errors.is_empty() {
                        self.status_message = Some((
                            format!(
                                "{count} archivos {verb} ({} {space_label}){cancel_note}",
                                format_bytes(report.freed_bytes)
                            ),
                            report.cancelled,
                        ));
                    } else {
                        let first_err = report
                            .errors
                            .first()
                            .map(|(p, e)| format!("{}: {e}", display_clean_path(p)))
                            .unwrap_or_default();
                        self.status_message = Some((
                            format!(
                                "{count} archivos {verb} ({} {space_label}){cancel_note} {} omitidos/errores (ej.: {first_err}).",
                                format_bytes(report.freed_bytes),
                                report.errors.len()
                            ),
                            true,
                        ));
                    }
                }
                Err(msg) => {
                    self.status_message = Some((msg, true));
                }
            }
        }

        if self.is_busy() || self.active_picker.is_some() {
            ctx.request_repaint_after(Duration::from_millis(80));
        }
    }

    fn render_top_panel(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("top_controls")
            .frame(
                egui::Frame::side_top_panel(&ctx.style()).inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.heading(RichText::new("DupFinder").strong().size(20.0));
                    ui.label(
                        RichText::new("Buscador rápido de archivos duplicados (BLAKE3)")
                            .color(Color32::GRAY),
                    );
                });

                ui.add_space(6.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Unidades:").small().color(Color32::GRAY));
                    for drive in &self.available_drives {
                        let drive_str = drive.to_string_lossy().into_owned();
                        let active = self.target_path.trim().eq_ignore_ascii_case(&drive_str);
                        let chip = egui::Button::new(RichText::new(&drive_str).small())
                            .selected(active);
                        if ui.add_enabled(!self.is_busy(), chip).clicked() {
                            self.target_path = drive_str;
                            self.ui_error = None;
                        }
                    }
                    if ui
                        .add_enabled(!self.is_busy(), egui::Button::new("↻").small())
                        .on_hover_text("Actualizar unidades detectadas")
                        .clicked()
                    {
                        self.available_drives = list_available_drives();
                    }
                });
                ui.add_space(4.0);

                let mut trigger_scan = false;
                ui.horizontal(|ui| {
                    ui.label("Carpeta / Disco:");
                    let text_width = (ui.available_width() - 310.0).max(180.0);
                    let resp = ui.add_enabled(
                        !self.is_busy(),
                        egui::TextEdit::singleline(&mut self.target_path)
                            .desired_width(text_width)
                            .hint_text(r"Ejemplo: D:\ o tu carpeta personal"),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_scan = true;
                    }

                    if ui
                        .add_enabled(
                            !self.is_busy() && self.active_picker.is_none(),
                            egui::Button::new("Elegir carpeta..."),
                        )
                        .clicked()
                    {
                        self.start_folder_picker();
                    }

                    if let Some(scan) = &self.active_scan {
                        let cancelling = scan.cancel.load(Ordering::Relaxed);
                        let label = if cancelling {
                            "Cancelando..."
                        } else {
                            "Cancelar escaneo"
                        };
                        let cancel_btn =
                            egui::Button::new(RichText::new(label).color(Color32::WHITE).strong())
                                .fill(if cancelling {
                                    Color32::from_gray(110)
                                } else {
                                    Color32::from_rgb(190, 60, 60)
                                });
                        if ui.add_enabled(!cancelling, cancel_btn).clicked() {
                            self.cancel_scan();
                        }
                    } else {
                        let scan_btn = egui::Button::new(
                            RichText::new("Buscar duplicados")
                                .color(Color32::WHITE)
                                .strong(),
                        )
                        .fill(Color32::from_rgb(35, 115, 210));
                        if ui.add_enabled(!self.is_busy(), scan_btn).clicked() {
                            trigger_scan = true;
                        }
                    }
                });
                if trigger_scan {
                    self.start_scan();
                }

                ui.add_space(4.0);

                ui.horizontal_wrapped(|ui| {
                    ui.label("Tamaño mínimo:");
                    ui.add_enabled_ui(!self.is_busy(), |ui| {
                        egui::ComboBox::from_id_salt("min_size_combo")
                            .selected_text(self.min_size_preset.label_es())
                            .show_ui(ui, |ui| {
                                for preset in MinSizePreset::ALL {
                                    ui.selectable_value(
                                        &mut self.min_size_preset,
                                        preset,
                                        preset.label_es(),
                                    );
                                }
                            });
                        ui.add_space(10.0);
                        ui.checkbox(
                            &mut self.protect_os_and_programs,
                            "Proteger Windows y programas",
                        );
                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut self.skip_hidden_and_system,
                            "Omitir ocultos y sistema",
                        );
                        ui.add_space(8.0);
                        ui.checkbox(
                            &mut self.skip_cloud_files,
                            "Omitir nube (OneDrive)",
                        );
                    });
                });

                if !self.protect_os_and_programs {
                    ui.colored_label(
                        Color32::from_rgb(230, 150, 50),
                        "⚠ Escaneo sin protección de carpetas de sistema/programas",
                    );
                } else {
                    let norm_preview = normalize_user_input_path(&self.target_path);
                    if !norm_preview.is_empty()
                        && is_protected_os_or_program_dir(std::path::Path::new(&norm_preview))
                    {
                        ui.colored_label(
                            Color32::from_rgb(230, 160, 60),
                            "ℹ Esta carpeta está protegida (Windows/programas). Desmarca «Proteger Windows y programas» si deseas analizarla.",
                        );
                    }
                }

                if let Some(err) = &self.ui_error {
                    ui.add_space(4.0);
                    ui.colored_label(Color32::from_rgb(220, 80, 80), err);
                }

                if let Some(scan) = &self.active_scan {
                    ui.add_space(8.0);
                    egui::Frame::group(ui.style())
                        .inner_margin(Margin::symmetric(10, 8))
                        .corner_radius(CornerRadius::same(6))
                        .show(ui, |ui| {
                            let phase = scan.progress.phase();
                            let elapsed = scan.started_at.elapsed().as_secs_f32();
                            let scanned = scan.progress.files_scanned.load(Ordering::Relaxed);
                            let hashed = scan.progress.hashed_files.load(Ordering::Relaxed);
                            let total_hash = scan.progress.total_to_hash.load(Ordering::Relaxed);
                            let candidates =
                                scan.progress.size_candidates.load(Ordering::Relaxed);
                            let errs = scan.progress.errors_count.load(Ordering::Relaxed);

                            ui.horizontal(|ui| {
                                ui.strong(phase.label_es());
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        ui.label(format!("{elapsed:.1} s"));
                                    },
                                );
                            });

                            let bar = if matches!(
                                phase,
                                ScanPhase::PartialHashing | ScanPhase::FullHashing
                            ) && total_hash > 0
                            {
                                let frac = (hashed as f32 / total_hash as f32).clamp(0.0, 1.0);
                                egui::ProgressBar::new(frac)
                                    .show_percentage()
                                    .animate(true)
                            } else {
                                egui::ProgressBar::new(0.0)
                                    .text("Analizando...")
                                    .animate(true)
                            };
                            ui.add(bar);

                            ui.horizontal_wrapped(|ui| {
                                ui.label(format!("Archivos vistos: {scanned}"));
                                ui.separator();
                                ui.label(format!("Candidatos por tamaño: {candidates}"));
                                if total_hash > 0 {
                                    ui.separator();
                                    ui.label(format!("Hasheados: {hashed} / {total_hash}"));
                                }
                                if errs > 0 {
                                    ui.separator();
                                    ui.colored_label(
                                        Color32::from_rgb(220, 150, 50),
                                        format!("Omitidos por error: {errs}"),
                                    );
                                }
                            });
                        });
                }

                if let Some(del) = &self.active_delete {
                    ui.add_space(8.0);
                    let done = del.progress.load(Ordering::Relaxed);
                    let cancelling = del.cancel.load(Ordering::Relaxed);
                    let frac = if del.total > 0 {
                        (done as f32 / del.total as f32).clamp(0.0, 1.0)
                    } else {
                        1.0
                    };
                    let mut do_cancel = false;
                    egui::Frame::group(ui.style())
                        .inner_margin(Margin::symmetric(10, 8))
                        .corner_radius(CornerRadius::same(6))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.strong(format!(
                                    "Eliminando archivos ({done} / {})...",
                                    del.total
                                ));
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        let label = if cancelling {
                                            "Cancelando..."
                                        } else {
                                            "Cancelar borrado"
                                        };
                                        if ui
                                            .add_enabled(!cancelling, egui::Button::new(label))
                                            .clicked()
                                        {
                                            do_cancel = true;
                                        }
                                    },
                                );
                            });
                            ui.add(egui::ProgressBar::new(frac).show_percentage().animate(true));
                        });
                    if do_cancel {
                        self.cancel_delete();
                    }
                }
            });
    }

    fn render_bottom_panel(&mut self, ctx: &egui::Context) {
        let sel_count = self.cached_stats.visible_sel_count;
        let sel_bytes = self.cached_stats.visible_sel_bytes;
        let hidden_sel = self.cached_stats.hidden_sel_count;
        let mut do_clear_hidden = false;

        egui::TopBottomPanel::bottom("bottom_actions")
            .frame(
                egui::Frame::side_top_panel(&ctx.style()).inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                if let Some((msg, is_warn)) = &self.status_message {
                    let color = if *is_warn {
                        Color32::from_rgb(230, 160, 60)
                    } else {
                        Color32::from_rgb(70, 185, 110)
                    };
                    ui.colored_label(color, msg);
                    ui.add_space(4.0);
                }

                if hidden_sel > 0 {
                    ui.horizontal_wrapped(|ui| {
                        ui.colored_label(
                            Color32::from_rgb(230, 160, 60),
                            format!(
                                "ℹ {hidden_sel} seleccionado(s) oculto(s) por el filtro (no se borrarán)"
                            ),
                        );
                        if ui
                            .add_enabled(!self.is_busy(), egui::Button::new("Limpiar ocultos").small())
                            .clicked()
                        {
                            do_clear_hidden = true;
                        }
                    });
                    ui.add_space(2.0);
                }

                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(!self.is_busy(), |ui| {
                        ui.radio_value(
                            &mut self.delete_mode,
                            DeleteMode::RecycleBin,
                            "Enviar a la Papelera de reciclaje",
                        );
                        let is_permanent = self.delete_mode == DeleteMode::Permanent;
                        ui.radio_value(
                            &mut self.delete_mode,
                            DeleteMode::Permanent,
                            RichText::new("Eliminar permanentemente").color(if is_permanent {
                                Color32::from_rgb(220, 75, 75)
                            } else {
                                ui.visuals().text_color()
                            }),
                        );
                    });

                    if self.delete_mode == DeleteMode::Permanent {
                        ui.colored_label(
                            Color32::from_rgb(220, 75, 75),
                            "⚠ Acción irreversible",
                        );
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let btn_text = if sel_count > 0 {
                            format!(
                                "Eliminar seleccionados ({sel_count} · {})",
                                format_bytes(sel_bytes)
                            )
                        } else {
                            "Eliminar seleccionados (0)".to_string()
                        };

                        let fill = if self.delete_mode == DeleteMode::Permanent {
                            Color32::from_rgb(185, 45, 45)
                        } else {
                            Color32::from_rgb(200, 110, 35)
                        };
                        let btn =
                            egui::Button::new(RichText::new(btn_text).color(Color32::WHITE).strong())
                                .fill(if sel_count > 0 && !self.is_busy() {
                                    fill
                                } else {
                                    Color32::from_gray(90)
                                });

                        if ui
                            .add_enabled(sel_count > 0 && !self.is_busy(), btn)
                            .clicked()
                        {
                            self.confirm_modal_open = true;
                        }
                    });
                });
            });

        if do_clear_hidden {
            self.clear_hidden_selections();
        }
    }

    fn render_results(&mut self, ui: &mut egui::Ui) {
        if !self.has_scanned {
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(120.0);
                    ui.heading(
                        RichText::new("Selecciona una carpeta o disco").color(Color32::GRAY),
                    );
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Pulsa «Buscar duplicados» para analizar el contenido en paralelo.",
                        )
                        .color(Color32::GRAY),
                    );
                });
            });
            return;
        }

        let total_groups = self.groups.len();
        let total_dup_files = self.cached_stats.total_dup_files;
        let total_wasted = self.cached_stats.total_wasted;

        egui::Frame::group(ui.style())
            .inner_margin(Margin::symmetric(12, 8))
            .corner_radius(CornerRadius::same(6))
            .show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    if self.last_cancelled {
                        ui.colored_label(Color32::from_rgb(230, 150, 50), "Escaneo cancelado.");
                        ui.separator();
                    }
                    ui.label(format!("Grupos: {total_groups}"));
                    ui.separator();
                    ui.label(format!("Copias duplicadas: {total_dup_files}"));
                    ui.separator();
                    ui.strong(format!("Recuperable: {}", format_bytes(total_wasted)));
                    ui.separator();
                    ui.label(format!(
                        "Analizados: {} ({})",
                        self.last_files_scanned,
                        format_bytes(self.last_bytes_scanned)
                    ));
                    ui.separator();
                    ui.label(format!("Tiempo: {:.2} s", self.last_elapsed.as_secs_f32()));

                    if self.scan_total_errors > 0 {
                        ui.separator();
                        let label = format!("Errores acceso: {}", self.scan_total_errors);
                        if ui
                            .small_button(
                                RichText::new(label).color(Color32::from_rgb(230, 150, 50)),
                            )
                            .clicked()
                        {
                            self.show_errors = !self.show_errors;
                        }
                    }
                });

                if self.show_errors && !self.scan_errors.is_empty() {
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical()
                        .id_salt("errors_scroll")
                        .max_height(100.0)
                        .show(ui, |ui| {
                            for err in &self.scan_errors {
                                ui.label(RichText::new(err).small().color(Color32::GRAY));
                            }
                            if self.scan_total_errors > self.scan_errors.len() {
                                ui.label(
                                    RichText::new(format!(
                                        "... y {} errores más no mostrados.",
                                        self.scan_total_errors - self.scan_errors.len()
                                    ))
                                    .small()
                                    .italics(),
                                );
                            }
                        });
                }
            });

        if self.groups.is_empty() {
            let root_failed = self.last_files_scanned == 0 && self.scan_total_errors > 0;
            ui.centered_and_justified(|ui| {
                ui.vertical_centered(|ui| {
                    ui.add_space(100.0);
                    if self.last_cancelled {
                        ui.heading(
                            RichText::new("Escaneo cancelado")
                                .color(Color32::from_rgb(230, 150, 50)),
                        );
                    } else if root_failed {
                        ui.heading(
                            RichText::new("No se pudo analizar la ruta indicada")
                                .color(Color32::from_rgb(230, 150, 50)),
                        );
                        ui.add_space(6.0);
                        ui.label(
                            RichText::new("Revisa los errores de acceso mostrados arriba.")
                                .color(Color32::GRAY),
                        );
                    } else {
                        ui.heading(
                            RichText::new("No se encontraron archivos duplicados")
                                .color(Color32::from_rgb(70, 185, 110)),
                        );
                    }
                });
            });
            return;
        }

        ui.add_space(6.0);

        let is_busy = self.is_busy();
        let active_query = self.filter_text.trim().to_lowercase();
        let fq: Option<&str> = (!active_query.is_empty()).then_some(active_query.as_str());

        ui.add_enabled_ui(!is_busy, |ui| {
            // Row 1: Smart selection actions (fits cleanly even at 820 px)
            ui.horizontal_wrapped(|ui| {
                if ui.button("Conservar más antiguo").clicked() {
                    apply_keep_oldest_indices(&mut self.groups, &self.filtered_indices, fq);
                    self.cache_dirty = true;
                }
                if ui.button("Conservar más reciente").clicked() {
                    apply_keep_newest_indices(&mut self.groups, &self.filtered_indices, fq);
                    self.cache_dirty = true;
                }
                if ui.button("Conservar ruta más corta").clicked() {
                    apply_keep_shortest_path_indices(&mut self.groups, &self.filtered_indices, fq);
                    self.cache_dirty = true;
                }
                if ui.button("Deseleccionar").clicked() {
                    clear_selection_indices(&mut self.groups, &self.filtered_indices, None);
                    self.cache_dirty = true;
                }
                if fq.is_some() {
                    ui.label(
                        RichText::new("(solo coincidencias)")
                            .small()
                            .color(Color32::GRAY),
                    )
                    .on_hover_text(format!(
                        "La selección inteligente solo marca archivos coincidentes con el filtro en los {} grupos visibles.",
                        self.filtered_indices.len()
                    ));
                }
            });

            ui.add_space(4.0);

            // Row 2: Filter & sort controls on their own row so nothing overflows at 1120 px or 820 px
            ui.horizontal_wrapped(|ui| {
                ui.label("Filtrar:");
                let filter_resp = ui.add(
                    egui::TextEdit::singleline(&mut self.filter_text)
                        .desired_width(220.0)
                        .hint_text("Nombre o ruta..."),
                );
                if filter_resp.changed() {
                    self.current_page = 0;
                    self.cache_dirty = true;
                }
                if fq.is_some()
                    && ui
                        .small_button("×")
                        .on_hover_text("Limpiar filtro")
                        .clicked()
                {
                    self.filter_text.clear();
                    self.current_page = 0;
                    self.cache_dirty = true;
                }

                ui.add_space(8.0);
                ui.label("Ordenar:");
                let prev_sort = self.sort_order;
                egui::ComboBox::from_id_salt("sort_combo")
                    .selected_text(self.sort_order.label_es())
                    .show_ui(ui, |ui| {
                        for order in SortOrder::ALL {
                            ui.selectable_value(&mut self.sort_order, order, order.label_es());
                        }
                    });
                if self.sort_order != prev_sort {
                    sort_groups(&mut self.groups, self.sort_order);
                    self.current_page = 0;
                    self.cache_dirty = true;
                }

                if fq.is_some() {
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new(format!(
                            "{} / {} grupos",
                            self.filtered_indices.len(),
                            total_groups
                        ))
                        .small()
                        .color(Color32::GRAY),
                    );
                }
            });
        });

        self.rebuild_cache_if_dirty();
        ui.add_space(6.0);

        if self.filtered_indices.is_empty() {
            ui.add_space(40.0);
            ui.vertical_centered(|ui| {
                ui.label("Ningún grupo coincide con el filtro actual.");
            });
            return;
        }

        let total_pages = (self.filtered_indices.len() + GROUPS_PER_PAGE - 1) / GROUPS_PER_PAGE;
        if self.current_page >= total_pages {
            self.current_page = total_pages.saturating_sub(1);
        }
        let start = self.current_page * GROUPS_PER_PAGE;
        let end = (start + GROUPS_PER_PAGE).min(self.filtered_indices.len());
        let page_indices: Vec<usize> = self.filtered_indices[start..end].to_vec();

        if total_pages > 1 {
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(self.current_page > 0, egui::Button::new("◀ Anterior"))
                    .clicked()
                {
                    self.current_page -= 1;
                }
                ui.label(format!(
                    "Página {} de {} ({} grupos filtrados)",
                    self.current_page + 1,
                    total_pages,
                    self.filtered_indices.len()
                ));
                if ui
                    .add_enabled(
                        self.current_page + 1 < total_pages,
                        egui::Button::new("Siguiente ▶"),
                    )
                    .clicked()
                {
                    self.current_page += 1;
                }
            });
            ui.add_space(4.0);
        }

        let mut selection_changed = false;
        egui::ScrollArea::vertical()
            .id_salt("groups_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for group_idx in page_indices {
                    let group = &mut self.groups[group_idx];
                    let group_id = group.id;
                    let primary_name = group
                        .files
                        .first()
                        .map(|f| f.name.clone())
                        .unwrap_or_default();
                    let all_sel = group.all_selected();
                    let wasted = group.wasted_bytes();
                    let copy_count = group.files.len();
                    let size = group.size;
                    let short_hash = group.short_hash.clone();
                    let full_hash = group.hash.clone();
                    let expanded = self.expanded_groups.contains(&group_id);
                    let visible_files = if expanded {
                        group.files.len()
                    } else {
                        group.files.len().min(INITIAL_FILES_SHOWN_PER_GROUP)
                    };

                    let clean_paths: Vec<String> = group
                        .files
                        .iter()
                        .map(|f| {
                            if f.parent.is_empty() {
                                f.name.clone()
                            } else if f.parent.ends_with(std::path::MAIN_SEPARATOR) {
                                format!("{}{}", f.parent, f.name)
                            } else {
                                format!("{}{}{}", f.parent, std::path::MAIN_SEPARATOR, f.name)
                            }
                        })
                        .collect();
                    let group_prefix = common_dir_prefix(&clean_paths);

                    egui::Frame::group(ui.style())
                        .inner_margin(Margin::symmetric(10, 8))
                        .corner_radius(CornerRadius::same(6))
                        .show(ui, |ui| {
                            ui.horizontal_wrapped(|ui| {
                                ui.strong(&primary_name);
                                ui.separator();
                                ui.label(format!("{} c/u", format_bytes(size)));
                                ui.separator();
                                ui.label(format!("{copy_count} copias"));
                                ui.separator();
                                ui.colored_label(
                                    Color32::from_rgb(90, 175, 240),
                                    format!("Recuperable: {}", format_bytes(wasted)),
                                );
                                ui.separator();
                                ui.label(
                                    RichText::new(format!("BLAKE3: {short_hash}"))
                                        .small()
                                        .monospace()
                                        .color(Color32::GRAY),
                                )
                                .on_hover_text(format!("BLAKE3 completo: {full_hash}"));
                                if all_sel {
                                    ui.colored_label(
                                        Color32::from_rgb(230, 75, 75),
                                        RichText::new("⚠ ¡Todas las copias están marcadas!")
                                            .strong(),
                                    );
                                }
                            });

                            ui.add_space(4.0);

                            for (file_idx, file) in
                                group.files.iter_mut().take(visible_files).enumerate()
                            {
                                ui.horizontal(|ui| {
                                    if ui
                                        .add_enabled(
                                            !is_busy,
                                            egui::Checkbox::new(&mut file.selected, ""),
                                        )
                                        .changed()
                                    {
                                        selection_changed = true;
                                    }
                                    let display_path = &clean_paths[file_idx];
                                    let avail = (ui.available_width() - 190.0).max(120.0);
                                    let max_chars = (avail / 7.5).floor().max(16.0) as usize;
                                    let shown_path =
                                        truncate_path_in_group(display_path, &group_prefix, max_chars);
                                    let row_matches_filter =
                                        fq.map_or(true, |q| file.search_key.contains(q));
                                    let mut path_text = RichText::new(shown_path)
                                        .monospace()
                                        .size(12.0);
                                    if fq.is_some() {
                                        if row_matches_filter {
                                            path_text =
                                                path_text.color(ui.visuals().strong_text_color());
                                        } else {
                                            let dimmed = if ui.visuals().dark_mode {
                                                Color32::from_gray(140)
                                            } else {
                                                Color32::from_gray(105)
                                            };
                                            path_text = path_text.color(dimmed);
                                        }
                                    }
                                    ui.add_sized(
                                        [avail, 18.0],
                                        egui::Label::new(path_text).truncate(),
                                    )
                                    .on_hover_text(display_path);

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui
                                                .small_button("Ver")
                                                .on_hover_text("Mostrar en el Explorador")
                                                .clicked()
                                            {
                                                reveal_in_explorer(&file.path);
                                            }
                                            ui.label(
                                                RichText::new(&file.modified_str)
                                                    .small()
                                                    .color(Color32::GRAY),
                                            );
                                        },
                                    );
                                });
                            }

                            if group.files.len() > INITIAL_FILES_SHOWN_PER_GROUP {
                                ui.add_space(4.0);
                                if expanded {
                                    if ui.small_button("Contraer lista").clicked() {
                                        self.expanded_groups.remove(&group_id);
                                    }
                                } else {
                                    let hidden = group.files.len() - visible_files;
                                    if ui
                                        .small_button(format!(
                                            "Mostrar las {hidden} copias restantes..."
                                        ))
                                        .clicked()
                                    {
                                        self.expanded_groups.insert(group_id);
                                    }
                                }
                            }
                        });
                    ui.add_space(6.0);
                }
            });

        if selection_changed {
            self.cache_dirty = true;
        }
    }

    fn render_confirm_modal(&mut self, ctx: &egui::Context) {
        if !self.confirm_modal_open {
            return;
        }
        let sel_count = self.cached_stats.visible_sel_count;
        let sel_bytes = self.cached_stats.visible_sel_bytes;
        let all_sel_groups = self.cached_stats.visible_all_sel_groups;
        let exec_sel_count = self.cached_stats.visible_exec_sel_count;
        let hidden_sel = self.cached_stats.hidden_sel_count;
        let mut do_confirm = false;
        let mut do_cancel = false;

        let modal_resp =
            egui::Modal::new(egui::Id::new("confirm_delete_modal")).show(ctx, |ui| {
                ui.set_min_width(430.0);
                ui.heading("Confirmar eliminación");
                ui.add_space(8.0);

                let action_text = match self.delete_mode {
                    DeleteMode::RecycleBin => "enviar a la Papelera de reciclaje",
                    DeleteMode::Permanent => "ELIMINAR PERMANENTEMENTE",
                };
                ui.label(format!(
                    "Vas a {action_text} {sel_count} archivo(s) visible(s) por un total de {}.",
                    format_bytes(sel_bytes)
                ));

                if hidden_sel > 0 {
                    ui.add_space(4.0);
                    ui.colored_label(
                        Color32::from_rgb(230, 160, 60),
                        format!(
                            "Nota: {hidden_sel} archivo(s) seleccionados fuera del filtro actual NO se eliminarán."
                        ),
                    );
                }

                if self.delete_mode == DeleteMode::Permanent {
                    ui.add_space(6.0);
                    ui.colored_label(
                        Color32::from_rgb(225, 70, 70),
                        RichText::new("⚠ El borrado permanente no se puede deshacer.").strong(),
                    );
                }

                if exec_sel_count > 0 {
                    ui.add_space(8.0);
                    egui::Frame::group(ui.style())
                        .fill(Color32::from_rgba_unmultiplied(200, 120, 20, 45))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.colored_label(
                                Color32::from_rgb(245, 180, 75),
                                RichText::new(format!(
                                    "⚠ Atención: {exec_sel_count} archivo(s) seleccionado(s) son ejecutables o librerías (.exe/.dll/.sys...). Borrarlos puede dañar programas."
                                ))
                                .strong(),
                            );
                        });
                }

                if all_sel_groups > 0 {
                    ui.add_space(8.0);
                    egui::Frame::group(ui.style())
                        .fill(Color32::from_rgba_unmultiplied(180, 40, 40, 45))
                        .inner_margin(Margin::same(8))
                        .show(ui, |ui| {
                            ui.colored_label(
                                Color32::from_rgb(245, 110, 110),
                                RichText::new(format!(
                                    "¡ATENCIÓN! En {all_sel_groups} grupo(s) has marcado TODAS las copias. Perderás esos archivos por completo."
                                ))
                                .strong(),
                            );
                        });
                }

                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    let btn_color = if self.delete_mode == DeleteMode::Permanent {
                        Color32::from_rgb(185, 45, 45)
                    } else {
                        Color32::from_rgb(200, 110, 35)
                    };
                    let confirm_btn = egui::Button::new(
                        RichText::new("Confirmar").color(Color32::WHITE).strong(),
                    )
                    .fill(btn_color);

                    if ui.add(confirm_btn).clicked() {
                        do_confirm = true;
                    }
                    if ui.button("Cancelar").clicked() {
                        do_cancel = true;
                    }
                });
            });

        if modal_resp.should_close() {
            do_cancel = true;
        }

        if do_confirm {
            self.start_delete();
        } else if do_cancel {
            self.confirm_modal_open = false;
        }
    }
}

impl eframe::App for DupFinderApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.handle_close_request(ctx);
        self.poll_background_tasks(ctx);
        self.rebuild_cache_if_dirty();
        self.render_top_panel(ctx);
        self.render_bottom_panel(ctx);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::central_panel(&ctx.style()).inner_margin(Margin::symmetric(14, 10)),
            )
            .show(ctx, |ui| {
                self.render_results(ui);
            });

        self.render_confirm_modal(ctx);
    }
}
