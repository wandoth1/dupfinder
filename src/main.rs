#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod deleter;
mod model;
mod scanner;

fn main() -> eframe::Result<()> {
    let options = eframe::NativeOptions {
        viewport: eframe::egui::ViewportBuilder::default()
            .with_inner_size([1120.0, 740.0])
            .with_min_inner_size([820.0, 540.0]),
        ..Default::default()
    };

    eframe::run_native(
        "DupFinder - Buscador de Archivos Duplicados",
        options,
        Box::new(|cc| Ok(Box::new(app::DupFinderApp::new(cc)))),
    )
}
