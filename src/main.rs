#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod backend;
mod export;
mod model;
mod ui;

use std::sync::Arc;

use eframe::egui;

use crate::ui::AirlockApp;

const APP_ICON_PNG: &[u8] = include_bytes!("../assets/airlock-icon-128.png");

fn load_app_icon() -> Option<Arc<egui::IconData>> {
    let img = image::load_from_memory(APP_ICON_PNG).ok()?.to_rgba8();
    let (width, height) = img.dimensions();
    Some(Arc::new(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    }))
}

fn main() -> eframe::Result {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Airlock — Wi-Fi Manager")
        .with_app_id("airlock")
        .with_inner_size([920.0, 620.0])
        .with_min_inner_size([680.0, 420.0]);

    if let Some(icon) = load_app_icon() {
        viewport = viewport.with_icon(icon);
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    eframe::run_native(
        "airlock",
        options,
        Box::new(|cc| Ok(Box::new(AirlockApp::new(cc)))),
    )
}
