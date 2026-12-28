use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Color32, CornerRadius, Frame, Layout, Margin, Pos2, Rect, RichText, Sense, Stroke,
    StrokeKind, Vec2,
};
use qrcode::{Color as QrColor, QrCode};

use crate::backend::create_backend;
use crate::export::{ExportFormat, format_export, save_qr_png, write_restricted_file};
use crate::model::{PasswordState, SecurityType, WifiProfile};

const BG_CANVAS: Color32 = Color32::from_rgb(14, 17, 23);
const BG_SURFACE: Color32 = Color32::from_rgb(22, 27, 36);
const BG_SURFACE_ACTIVE: Color32 = Color32::from_rgb(24, 34, 44);
const BG_INPUT: Color32 = Color32::from_rgb(11, 14, 19);
const BORDER_SUBTLE: Color32 = Color32::from_rgb(38, 48, 66);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(241, 245, 249);
const TEXT_SECONDARY: Color32 = Color32::from_rgb(148, 163, 184);
const TEXT_MUTED: Color32 = Color32::from_rgb(100, 116, 139);
const ACCENT_GREEN: Color32 = Color32::from_rgb(52, 211, 153);
const ACCENT_SKY: Color32 = Color32::from_rgb(56, 189, 248);
const ACCENT_AMBER: Color32 = Color32::from_rgb(251, 191, 36);
const ACCENT_DANGER: Color32 = Color32::from_rgb(248, 113, 113);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PasswordIntent {
    Reveal,
    Copy,
    ShowQr,
}

enum WorkerCmd {
    Refresh,
    FetchPassword {
        id: String,
        ssid: String,
        intent: PasswordIntent,
    },
    SetAutoconnect {
        id: String,
        ssid: String,
        enabled: bool,
    },
    DisableAllAutoconnect {
        targets: Vec<(String, String)>,
    },
    Forget {
        id: String,
        ssid: String,
    },
    Connect {
        id: String,
        ssid: String,
    },
    Disconnect {
        id: String,
        ssid: String,
    },
    ExportAll {
        profiles: Vec<WifiProfile>,
        format: ExportFormat,
        path: PathBuf,
    },
}

enum WorkerEvent {
    Refreshed(Result<Vec<WifiProfile>, String>),
    PasswordFetched {
        id: String,
        result: Result<Option<String>, String>,
        intent: PasswordIntent,
    },
    AutoconnectUpdated {
        id: String,
        ssid: String,
        enabled: bool,
        result: Result<(), String>,
    },
    AllAutoconnectDisabled {
        disabled_ids: Vec<String>,
        errors: Vec<String>,
    },
    Forgotten {
        id: String,
        ssid: String,
        result: Result<(), String>,
    },
    ConnectionChanged {
        id: String,
        ssid: String,
        connected: bool,
        result: Result<(), String>,
    },
    ExportFinished {
        path: PathBuf,
        failed_ssids: Vec<String>,
        result: Result<usize, String>,
    },
}

struct Toast {
    message: String,
    is_error: bool,
    created_at: Instant,
}

pub struct AirlockApp {
    platform_name: &'static str,
    cmd_tx: Sender<WorkerCmd>,
    event_rx: Receiver<WorkerEvent>,
    profiles: Vec<WifiProfile>,
    loading_list: bool,
    busy_ids: HashSet<String>,
    bulk_busy: bool,
    revealed_ids: HashSet<String>,
    confirm_forget_id: Option<String>,
    qr_modal_id: Option<String>,
    search_query: String,
    only_autoconnect: bool,
    toast: Option<Toast>,
}

impl AirlockApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        apply_minimal_dark_theme(&cc.egui_ctx);

        let backend = create_backend();
        let platform_name = backend.platform_name();
        let (cmd_tx, cmd_rx) = mpsc::channel::<WorkerCmd>();
        let (event_tx, event_rx) = mpsc::channel::<WorkerEvent>();
        let repaint_ctx = cc.egui_ctx.clone();

        thread::spawn(move || {
            while let Ok(cmd) = cmd_rx.recv() {
                let event = match cmd {
                    WorkerCmd::Refresh => WorkerEvent::Refreshed(backend.list_profiles()),
                    WorkerCmd::FetchPassword { id, ssid, intent } => {
                        let result = backend.get_password(&id, &ssid);
                        WorkerEvent::PasswordFetched { id, result, intent }
                    }
                    WorkerCmd::SetAutoconnect { id, ssid, enabled } => {
                        let result = backend.set_autoconnect(&id, &ssid, enabled);
                        WorkerEvent::AutoconnectUpdated {
                            id,
                            ssid,
                            enabled,
                            result,
                        }
                    }
                    WorkerCmd::DisableAllAutoconnect { targets } => {
                        let mut disabled_ids = Vec::new();
                        let mut errors = Vec::new();
                        for (id, ssid) in targets {
                            match backend.set_autoconnect(&id, &ssid, false) {
                                Ok(()) => disabled_ids.push(id),
                                Err(e) => errors.push(format!("{ssid}: {e}")),
                            }
                        }
                        WorkerEvent::AllAutoconnectDisabled {
                            disabled_ids,
                            errors,
                        }
                    }
                    WorkerCmd::Forget { id, ssid } => {
                        let result = backend.forget(&id, &ssid);
                        WorkerEvent::Forgotten { id, ssid, result }
                    }
                    WorkerCmd::Connect { id, ssid } => {
                        let result = backend.connect(&id, &ssid);
                        WorkerEvent::ConnectionChanged {
                            id,
                            ssid,
                            connected: true,
                            result,
                        }
                    }
                    WorkerCmd::Disconnect { id, ssid } => {
                        let result = backend.disconnect(&id, &ssid);
                        WorkerEvent::ConnectionChanged {
                            id,
                            ssid,
                            connected: false,
                            result,
                        }
                    }
                    WorkerCmd::ExportAll {
                        mut profiles,
                        format,
                        path,
                    } => {
                        let mut failed_ssids = Vec::new();
                        for p in &mut profiles {
                            if p.security == SecurityType::Open {
                                continue;
                            }
                            match &p.password {
                                PasswordState::NotLoaded | PasswordState::Error(_) => {
                                    match backend.get_password(&p.id, &p.ssid) {
                                        Ok(Some(pass)) if !pass.is_empty() => {
                                            p.password = PasswordState::Loaded(Some(pass));
                                        }
                                        Ok(_) => {
                                            failed_ssids.push(p.ssid.clone());
                                            p.password = PasswordState::Error(
                                                "contraseña no disponible".to_string(),
                                            );
                                        }
                                        Err(e) => {
                                            failed_ssids.push(p.ssid.clone());
                                            p.password = PasswordState::Error(e);
                                        }
                                    }
                                }
                                PasswordState::Loaded(Some(pass)) if !pass.is_empty() => {}
                                PasswordState::Loaded(_) => {
                                    failed_ssids.push(p.ssid.clone());
                                    p.password = PasswordState::Error(
                                        "contraseña no disponible".to_string(),
                                    );
                                }
                                PasswordState::Loading => {
                                    failed_ssids.push(p.ssid.clone());
                                }
                            }
                        }
                        let count = profiles.len();
                        let result = format_export(&profiles, format).and_then(|content| {
                            write_restricted_file(&path, &content).map(|()| count)
                        });
                        WorkerEvent::ExportFinished {
                            path,
                            failed_ssids,
                            result,
                        }
                    }
                };
                if event_tx.send(event).is_err() {
                    break;
                }
                repaint_ctx.request_repaint();
            }
        });

        let _ = cmd_tx.send(WorkerCmd::Refresh);

        Self {
            platform_name,
            cmd_tx,
            event_rx,
            profiles: Vec::new(),
            loading_list: true,
            busy_ids: HashSet::new(),
            bulk_busy: false,
            revealed_ids: HashSet::new(),
            confirm_forget_id: None,
            qr_modal_id: None,
            search_query: String::new(),
            only_autoconnect: false,
            toast: None,
        }
    }

    fn set_toast(&mut self, message: impl Into<String>, is_error: bool) {
        self.toast = Some(Toast {
            message: message.into(),
            is_error,
            created_at: Instant::now(),
        });
    }

    fn drain_events(&mut self, ctx: &egui::Context) {
        while let Ok(event) = self.event_rx.try_recv() {
            match event {
                WorkerEvent::Refreshed(res) => {
                    self.loading_list = false;
                    match res {
                        Ok(new_profiles) => {
                            // Invalidate cached passwords on refresh so changes in the OS are reflected.
                            self.revealed_ids.clear();
                            if let Some(modal_id) = &self.qr_modal_id
                                && !new_profiles.iter().any(|p| &p.id == modal_id)
                            {
                                self.qr_modal_id = None;
                            }
                            self.profiles = new_profiles;
                        }
                        Err(e) => self.set_toast(format!("Error al listar redes: {e}"), true),
                    }
                }
                WorkerEvent::PasswordFetched { id, result, intent } => {
                    self.busy_ids.remove(&id);
                    if let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) {
                        match result {
                            Ok(pass) => {
                                p.password = PasswordState::Loaded(pass.clone());
                                match intent {
                                    PasswordIntent::Reveal => {
                                        self.revealed_ids.insert(id);
                                    }
                                    PasswordIntent::Copy => {
                                        if let Some(text) = pass {
                                            ctx.copy_text(text);
                                            let ssid = p.ssid.clone();
                                            self.set_toast(
                                                format!("Contraseña de «{ssid}» copiada"),
                                                false,
                                            );
                                        } else {
                                            let ssid = p.ssid.clone();
                                            self.set_toast(
                                                format!("«{ssid}» no tiene contraseña guardada"),
                                                false,
                                            );
                                        }
                                    }
                                    PasswordIntent::ShowQr => {
                                        self.qr_modal_id = Some(id);
                                    }
                                }
                            }
                            Err(e) => {
                                p.password = PasswordState::Error(e.clone());
                                self.set_toast(format!("No se pudo leer la clave: {e}"), true);
                            }
                        }
                    }
                }
                WorkerEvent::AutoconnectUpdated {
                    id,
                    ssid,
                    enabled,
                    result,
                } => {
                    self.busy_ids.remove(&id);
                    match result {
                        Ok(()) => {
                            if let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) {
                                p.autoconnect = enabled;
                            }
                            let state_txt = if enabled { "activado" } else { "desactivado" };
                            self.set_toast(format!("Auto-Connect {state_txt} en «{ssid}»"), false);
                        }
                        Err(e) => {
                            self.set_toast(format!("Error en «{ssid}»: {e}"), true);
                        }
                    }
                }
                WorkerEvent::AllAutoconnectDisabled {
                    disabled_ids,
                    errors,
                } => {
                    self.bulk_busy = false;
                    let count = disabled_ids.len();
                    for id in disabled_ids {
                        if let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) {
                            p.autoconnect = false;
                        }
                    }
                    if errors.is_empty() {
                        self.set_toast(format!("Auto-Connect desactivado en {count} redes"), false);
                    } else {
                        self.set_toast(
                            format!(
                                "Desactivado en {count} redes ({} errores: {})",
                                errors.len(),
                                errors[0]
                            ),
                            true,
                        );
                    }
                }
                WorkerEvent::Forgotten { id, ssid, result } => {
                    self.busy_ids.remove(&id);
                    self.confirm_forget_id = None;
                    match result {
                        Ok(()) => {
                            self.profiles.retain(|p| p.id != id);
                            self.revealed_ids.remove(&id);
                            if self.qr_modal_id.as_deref() == Some(&id) {
                                self.qr_modal_id = None;
                            }
                            self.set_toast(format!("Red «{ssid}» olvidada"), false);
                        }
                        Err(e) => {
                            self.set_toast(format!("No se pudo olvidar «{ssid}»: {e}"), true);
                        }
                    }
                }
                WorkerEvent::ConnectionChanged {
                    id,
                    ssid,
                    connected,
                    result,
                } => {
                    self.busy_ids.remove(&id);
                    match result {
                        Ok(()) => {
                            let verb = if connected {
                                "Conectado a"
                            } else {
                                "Desconectado de"
                            };
                            self.set_toast(format!("{verb} «{ssid}»"), false);
                            self.loading_list = true;
                            let _ = self.cmd_tx.send(WorkerCmd::Refresh);
                        }
                        Err(e) => {
                            self.set_toast(format!("Error con «{ssid}»: {e}"), true);
                        }
                    }
                }
                WorkerEvent::ExportFinished {
                    path,
                    failed_ssids,
                    result,
                } => {
                    self.bulk_busy = false;
                    match result {
                        Ok(count) if failed_ssids.is_empty() => {
                            self.set_toast(
                                format!("Exportadas {count} redes en {}", path.display()),
                                false,
                            );
                        }
                        Ok(count) => {
                            let sample = failed_ssids
                                .iter()
                                .take(3)
                                .cloned()
                                .collect::<Vec<_>>()
                                .join(", ");
                            self.set_toast(
                                format!(
                                    "Exportación incompleta ({count} redes en {}): falló la lectura de clave en {} red(es): {sample}",
                                    path.display(),
                                    failed_ssids.len()
                                ),
                                true,
                            );
                        }
                        Err(e) => self.set_toast(e, true),
                    }
                }
            }
        }
    }

    fn trigger_export(&mut self, format: ExportFormat) {
        let default_name = format!("airlock-wifi.{}", format.extension());
        let dialog = rfd::FileDialog::new()
            .set_file_name(&default_name)
            .add_filter(format.filter_name(), &[format.extension()]);

        if let Some(path) = dialog.save_file() {
            self.bulk_busy = true;
            let _ = self.cmd_tx.send(WorkerCmd::ExportAll {
                profiles: self.profiles.clone(),
                format,
                path,
            });
        }
    }

    fn request_password(
        &mut self,
        id: &str,
        ssid: &str,
        intent: PasswordIntent,
        ctx: &egui::Context,
    ) {
        let Some(profile) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return;
        };
        match &profile.password {
            // For protected networks, treat Loaded(None) / empty as retryable so transient
            // missing-password responses are not permanently cached until a manual refresh.
            PasswordState::Loaded(None) if profile.security != SecurityType::Open => {
                profile.password = PasswordState::Loading;
                self.busy_ids.insert(id.to_string());
                let _ = self.cmd_tx.send(WorkerCmd::FetchPassword {
                    id: id.to_string(),
                    ssid: ssid.to_string(),
                    intent,
                });
            }
            PasswordState::Loaded(Some(p))
                if p.is_empty() && profile.security != SecurityType::Open =>
            {
                profile.password = PasswordState::Loading;
                self.busy_ids.insert(id.to_string());
                let _ = self.cmd_tx.send(WorkerCmd::FetchPassword {
                    id: id.to_string(),
                    ssid: ssid.to_string(),
                    intent,
                });
            }
            PasswordState::Loaded(pass_opt) => match intent {
                PasswordIntent::Reveal => {
                    if !self.revealed_ids.remove(id) {
                        self.revealed_ids.insert(id.to_string());
                    }
                }
                PasswordIntent::Copy => {
                    if let Some(pass) = pass_opt {
                        ctx.copy_text(pass.clone());
                        let name = profile.ssid.clone();
                        self.set_toast(format!("Contraseña de «{name}» copiada"), false);
                    } else {
                        let name = profile.ssid.clone();
                        self.set_toast(format!("«{name}» no tiene contraseña"), false);
                    }
                }
                PasswordIntent::ShowQr => {
                    self.qr_modal_id = Some(id.to_string());
                }
            },
            PasswordState::Loading => {}
            PasswordState::NotLoaded | PasswordState::Error(_) => {
                profile.password = PasswordState::Loading;
                self.busy_ids.insert(id.to_string());
                let _ = self.cmd_tx.send(WorkerCmd::FetchPassword {
                    id: id.to_string(),
                    ssid: ssid.to_string(),
                    intent,
                });
            }
        }
    }

    fn show_top_bar(&mut self, ui: &mut egui::Ui) {
        let total = self.profiles.len();
        let auto_count = self.profiles.iter().filter(|p| p.autoconnect).count();

        egui::Panel::top("airlock_top_bar")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(16, 12)),
            )
            .show(ui, |ui| {
                // Row 1: Brand + Global Actions
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("AIRLOCK")
                            .strong()
                            .size(17.0)
                            .color(TEXT_PRIMARY),
                    );
                    ui.label(
                        RichText::new(format!("·  {}", self.platform_name))
                            .size(12.0)
                            .color(TEXT_MUTED),
                    );

                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // Refresh
                        let refresh_btn = ui.add_enabled(
                            !self.loading_list,
                            egui::Button::new(if self.loading_list {
                                "Cargando..."
                            } else {
                                "↻ Refrescar"
                            }),
                        );
                        if refresh_btn.clicked() {
                            self.loading_list = true;
                            let _ = self.cmd_tx.send(WorkerCmd::Refresh);
                        }

                        // Export dropdown (disabled while loading or other operations are pending)
                        let can_export = !self.loading_list
                            && !self.bulk_busy
                            && self.busy_ids.is_empty()
                            && !self.profiles.is_empty();
                        ui.add_enabled_ui(can_export, |ui| {
                            ui.menu_button("↓ Exportar", |ui| {
                                ui.set_min_width(175.0);
                                ui.label(
                                    RichText::new("⚠ Incluye claves en texto plano")
                                        .size(11.0)
                                        .color(ACCENT_AMBER),
                                );
                                ui.separator();
                                if ui.button("Exportar CSV").clicked() {
                                    ui.close();
                                    self.trigger_export(ExportFormat::Csv);
                                }
                                if ui.button("Exportar JSON").clicked() {
                                    ui.close();
                                    self.trigger_export(ExportFormat::Json);
                                }
                                if ui.button("Exportar TXT").clicked() {
                                    ui.close();
                                    self.trigger_export(ExportFormat::Txt);
                                }
                            });
                        });

                        // Bulk disable autoconnect
                        if auto_count > 0 {
                            let btn = egui::Button::new(
                                RichText::new(format!("Apagar {auto_count} auto-connect"))
                                    .color(ACCENT_AMBER),
                            )
                            .stroke(Stroke::new(1.0, ACCENT_AMBER.gamma_multiply(0.45)));
                            let can_bulk_disable =
                                !self.bulk_busy && !self.loading_list && self.busy_ids.is_empty();
                            if ui.add_enabled(can_bulk_disable, btn).clicked() {
                                let targets: Vec<(String, String)> = self
                                    .profiles
                                    .iter()
                                    .filter(|p| p.autoconnect)
                                    .map(|p| (p.id.clone(), p.ssid.clone()))
                                    .collect();
                                self.bulk_busy = true;
                                let _ = self
                                    .cmd_tx
                                    .send(WorkerCmd::DisableAllAutoconnect { targets });
                            }
                        }
                    });
                });

                ui.add_space(10.0);

                // Row 2: Search + Filter + Stats
                ui.horizontal(|ui| {
                    let search = egui::TextEdit::singleline(&mut self.search_query)
                        .hint_text("Buscar red por nombre...")
                        .desired_width(280.0)
                        .margin(Margin::symmetric(10, 6));
                    ui.add(search);

                    if !self.search_query.is_empty() && ui.small_button("×").clicked() {
                        self.search_query.clear();
                    }

                    ui.add_space(8.0);
                    if ui
                        .selectable_label(!self.only_autoconnect, format!("Todas ({total})"))
                        .clicked()
                    {
                        self.only_autoconnect = false;
                    }
                    if ui
                        .selectable_label(
                            self.only_autoconnect,
                            format!("Auto-Connect ({auto_count})"),
                        )
                        .clicked()
                    {
                        self.only_autoconnect = true;
                    }
                });
            });
    }

    fn show_bottom_bar(&mut self, ui: &mut egui::Ui) {
        if let Some(toast) = &self.toast
            && toast.created_at.elapsed() > Duration::from_secs(5)
        {
            self.toast = None;
        }

        egui::Panel::bottom("airlock_bottom_bar")
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(16, 7)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    if let Some(toast) = &self.toast {
                        let color = if toast.is_error {
                            ACCENT_DANGER
                        } else {
                            ACCENT_GREEN
                        };
                        ui.label(RichText::new("●").color(color).size(10.0));
                        ui.label(RichText::new(&toast.message).color(TEXT_PRIMARY).size(12.5));
                    } else if self.bulk_busy {
                        ui.spinner();
                        ui.label(
                            RichText::new("Procesando operación...")
                                .color(TEXT_SECONDARY)
                                .size(12.5),
                        );
                    } else {
                        let footer_hint = if cfg!(target_os = "macos") {
                            "Las contraseñas se consultan solo al revelar, copiar, generar QR, exportar o conectar."
                        } else {
                            "Las contraseñas se consultan solo al revelar, copiar, generar QR o exportar."
                        };
                        ui.label(RichText::new(footer_hint).color(TEXT_MUTED).size(12.0));
                    }
                });
            });
    }

    fn show_qr_modal(&mut self, ctx: &egui::Context) {
        let Some(modal_id) = self.qr_modal_id.clone() else {
            return;
        };
        let Some(profile) = self.profiles.iter().find(|p| p.id == modal_id).cloned() else {
            self.qr_modal_id = None;
            return;
        };

        let mut open = true;
        egui::Window::new(format!("QR · {}", profile.ssid))
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0])
            .open(&mut open)
            .frame(
                Frame::new()
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .corner_radius(CornerRadius::same(12))
                    .inner_margin(Margin::same(20)),
            )
            .show(ctx, |ui| {
                ui.vertical_centered(|ui| {
                    let payload_opt = profile.qr_payload();
                    if let Some(payload) = &payload_opt {
                        draw_qr_widget(ui, payload, 230.0);
                    } else {
                        Frame::new()
                            .fill(BG_INPUT)
                            .stroke(Stroke::new(1.0, ACCENT_DANGER.gamma_multiply(0.5)))
                            .corner_radius(CornerRadius::same(8))
                            .inner_margin(Margin::same(16))
                            .show(ui, |ui| {
                                let msg = if profile.security == SecurityType::Enterprise {
                                    "Las redes empresariales (802.1X) no son compatibles con el formato QR Wi-Fi estándar."
                                } else {
                                    "No se puede generar el código QR sin la contraseña de esta red protegida."
                                };
                                ui.label(RichText::new(msg).color(ACCENT_DANGER).size(12.5));
                            });
                    }

                    ui.add_space(12.0);
                    ui.label(
                        RichText::new(&profile.ssid)
                            .strong()
                            .size(16.0)
                            .color(TEXT_PRIMARY),
                    );

                    let pass_display = match (&profile.security, &profile.password) {
                        (SecurityType::Open, _) => "(Red abierta)",
                        (_, PasswordState::Loaded(Some(p))) => p.as_str(),
                        (_, PasswordState::Loaded(None)) => "(Sin contraseña guardada / no recuperable)",
                        (_, PasswordState::Loading) => "Cargando...",
                        (_, PasswordState::Error(e)) => e.as_str(),
                        (_, PasswordState::NotLoaded) => "—",
                    };
                    ui.label(
                        RichText::new(pass_display)
                            .monospace()
                            .size(13.0)
                            .color(TEXT_SECONDARY),
                    );

                    ui.add_space(14.0);
                    ui.horizontal(|ui| {
                        let has_pass = matches!(&profile.password, PasswordState::Loaded(Some(_)));
                        if ui
                            .add_enabled(has_pass, egui::Button::new("Copiar clave"))
                            .clicked()
                            && let PasswordState::Loaded(Some(p)) = &profile.password
                        {
                            ctx.copy_text(p.clone());
                            self.set_toast(
                                format!("Contraseña de «{}» copiada", profile.ssid),
                                false,
                            );
                        }
                        if let Some(payload) = &payload_opt {
                            if ui.button("Copiar texto QR").clicked() {
                                ctx.copy_text(payload.clone());
                                self.set_toast("Cadena WIFI QR copiada", false);
                            }
                            if ui.button("Guardar PNG").clicked() {
                                let safe_name: String = profile
                                    .ssid
                                    .chars()
                                    .map(|c| {
                                        if c.is_alphanumeric() || c == '-' || c == '_' {
                                            c
                                        } else {
                                            '_'
                                        }
                                    })
                                    .collect();
                                if let Some(path) = rfd::FileDialog::new()
                                    .set_file_name(format!("qr-{safe_name}.png"))
                                    .add_filter("PNG", &["png"])
                                    .save_file()
                                {
                                    match save_qr_png(payload, &path) {
                                        Ok(()) => self.set_toast(
                                            format!("QR guardado en {}", path.display()),
                                            false,
                                        ),
                                        Err(e) => self.set_toast(e, true),
                                    }
                                }
                            }
                        }
                    });
                });
            });

        if !open {
            self.qr_modal_id = None;
        }
    }
}

impl eframe::App for AirlockApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_events(&ctx);

        if self.toast.is_some() || self.loading_list || !self.busy_ids.is_empty() || self.bulk_busy
        {
            ctx.request_repaint_after(Duration::from_millis(120));
        }

        self.show_top_bar(ui);
        self.show_bottom_bar(ui);

        let query = self.search_query.trim().to_lowercase();
        let filtered: Vec<WifiProfile> = self
            .profiles
            .iter()
            .filter(|p| {
                if self.only_autoconnect && !p.autoconnect {
                    return false;
                }
                if !query.is_empty() && !p.ssid.to_lowercase().contains(&query) {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG_CANVAS).inner_margin(Margin::same(16)))
            .show(ui, |ui| {
                if self.loading_list && self.profiles.is_empty() {
                    ui.centered_and_justified(|ui| {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new("Leyendo redes guardadas...").color(TEXT_SECONDARY),
                            );
                        });
                    });
                    return;
                }

                if filtered.is_empty() {
                    ui.centered_and_justified(|ui| {
                        ui.label(
                            RichText::new("No hay redes que coincidan con el filtro.")
                                .color(TEXT_MUTED)
                                .size(14.0),
                        );
                    });
                    return;
                }

                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for profile in &filtered {
                            self.show_profile_card(ui, profile, &ctx);
                            ui.add_space(6.0);
                        }
                    });
            });

        self.show_qr_modal(&ctx);
    }
}

impl AirlockApp {
    fn show_profile_card(&mut self, ui: &mut egui::Ui, profile: &WifiProfile, ctx: &egui::Context) {
        let is_busy = self.busy_ids.contains(&profile.id);
        let is_revealed = self.revealed_ids.contains(&profile.id);
        let confirming_forget = self.confirm_forget_id.as_deref() == Some(&profile.id);

        let bg = if profile.is_active {
            BG_SURFACE_ACTIVE
        } else {
            BG_SURFACE
        };
        let border = if profile.is_active {
            ACCENT_GREEN.gamma_multiply(0.45)
        } else {
            BORDER_SUBTLE
        };

        Frame::new()
            .fill(bg)
            .stroke(Stroke::new(1.0, border))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    // Left: status dot + SSID + security badge
                    let dot_color = if profile.is_active {
                        ACCENT_GREEN
                    } else {
                        TEXT_MUTED.gamma_multiply(0.45)
                    };
                    ui.label(RichText::new("●").color(dot_color).size(10.0));

                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&profile.ssid)
                                    .strong()
                                    .size(14.0)
                                    .color(TEXT_PRIMARY),
                            );
                            badge(ui, profile.security.label(), TEXT_SECONDARY);
                            if profile.is_active {
                                badge(ui, "Conectada", ACCENT_GREEN);
                            }
                        });

                        // Password sub-row
                        ui.horizontal(|ui| match (&profile.security, &profile.password) {
                            (SecurityType::Open, _) => {
                                ui.label(
                                    RichText::new("Red abierta · sin contraseña")
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            }
                            (_, PasswordState::Loading) => {
                                ui.spinner();
                                ui.label(
                                    RichText::new("Leyendo clave...")
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            }
                            (_, PasswordState::Loaded(Some(pass))) if is_revealed => {
                                ui.label(
                                    RichText::new(pass).monospace().size(12.0).color(ACCENT_SKY),
                                );
                            }
                            (_, PasswordState::Loaded(None)) if is_revealed => {
                                ui.label(
                                    RichText::new("(sin clave guardada)")
                                        .size(11.5)
                                        .color(TEXT_MUTED),
                                );
                            }
                            _ => {
                                ui.label(
                                    RichText::new("••••••••••••")
                                        .monospace()
                                        .size(12.0)
                                        .color(TEXT_MUTED),
                                );
                            }
                        });
                    });

                    // Right-aligned controls
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        // Forget (2-step inline confirmation)
                        if confirming_forget {
                            if ui.small_button("No").clicked() {
                                self.confirm_forget_id = None;
                            }
                            let yes_btn = egui::Button::new(
                                RichText::new("Sí, olvidar").color(ACCENT_DANGER).size(12.0),
                            )
                            .stroke(Stroke::new(1.0, ACCENT_DANGER.gamma_multiply(0.6)));
                            if ui.add_enabled(!is_busy, yes_btn).clicked() {
                                self.busy_ids.insert(profile.id.clone());
                                let _ = self.cmd_tx.send(WorkerCmd::Forget {
                                    id: profile.id.clone(),
                                    ssid: profile.ssid.clone(),
                                });
                            }
                        } else {
                            let forget_btn = egui::Button::new(
                                RichText::new("Olvidar").color(TEXT_MUTED).size(12.0),
                            );
                            if ui
                                .add_enabled(!is_busy, forget_btn)
                                .on_hover_text("Olvidar esta red guardada")
                                .clicked()
                            {
                                self.confirm_forget_id = Some(profile.id.clone());
                            }
                        }

                        ui.add_space(6.0);

                        // Auto-Connect pill toggle
                        let mut auto_val = profile.autoconnect;
                        let toggle_resp = ui
                            .add_enabled_ui(!is_busy && !self.bulk_busy, |ui| {
                                pill_toggle(ui, &mut auto_val)
                            })
                            .inner
                            .on_hover_text("Conectar automáticamente a esta red");
                        if toggle_resp.changed() {
                            self.busy_ids.insert(profile.id.clone());
                            let _ = self.cmd_tx.send(WorkerCmd::SetAutoconnect {
                                id: profile.id.clone(),
                                ssid: profile.ssid.clone(),
                                enabled: auto_val,
                            });
                        }
                        ui.label(RichText::new("Auto").size(11.5).color(TEXT_SECONDARY));

                        ui.add_space(8.0);

                        // Connect / Disconnect manual button
                        let (conn_label, conn_color) = if profile.is_active {
                            ("Desconectar", TEXT_SECONDARY)
                        } else {
                            ("Conectar", ACCENT_GREEN)
                        };
                        let conn_btn = egui::Button::new(
                            RichText::new(conn_label).color(conn_color).size(12.0),
                        );
                        if ui.add_enabled(!is_busy, conn_btn).clicked() {
                            self.busy_ids.insert(profile.id.clone());
                            let cmd = if profile.is_active {
                                WorkerCmd::Disconnect {
                                    id: profile.id.clone(),
                                    ssid: profile.ssid.clone(),
                                }
                            } else {
                                WorkerCmd::Connect {
                                    id: profile.id.clone(),
                                    ssid: profile.ssid.clone(),
                                }
                            };
                            let _ = self.cmd_tx.send(cmd);
                        }

                        ui.add_space(4.0);

                        // QR button
                        if ui
                            .add_enabled(
                                !is_busy,
                                egui::Button::new(RichText::new("QR").size(12.0)),
                            )
                            .on_hover_text("Mostrar código QR escaneable")
                            .clicked()
                        {
                            self.request_password(
                                &profile.id,
                                &profile.ssid,
                                PasswordIntent::ShowQr,
                                ctx,
                            );
                        }

                        // Copy password button
                        if profile.security != SecurityType::Open {
                            if ui
                                .add_enabled(
                                    !is_busy,
                                    egui::Button::new(RichText::new("Copiar").size(12.0)),
                                )
                                .on_hover_text("Copiar contraseña al portapapeles")
                                .clicked()
                            {
                                self.request_password(
                                    &profile.id,
                                    &profile.ssid,
                                    PasswordIntent::Copy,
                                    ctx,
                                );
                            }

                            // Reveal / Hide password button
                            let eye_label = if is_revealed { "Ocultar" } else { "Ver" };
                            if ui
                                .add_enabled(
                                    !is_busy,
                                    egui::Button::new(RichText::new(eye_label).size(12.0)),
                                )
                                .clicked()
                            {
                                self.request_password(
                                    &profile.id,
                                    &profile.ssid,
                                    PasswordIntent::Reveal,
                                    ctx,
                                );
                            }
                        }
                    });
                });
            });
    }
}

fn badge(ui: &mut egui::Ui, text: &str, color: Color32) {
    Frame::new()
        .fill(color.gamma_multiply(0.12))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.3)))
        .corner_radius(CornerRadius::same(4))
        .inner_margin(Margin::symmetric(6, 1))
        .show(ui, |ui| {
            ui.label(RichText::new(text).size(10.5).color(color));
        });
}

fn pill_toggle(ui: &mut egui::Ui, on: &mut bool) -> egui::Response {
    let desired_size = Vec2::new(36.0, 20.0);
    let (rect, mut response) = ui.allocate_exact_size(desired_size, Sense::click());
    if response.clicked() {
        *on = !*on;
        response.mark_changed();
    }

    if ui.is_rect_visible(rect) {
        let how_on = ui.ctx().animate_bool_responsive(response.id, *on);
        let radius = rect.height() * 0.5;
        let bg = if *on {
            ACCENT_SKY
        } else {
            Color32::from_rgb(45, 55, 72)
        };
        ui.painter().rect(
            rect,
            CornerRadius::same(radius as u8),
            bg,
            Stroke::new(1.0, BORDER_SUBTLE),
            StrokeKind::Inside,
        );
        let circle_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
        let center = Pos2::new(circle_x, rect.center().y);
        ui.painter()
            .circle_filled(center, radius - 3.0, Color32::WHITE);
    }

    response
}

fn draw_qr_widget(ui: &mut egui::Ui, payload: &str, size: f32) {
    let Ok(code) = QrCode::new(payload.as_bytes()) else {
        ui.label(RichText::new("No se pudo generar el QR").color(ACCENT_DANGER));
        return;
    };

    let modules = code.width();
    let quiet = 4usize;
    let total_modules = (modules + quiet * 2) as f32;
    let cell = size / total_modules;

    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter();

    painter.rect_filled(rect, CornerRadius::same(8), Color32::WHITE);

    for y in 0..modules {
        for x in 0..modules {
            if code[(x, y)] == QrColor::Dark {
                let min = Pos2::new(
                    rect.left() + (x + quiet) as f32 * cell,
                    rect.top() + (y + quiet) as f32 * cell,
                );
                let max = Pos2::new(min.x + cell + 0.3, min.y + cell + 0.3);
                painter.rect_filled(Rect::from_min_max(min, max), 0.0, Color32::BLACK);
            }
        }
    }
}

fn apply_minimal_dark_theme(ctx: &egui::Context) {
    let mut visuals = egui::Visuals::dark();
    visuals.panel_fill = BG_CANVAS;
    visuals.window_fill = BG_SURFACE;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.widgets.noninteractive.bg_fill = BG_SURFACE;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = Color32::from_rgb(30, 37, 50);
    visuals.widgets.inactive.weak_bg_fill = Color32::from_rgb(30, 37, 50);
    visuals.widgets.inactive.corner_radius = CornerRadius::same(6);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(42, 52, 70);
    visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(42, 52, 70);
    visuals.widgets.hovered.corner_radius = CornerRadius::same(6);
    visuals.widgets.active.bg_fill = Color32::from_rgb(52, 65, 88);
    visuals.widgets.active.corner_radius = CornerRadius::same(6);
    visuals.selection.bg_fill = ACCENT_SKY.gamma_multiply(0.28);
    visuals.selection.stroke = Stroke::new(1.0, ACCENT_SKY);
    ctx.set_visuals(visuals);
}
