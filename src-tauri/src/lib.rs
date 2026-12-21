//! ManualBox desktop shell. See development.md for the request path and ADRs.
pub mod access;
pub mod backend;
pub mod blob_store;
pub mod commands;
pub mod crypto;
pub mod migration;
pub mod process;
pub mod prompt;
pub mod registry;
pub mod saver;
pub mod state;
pub mod vault_lock;
pub mod vfs;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, WindowEvent};
use tauri_plugin_notification::NotificationExt;

use commands::*;
use prompt::PromptManager;
use state::AppState;

const TRAY_ID: &str = "manualbox-tray";

fn build_tray_menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    let mounts = app.state::<AppState>().mounted();
    let menu = Menu::new(app)?;
    let item = |id: &str, label: &str, enabled: bool| -> tauri::Result<()> {
        menu.append(&MenuItem::with_id(app, id, label, enabled, None::<&str>)?)
    };
    item("toggle", "Show / Hide ManualBox", true)?;
    let status = match mounts.len() {
        0 => "No vaults mounted".into(),
        1 => "1 vault mounted".into(),
        n => format!("{n} vaults mounted"),
    };
    item("status", &status, false)?;
    if !mounts.is_empty() {
        menu.append(&PredefinedMenuItem::separator(app)?)?;
        for (id, name, path) in mounts {
            item(
                &format!("unmount:{id}"),
                &format!("Unmount {name} ({path})"),
                true,
            )?;
        }
        item("save", "Save All Vaults Now", true)?;
        item("unmount", "Unmount All", true)?;
    }
    menu.append(&PredefinedMenuItem::separator(app)?)?;
    item("quit", "Exit", true)?;
    Ok(menu)
}

pub fn refresh_tray_menu(app: &AppHandle) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app) {
            let _ = tray.set_menu(Some(menu));
        }
        let count = app.state::<AppState>().mounted().len();
        let _ = tray.set_tooltip(Some(format!("ManualBox — {count} mounted")));
    }
}

fn tray_action(app: AppHandle, action: String) {
    tauri::async_runtime::spawn_blocking(move || {
        let result = match action.strip_prefix("unmount:") {
            Some(id) => session_action(&app, id, true),
            None => all(&app, action == "unmount"),
        };
        if let Err(e) = result {
            let _ = app
                .notification()
                .builder()
                .title("ManualBox")
                .body(e)
                .show();
        }
    });
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_visible().unwrap_or(false) {
            let _ = app.emit("clear-secrets", ());
            let _ = win.hide();
        } else {
            let _ = win.show();
            let _ = win.unminimize();
            let _ = win.set_focus();
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .manage(AppState::new())
        .setup(|app| {
            let app_handle = app.handle().clone();
            let state = app.state::<AppState>();
            let _ = state.prompt_manager.set(PromptManager::new(app_handle.clone()));

            let tray_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/trayicon.png"))?;
            let menu = build_tray_menu(&app_handle)?;

            TrayIconBuilder::with_id(TRAY_ID)
                .icon(tray_icon)
                .menu(&menu)
                .tooltip("ManualBox — Unmounted")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "toggle" => toggle_main_window(app),
                    "save" | "unmount" => tray_action(app.clone(), event.id.as_ref().to_string()),
                    id if id.starts_with("unmount:") => tray_action(app.clone(), id.into()),
                    "quit" => {
                        let st = app.state::<AppState>();
                        if st.is_mounted() {
                            let _ = app
                                .notification()
                                .builder()
                                .title("ManualBox")
                                .body("Please finish all vault operations and unmount before exiting.")
                                .show();
                            if let Some(win) = app.get_webview_window("main") {
                                let _ = win.show();
                                let _ = win.set_focus();
                            }
                        } else {
                            app.exit(0);
                        }
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        toggle_main_window(tray.app_handle());
                    }
                })
                .build(app)?;

            Ok(())
        })
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    let app = window.app_handle();
                    let st = app.state::<AppState>();
                    if st.is_mounted() {
                        api.prevent_close();
                        let _ = app.emit("clear-secrets", ());
                        let _ = window.hide();
                        let _ = app
                            .notification()
                            .builder()
                            .title("ManualBox")
                            .body("Application was minimized to the system tray.")
                            .show();
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_app_info,
            inspect_vault_path,
            add_vault,
            update_vault,
            remove_vault,
            change_vault_secret,
            retry_credential_change,
            unmount_all_vaults,
            save_all_vaults,
            list_drive_letters,
            generate_new_key,
            create_and_mount_vault,
            mount_vault,
            unmount_vault,
            save_vault_now,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| {
            // The native application menu can request exit independently
            // of the tray and main window (for example Cmd+Q on macOS).
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                if app.state::<AppState>().is_mounted() {
                    api.prevent_exit();
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.show();
                        let _ = window.set_focus();
                    }
                }
            }
        });
}
