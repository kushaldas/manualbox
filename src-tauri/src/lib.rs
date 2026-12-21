pub mod access;
pub mod backend;
pub mod commands;
pub mod crypto;
pub mod process;
pub mod prompt;
pub mod saver;
pub mod state;
pub mod vfs;

use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, WindowEvent};
use tauri_plugin_notification::NotificationExt;

use commands::{
    create_and_mount_vault, generate_new_key, get_app_info, list_drive_letters, mount_vault,
    save_vault_now, unmount_vault,
};
use prompt::PromptManager;
use state::AppState;

const TRAY_ID: &str = "manualbox-tray";

fn build_tray_menu(
    app: &AppHandle,
    mounted: bool,
    mount_path: Option<&str>,
) -> tauri::Result<Menu<tauri::Wry>> {
    let status_label = match (mounted, mount_path) {
        (true, Some(path)) => format!("Mounted: {path}"),
        (true, None) => "Mounted".to_string(),
        (false, _) => "Status: Unmounted".to_string(),
    };

    let toggle = MenuItem::with_id(app, "toggle", "Show / Hide ManualBox", true, None::<&str>)?;
    let status = MenuItem::with_id(app, "status", status_label, false, None::<&str>)?;
    let sep1 = PredefinedMenuItem::separator(app)?;
    let save = MenuItem::with_id(app, "save", "Save Vault Now", mounted, None::<&str>)?;
    let unmount = MenuItem::with_id(app, "unmount", "Unmount", mounted, None::<&str>)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let quit = MenuItem::with_id(app, "quit", "Exit", true, None::<&str>)?;

    Menu::with_items(app, &[&toggle, &status, &sep1, &save, &unmount, &sep2, &quit])
}

pub fn refresh_tray_menu(app: &AppHandle, mounted: bool, mount_path: Option<&str>) {
    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        if let Ok(menu) = build_tray_menu(app, mounted, mount_path) {
            let _ = tray.set_menu(Some(menu));
        }
        let tip = match (mounted, mount_path) {
            (true, Some(p)) => format!("ManualBox — Mounted at {p}"),
            _ => "ManualBox — Unmounted".to_string(),
        };
        let _ = tray.set_tooltip(Some(tip));
    }
}

fn toggle_main_window(app: &AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        if win.is_visible().unwrap_or(false) {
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
            state.set_prompt_manager(PromptManager::new(app_handle.clone()));

            let tray_icon = tauri::image::Image::from_bytes(include_bytes!("../icons/trayicon.png"))?;
            let menu = build_tray_menu(&app_handle, false, None)?;

            TrayIconBuilder::with_id(TRAY_ID)
                .icon(tray_icon)
                .menu(&menu)
                .tooltip("ManualBox — Unmounted")
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "toggle" => toggle_main_window(app),
                    "save" => {
                        let st = app.state::<AppState>();
                        let saver = st.session.lock().unwrap().as_ref().map(|s| s.saver.clone());
                        if let Some(saver) = saver {
                            match saver.flush_now() {
                                Ok(true) => st.push_log(app, "success", "Encrypted vault saved to disk."),
                                Ok(false) => st.push_log(app, "info", "Vault is already up to date on disk."),
                                Err(e) => st.push_log(app, "error", e),
                            }
                        }
                    }
                    "unmount" => {
                        let st = app.state::<AppState>();
                        if let Err(err) = st.unmount_active(app) {
                            let _ = app
                                .notification()
                                .builder()
                                .title("ManualBox")
                                .body(err)
                                .show();
                        }
                    }
                    "quit" => {
                        let st = app.state::<AppState>();
                        if st.is_mounted() {
                            let _ = app
                                .notification()
                                .builder()
                                .title("ManualBox")
                                .body("Please unmount first and then exit.")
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
            list_drive_letters,
            generate_new_key,
            create_and_mount_vault,
            mount_vault,
            unmount_vault,
            save_vault_now,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
