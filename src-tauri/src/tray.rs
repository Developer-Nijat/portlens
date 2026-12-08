//! Notification-area (system tray) icon: shows the window or quits. Closing the window
//! still quits the app; PortLens never keeps running hidden without the user knowing.

use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager};

const TRAY_ID: &str = "portlens";
const MENU_SHOW: &str = "show";
const MENU_SECURITY: &str = "security";
const MENU_QUIT: &str = "quit";

/// Event telling the UI to open a view (payload: view id).
pub const NAVIGATE_EVENT: &str = "portlens://navigate";

pub fn create(app: &AppHandle) -> tauri::Result<()> {
    let show = MenuItem::with_id(app, MENU_SHOW, "Show PortLens", true, None::<&str>)?;
    let security = MenuItem::with_id(app, MENU_SECURITY, "Security Center", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, MENU_QUIT, "Quit PortLens", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &security, &quit])?;
    let mut builder = TrayIconBuilder::with_id(TRAY_ID)
        .tooltip("PortLens")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(|app, event| match event.id().as_ref() {
            MENU_SHOW => show_main(app),
            MENU_SECURITY => {
                show_main(app);
                crate::commands::emit_quiet(app, NAVIGATE_EVENT, "security");
            }
            MENU_QUIT => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

fn show_main(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}
