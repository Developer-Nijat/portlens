// Declaring the app's commands here makes Tauri generate one permission per command
// (`allow-<command>`). Commands are then denied unless a capability grants them,
// which turns `capabilities/default.json` into the IPC allow-list.
const COMMANDS: &[&str] = &[
    "get_app_status",
    "get_system_info",
    "get_system_metrics",
    "get_settings",
    "update_settings",
    "get_process_snapshot",
    "get_process_details",
    "get_network_snapshot",
    "get_port_history",
    "get_executable_infos",
    "get_process_executable",
    "get_timeline",
    "get_activity_stats",
    "get_event_sources",
    "get_startup_inventory",
    "refresh_startup_inventory",
    "get_device_usage",
    "get_security_summary",
    "list_alerts",
    "update_alert",
    "list_suppressions",
    "remove_suppression",
    "explain_connection",
    "get_firewall_snapshot",
    "refresh_firewall",
    "preview_block_rule",
    "apply_block_rule",
    "set_firewall_rule_enabled",
    "remove_firewall_rule",
    "list_firewall_actions",
    "get_storage_info",
    "run_retention_now",
    "export_csv",
    "recover_database",
];

fn main() {
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(COMMANDS)),
    )
    .expect("failed to run tauri-build");
}
