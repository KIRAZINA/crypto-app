#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    crypto_app_tauri_lib::run();
}
