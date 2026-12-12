pub mod commands;
pub mod crypto;
pub mod db;
pub mod error;
pub mod state;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Err(e) = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .setup(|app| {
            use tauri::Manager as _;
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            let database = db::Database::open(&dir.join("crypto.db"))?;
            app.manage(state::AppState::new(database));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::auth::register_user,
            commands::auth::login_user,
            commands::auth::logout_user,
            commands::auth::get_session_status,
            commands::auth::change_password,
            commands::crypto::encrypt_text,
            commands::crypto::decrypt_text,
            commands::crypto::inspect_recipient_pem,
            commands::files::encrypt_file,
            commands::files::decrypt_file,
            commands::files::get_file_history,
            commands::files::delete_file_record,
            commands::vault::export_vault,
            commands::vault::import_vault,
        ])
        .run(tauri::generate_context!())
    {
        eprintln!("error while running tauri application: {e}");
        std::process::exit(1);
    }
}
