// RemnaTerm — SSH-терминал для Windows 11.
// Copyright (C) 2026 f1sd
//
// Эта программа — свободное ПО: вы можете распространять и изменять её
// на условиях GNU General Public License версии 3, опубликованной
// Free Software Foundation. Программа распространяется БЕЗ КАКИХ-ЛИБО ГАРАНТИЙ.
// Подробности — в файле LICENSE.

mod keys;
mod ssh;
mod vault;
mod winsec;

use std::path::PathBuf;

use tauri::ipc::Channel;
use tauri::{AppHandle, Manager, State};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

pub struct AppState {
    pub vault: Mutex<vault::Vault>,
    pub ssh: ssh::Sessions,
    dir: PathBuf,
}

type R<T> = Result<T, String>;

// ---------- хранилище ----------

#[tauri::command]
async fn vault_status(state: State<'_, AppState>) -> R<vault::Status> {
    Ok(state.vault.lock().await.status())
}

#[tauri::command]
async fn vault_create(state: State<'_, AppState>, password: Option<String>, hello: bool) -> R<()> {
    let password = password.map(Zeroizing::new);
    state.vault.lock().await.create(password.as_deref().map(|s| s.as_str()), hello)
}

#[tauri::command]
async fn vault_unlock(state: State<'_, AppState>, password: String) -> R<()> {
    let password = Zeroizing::new(password);
    let res = state.vault.lock().await.unlock_password(&password);
    if res.is_err() {
        // Небольшая пауза усложняет перебор паролей.
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
    }
    res
}

/// Открывает хранилище без пароля (если пароль не задан).
#[tauri::command]
async fn vault_unlock_os(state: State<'_, AppState>) -> R<()> {
    let mut v = state.vault.lock().await;
    if v.status().has_password {
        return Err("Нужен мастер-пароль".into());
    }
    v.unlock_os()
}

#[tauri::command]
async fn vault_unlock_hello(window: tauri::WebviewWindow, state: State<'_, AppState>) -> R<()> {
    if !state.vault.lock().await.hello_enabled() {
        return Err("Windows Hello не включён".into());
    }
    let hwnd = window_handle(&window);
    let ok = tauri::async_runtime::spawn_blocking(move || {
        winsec::hello_verify(hwnd, "Разблокировать RemnaTerm")
    })
    .await
    .map_err(|e| e.to_string())??;
    if !ok {
        return Err("Проверка Windows Hello не пройдена".into());
    }
    state.vault.lock().await.unlock_os()
}

#[cfg(windows)]
fn window_handle(w: &tauri::WebviewWindow) -> isize {
    w.hwnd().map(|h| h.0 as isize).unwrap_or(0)
}
#[cfg(not(windows))]
fn window_handle(_w: &tauri::WebviewWindow) -> isize {
    0
}

#[tauri::command]
async fn vault_lock(state: State<'_, AppState>) -> R<()> {
    state.ssh.close_all();
    state.vault.lock().await.lock();
    Ok(())
}

#[tauri::command]
async fn vault_set_hello(window: tauri::WebviewWindow, state: State<'_, AppState>, on: bool) -> R<()> {
    if on {
        let hwnd = window_handle(&window);
        let ok = tauri::async_runtime::spawn_blocking(move || {
            winsec::hello_verify(hwnd, "Включить вход через Windows Hello")
        })
        .await
        .map_err(|e| e.to_string())??;
        if !ok {
            return Err("Проверка Windows Hello не пройдена".into());
        }
    }
    state.vault.lock().await.set_hello(on)
}

#[tauri::command]
async fn vault_reset(state: State<'_, AppState>) -> R<()> {
    state.ssh.close_all();
    state.vault.lock().await.reset()
}

#[tauri::command]
async fn data_get(state: State<'_, AppState>) -> R<serde_json::Value> {
    Ok(state.vault.lock().await.content()?.data.clone())
}

#[tauri::command]
async fn data_set(state: State<'_, AppState>, data: serde_json::Value) -> R<()> {
    let mut v = state.vault.lock().await;
    v.content_mut()?.data = data;
    v.save()
}

// ---------- настройки оформления (не секретные, читаются до разблокировки) ----------

#[tauri::command]
async fn settings_get(state: State<'_, AppState>) -> R<serde_json::Value> {
    match std::fs::read(state.dir.join("settings.json")) {
        Ok(b) => Ok(serde_json::from_slice(&b).unwrap_or(serde_json::json!({}))),
        Err(_) => Ok(serde_json::json!({})),
    }
}

#[tauri::command]
async fn settings_set(state: State<'_, AppState>, settings: serde_json::Value) -> R<()> {
    let bytes = serde_json::to_vec_pretty(&settings).map_err(|e| e.to_string())?;
    if bytes.len() > 256 * 1024 {
        return Err("Слишком большие настройки".into());
    }
    std::fs::create_dir_all(&state.dir).map_err(|e| e.to_string())?;
    std::fs::write(state.dir.join("settings.json"), bytes).map_err(|e| e.to_string())
}

// ---------- ключи ----------

#[tauri::command]
async fn key_generate(state: State<'_, AppState>, name: String) -> R<keys::KeyMeta> {
    let (meta, text) = keys::generate(&name)?;
    let mut v = state.vault.lock().await;
    v.content_mut()?.keys.insert(meta.id.clone(), text.to_string());
    v.save()?;
    Ok(meta)
}

#[tauri::command]
async fn key_import(state: State<'_, AppState>, text: String, passphrase: Option<String>, name: String) -> R<keys::KeyMeta> {
    let text = Zeroizing::new(text);
    let passphrase = passphrase.map(Zeroizing::new);
    let (meta, private) = keys::import(&text, passphrase.as_deref().map(|s| s.as_str()), &name)?;
    let mut v = state.vault.lock().await;
    v.content_mut()?.keys.insert(meta.id.clone(), private.to_string());
    v.save()?;
    Ok(meta)
}

#[tauri::command]
async fn key_import_path(state: State<'_, AppState>, path: String, passphrase: Option<String>, name: String) -> R<keys::KeyMeta> {
    let meta = std::fs::metadata(&path).map_err(|_| "Файл не найден".to_string())?;
    if meta.len() > 64 * 1024 {
        return Err("Файл слишком большой для ключа".into());
    }
    let text = std::fs::read_to_string(&path).map_err(|_| "Не удалось прочитать файл".to_string())?;
    key_import(state, text, passphrase, name).await
}

#[derive(serde::Serialize)]
struct LocalKey {
    path: String,
    name: String,
}

#[tauri::command]
async fn key_find_local() -> R<Vec<LocalKey>> {
    Ok(keys::find_local().into_iter().map(|(path, name)| LocalKey { path, name }).collect())
}

#[tauri::command]
async fn key_delete(state: State<'_, AppState>, id: String) -> R<()> {
    let mut v = state.vault.lock().await;
    v.content_mut()?.keys.remove(&id);
    v.save()
}

#[tauri::command]
async fn password_forget(state: State<'_, AppState>, server_id: String) -> R<()> {
    let mut v = state.vault.lock().await;
    v.content_mut()?.passwords.remove(&server_id);
    v.save()
}

#[tauri::command]
async fn password_saved(state: State<'_, AppState>) -> R<Vec<String>> {
    Ok(state.vault.lock().await.content()?.passwords.keys().cloned().collect())
}

#[tauri::command]
async fn hostkey_forget(state: State<'_, AppState>, host: String, port: u16) -> R<()> {
    let mut v = state.vault.lock().await;
    v.content_mut()?.known_hosts.remove(&ssh::host_id(&host, port));
    v.save()
}

// ---------- SSH ----------

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn ssh_connect(
    app: AppHandle,
    state: State<'_, AppState>,
    sid: String,
    server_id: String,
    host: String,
    port: u16,
    user: String,
    key_id: Option<String>,
    password: Option<String>,
    remember: bool,
    cols: u32,
    rows: u32,
    on_event: Channel<ssh::Ev>,
) -> R<()> {
    if host.is_empty() || user.is_empty() || port == 0 {
        return Err("Неполный адрес сервера".into());
    }
    let (key, saved, known) = {
        let v = state.vault.lock().await;
        let c = v.content()?;
        let key = key_id.as_ref().and_then(|id| c.keys.get(id)).map(|s| Zeroizing::new(s.clone()));
        let saved = c.passwords.get(&server_id).map(|s| Zeroizing::new(s.clone()));
        let known = c.known_hosts.get(&ssh::host_id(&host, port)).cloned();
        (key, saved, known)
    };
    let (password, password_is_saved) = match password {
        Some(p) => (Some(Zeroizing::new(p)), false),
        None => (saved.clone(), saved.is_some()),
    };
    ssh::spawn(
        app,
        ssh::Params {
            sid,
            server_id,
            host,
            port,
            user,
            key,
            password,
            password_is_saved,
            remember,
            known,
            cols: cols.clamp(10, 1000),
            rows: rows.clamp(4, 500),
        },
        on_event,
    );
    Ok(())
}

#[tauri::command]
async fn ssh_write(state: State<'_, AppState>, sid: String, data: String) -> R<()> {
    state.ssh.send(&sid, ssh::Cmd::Data(data.into_bytes()))
}

#[tauri::command]
async fn ssh_resize(state: State<'_, AppState>, sid: String, cols: u32, rows: u32) -> R<()> {
    state.ssh.send(&sid, ssh::Cmd::Resize(cols.clamp(10, 1000), rows.clamp(4, 500)))
}

#[tauri::command]
async fn ssh_close(state: State<'_, AppState>, sid: String) -> R<()> {
    let _ = state.ssh.send(&sid, ssh::Cmd::Close);
    state.ssh.answer_host_key(&sid, false);
    Ok(())
}

#[tauri::command]
async fn ssh_hostkey_answer(state: State<'_, AppState>, sid: String, accept: bool) -> R<()> {
    state.ssh.answer_host_key(&sid, accept);
    Ok(())
}

/// Ставит публичный ключ на сервер через уже открытую сессию.
#[tauri::command]
async fn ssh_install_key(state: State<'_, AppState>, sid: String, key_id: String) -> R<()> {
    let pubkey = {
        let v = state.vault.lock().await;
        let text = v.content()?.keys.get(&key_id).cloned().ok_or("Ключ не найден")?;
        let text = Zeroizing::new(text);
        let k = keys::load(&text)?;
        keys::meta(&key_id, "", &k)?.public
    };
    let (tx, rx) = tokio::sync::oneshot::channel();
    state.ssh.send(&sid, ssh::Cmd::Install(pubkey, tx))?;
    rx.await.map_err(|_| "Сессия закрыта".to_string())?
}

pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_window_state::Builder::default().build())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_process::init())
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&dir)?;
            app.manage(AppState {
                vault: Mutex::new(vault::Vault::new(dir.clone())),
                ssh: ssh::Sessions::default(),
                dir,
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            vault_status,
            vault_create,
            vault_unlock,
            vault_unlock_os,
            vault_unlock_hello,
            vault_lock,
            vault_set_hello,
            vault_reset,
            data_get,
            data_set,
            settings_get,
            settings_set,
            key_generate,
            key_import,
            key_import_path,
            key_find_local,
            key_delete,
            password_forget,
            password_saved,
            hostkey_forget,
            ssh_connect,
            ssh_write,
            ssh_resize,
            ssh_close,
            ssh_hostkey_answer,
            ssh_install_key,
        ])
        .run(tauri::generate_context!())
        .expect("не удалось запустить RemnaTerm");
}
