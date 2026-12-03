//! SSH-сессии на russh.
//!
//! Каждая вкладка — отдельное SSH-соединение с PTY. Данные идут в интерфейс
//! через канал Tauri, ввод и изменение размера приходят командами.
//!
//! Проверка ключа сервера (защита от подмены):
//! * новый сервер — пользователь видит отпечаток и решает, доверять ли ему;
//! * знакомый сервер с другим ключом — соединение обрывается, показывается
//!   предупреждение. Принять новый ключ можно только явно, сбросив старый.

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKey, PublicKeyOrCertificate};
use russh::{client, ChannelMsg, Disconnect};
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{AppHandle, Manager};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;

use crate::{keys, AppState};

#[derive(Serialize, Clone)]
#[serde(tag = "t", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum Ev {
    /// Этап подключения: connecting, auth, ready.
    Status { s: String },
    /// Новый сервер: нужно подтвердить отпечаток.
    HostKey { fp: String, alg: String },
    /// Ключ сервера изменился — возможна подмена.
    HostKeyChanged { fp: String, old_fp: String },
    /// Нужен пароль (ключа нет или он не подошёл).
    NeedPassword { retry: bool },
    /// Вывод терминала (base64).
    Data { d: String },
    /// Пароль сохранён в хранилище.
    PasswordSaved,
    Closed { reason: String },
    Error { m: String },
}

pub enum Cmd {
    Data(Vec<u8>),
    Resize(u32, u32),
    Install(String, oneshot::Sender<Result<(), String>>),
    Close,
}

#[derive(Default)]
pub struct Sessions {
    map: StdMutex<HashMap<String, mpsc::UnboundedSender<Cmd>>>,
    pending: StdMutex<HashMap<String, oneshot::Sender<bool>>>,
}

impl Sessions {
    pub fn send(&self, sid: &str, cmd: Cmd) -> Result<(), String> {
        let map = self.map.lock().unwrap();
        let tx = map.get(sid).ok_or("Сессия закрыта")?;
        tx.send(cmd).map_err(|_| "Сессия закрыта".to_string())
    }

    pub fn answer_host_key(&self, sid: &str, accept: bool) {
        if let Some(tx) = self.pending.lock().unwrap().remove(sid) {
            let _ = tx.send(accept);
        }
    }

    pub fn close_all(&self) {
        let map = std::mem::take(&mut *self.map.lock().unwrap());
        for (_, tx) in map {
            let _ = tx.send(Cmd::Close);
        }
        for (_, tx) in std::mem::take(&mut *self.pending.lock().unwrap()) {
            let _ = tx.send(false);
        }
    }

    fn remove(&self, sid: &str) {
        self.map.lock().unwrap().remove(sid);
        self.pending.lock().unwrap().remove(sid);
    }
}

pub struct Params {
    pub sid: String,
    pub server_id: String,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub key: Option<Zeroizing<String>>,
    pub password: Option<Zeroizing<String>>,
    pub password_is_saved: bool,
    pub remember: bool,
    pub known: Option<String>,
    pub cols: u32,
    pub rows: u32,
}

pub fn host_id(host: &str, port: u16) -> String {
    format!("{}:{}", host.to_lowercase(), port)
}

fn key_line(k: &PublicKey) -> String {
    k.to_openssh()
        .unwrap_or_default()
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn fp_of_line(line: &str) -> String {
    PublicKey::from_openssh(line)
        .map(|k| k.fingerprint(HashAlg::Sha256).to_string())
        .unwrap_or_else(|_| "неизвестен".into())
}

pub struct Client {
    app: AppHandle,
    sid: String,
    known: Option<String>,
    ev: Channel<Ev>,
    accepted: Arc<StdMutex<Option<String>>>,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, server_key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let owned: PublicKey = match server_key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => PublicKey::from(c.public_key().clone()),
        };
        let key = &owned;
        let line = key_line(key);
        let fp = key.fingerprint(HashAlg::Sha256).to_string();
        match &self.known {
            Some(k) if *k == line => Ok(true),
            Some(k) => {
                let _ = self.ev.send(Ev::HostKeyChanged { fp, old_fp: fp_of_line(k) });
                Ok(false)
            }
            None => {
                let (tx, rx) = oneshot::channel();
                let state = self.app.state::<AppState>();
                state.ssh.pending.lock().unwrap().insert(self.sid.clone(), tx);
                let _ = self.ev.send(Ev::HostKey { fp, alg: key.algorithm().as_str().to_string() });
                let ok = tokio::time::timeout(Duration::from_secs(300), rx)
                    .await
                    .ok()
                    .and_then(|r| r.ok())
                    .unwrap_or(false);
                if ok {
                    *self.accepted.lock().unwrap() = Some(line);
                }
                Ok(ok)
            }
        }
    }
}

fn safe_pub_line(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| c.is_ascii_alphanumeric() || " +/=@.-_:".contains(c))
}

async fn install_key(h: &client::Handle<Client>, pubkey: &str) -> Result<(), String> {
    if !safe_pub_line(pubkey) {
        return Err("Неподходящий публичный ключ".into());
    }
    let cmd = format!(
        "umask 077; mkdir -p ~/.ssh && touch ~/.ssh/authorized_keys && \
         (grep -qxF '{k}' ~/.ssh/authorized_keys || echo '{k}' >> ~/.ssh/authorized_keys) && \
         chmod 700 ~/.ssh && chmod 600 ~/.ssh/authorized_keys",
        k = pubkey
    );
    let mut ch = h.channel_open_session().await.map_err(|e| e.to_string())?;
    ch.exec(true, cmd).await.map_err(|e| e.to_string())?;
    let mut code = None;
    while let Some(m) = ch.wait().await {
        if let ChannelMsg::ExitStatus { exit_status } = m {
            code = Some(exit_status);
        }
    }
    match code {
        Some(0) => Ok(()),
        Some(c) => Err(format!("Сервер вернул код {c}")),
        None => Err("Сервер не ответил".into()),
    }
}

async fn save_vault<F: FnOnce(&mut crate::vault::Content)>(app: &AppHandle, f: F) -> bool {
    let state = app.state::<AppState>();
    let mut v = state.vault.lock().await;
    match v.content_mut() {
        Ok(c) => {
            f(c);
            v.save().is_ok()
        }
        Err(_) => false,
    }
}

pub fn spawn(app: AppHandle, p: Params, ev: Channel<Ev>) {
    let (tx, rx) = mpsc::unbounded_channel();
    app.state::<AppState>().ssh.map.lock().unwrap().insert(p.sid.clone(), tx);
    tauri::async_runtime::spawn(async move {
        let sid = p.sid.clone();
        let reason = match run(app.clone(), p, ev.clone(), rx).await {
            Ok(r) => r,
            Err(e) => {
                let _ = ev.send(Ev::Error { m: e.clone() });
                e
            }
        };
        app.state::<AppState>().ssh.remove(&sid);
        let _ = ev.send(Ev::Closed { reason });
    });
}

async fn run(
    app: AppHandle,
    p: Params,
    ev: Channel<Ev>,
    mut rx: mpsc::UnboundedReceiver<Cmd>,
) -> Result<String, String> {
    let _ = ev.send(Ev::Status { s: "connecting".into() });
    let accepted = Arc::new(StdMutex::new(None));
    let handler = Client {
        app: app.clone(),
        sid: p.sid.clone(),
        known: p.known.clone(),
        ev: ev.clone(),
        accepted: accepted.clone(),
    };
    let config = Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 4,
        ..Default::default()
    });
    let mut handle = match tokio::time::timeout(
        Duration::from_secs(320),
        client::connect(config, (p.host.as_str(), p.port), handler),
    )
    .await
    {
        Err(_) => return Err("Сервер не отвечает".into()),
        Ok(Err(russh::Error::UnknownKey)) => return Ok("Подключение отменено: ключ сервера не подтверждён".into()),
        Ok(Err(e)) => return Err(friendly(&e.to_string())),
        Ok(Ok(h)) => h,
    };

    // Сервер подтверждён — запоминаем его ключ.
    if let Some(line) = accepted.lock().unwrap().take() {
        let hid = host_id(&p.host, p.port);
        let app2 = app.clone();
        tauri::async_runtime::spawn(async move {
            save_vault(&app2, |c| {
                c.known_hosts.insert(hid, line);
            })
            .await;
        });
    }

    let _ = ev.send(Ev::Status { s: "auth".into() });
    let mut ok = false;
    if let Some(text) = &p.key {
        let key = Arc::new(keys::load(text)?);
        // Для RSA-ключей сервер может не сообщить, какие подписи он принимает.
        // Пробуем по очереди: подсказку сервера, SHA-512, SHA-256 и старый SHA-1.
        let mut hashes: Vec<Option<HashAlg>> = Vec::new();
        if key.algorithm().is_rsa() {
            let best = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
            for h in [best, Some(HashAlg::Sha512), Some(HashAlg::Sha256), None] {
                if !hashes.contains(&h) {
                    hashes.push(h);
                }
            }
        } else {
            hashes.push(None);
        }
        for h in hashes {
            ok = handle
                .authenticate_publickey(&p.user, PrivateKeyWithHashAlg::new(key.clone(), h))
                .await
                .map(|r| r.success())
                .unwrap_or(false);
            if ok {
                break;
            }
        }
    }
    if !ok {
        if let Some(pw) = &p.password {
            ok = handle
                .authenticate_password(&p.user, pw.as_str())
                .await
                .map(|r| r.success())
                .unwrap_or(false);
            if ok && p.remember && !p.password_is_saved {
                let (sid, pw) = (p.server_id.clone(), pw.to_string());
                if save_vault(&app, |c| {
                    c.passwords.insert(sid, pw);
                })
                .await
                {
                    let _ = ev.send(Ev::PasswordSaved);
                }
            }
            if !ok {
                let _ = ev.send(Ev::NeedPassword { retry: true });
                let _ = handle.disconnect(Disconnect::ByApplication, "", "ru").await;
                return Ok("Неверный пароль".into());
            }
        } else {
            let _ = ev.send(Ev::NeedPassword { retry: p.key.is_some() });
            let _ = handle.disconnect(Disconnect::ByApplication, "", "ru").await;
            return Ok(if p.key.is_some() { "Ключ не подошёл".into() } else { "Нужен пароль".into() });
        }
    }

    let mut ch = handle.channel_open_session().await.map_err(|e| friendly(&e.to_string()))?;
    ch.request_pty(false, "xterm-256color", p.cols, p.rows, 0, 0, &[])
        .await
        .map_err(|e| e.to_string())?;
    ch.request_shell(false).await.map_err(|e| e.to_string())?;
    let _ = ev.send(Ev::Status { s: "ready".into() });
    let handle = Arc::new(handle);

    let mut reason = "Соединение закрыто".to_string();
    loop {
        tokio::select! {
            c = rx.recv() => match c {
                Some(Cmd::Data(d)) => {
                    if ch.data(&d[..]).await.is_err() { reason = "Соединение потеряно".into(); break; }
                }
                Some(Cmd::Resize(c, r)) => { let _ = ch.window_change(c, r, 0, 0).await; }
                Some(Cmd::Install(k, reply)) => {
                    let h = handle.clone();
                    tauri::async_runtime::spawn(async move { let _ = reply.send(install_key(&h, &k).await); });
                }
                Some(Cmd::Close) | None => { let _ = ch.eof().await; reason = "Сессия закрыта".into(); break; }
            },
            m = ch.wait() => match m {
                Some(ChannelMsg::Data { data }) => { let _ = ev.send(Ev::Data { d: B64.encode(&data[..]) }); }
                Some(ChannelMsg::ExtendedData { data, .. }) => { let _ = ev.send(Ev::Data { d: B64.encode(&data[..]) }); }
                Some(ChannelMsg::ExitStatus { exit_status }) => { reason = format!("Сеанс завершён (код {exit_status})"); }
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                _ => {}
            }
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "ru").await;
    Ok(reason)
}

fn friendly(e: &str) -> String {
    let l = e.to_lowercase();
    if l.contains("refused") {
        "Сервер отклонил подключение — проверьте адрес и порт".into()
    } else if l.contains("timed out") || l.contains("timeout") {
        "Сервер не отвечает".into()
    } else if l.contains("failed to lookup") || l.contains("no such host") || l.contains("name or service") || l.contains("dns") {
        "Не удалось найти такой адрес".into()
    } else if l.contains("unreachable") {
        "Сеть недоступна".into()
    } else {
        format!("Ошибка подключения: {e}")
    }
}
