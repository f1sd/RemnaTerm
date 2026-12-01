//! Зашифрованное хранилище RemnaTerm.
//!
//! Всё, что знает приложение о серверах (список серверов, приватные ключи,
//! сохранённые пароли, отпечатки серверов), лежит в одном файле `vault.json`
//! в папке данных приложения и зашифровано.
//!
//! Схема:
//! * случайный 256-битный ключ хранилища шифрует содержимое (XChaCha20-Poly1305);
//! * сам ключ хранилища зашифрован ключом, выведенным из мастер-пароля через
//!   Argon2id (64 МиБ памяти, 3 прохода);
//! * если пароль не задан или включён Windows Hello, копия ключа хранилища
//!   дополнительно защищена DPAPI Windows (расшифровать может только эта
//!   учётная запись Windows на этом компьютере).
//!
//! Файл пишется атомарно: сначала во временный файл, затем переименование.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use argon2::{Algorithm, Argon2, Params, Version};
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::winsec;

const AAD_BODY: &[u8] = b"remnaterm/vault/body/v1";
const AAD_KEY: &[u8] = b"remnaterm/vault/key/v1";
const KDF_M: u32 = 64 * 1024; // КиБ
const KDF_T: u32 = 3;
const KDF_P: u32 = 1;

/// Расшифрованное содержимое хранилища.
#[derive(Serialize, Deserialize, Default)]
pub struct Content {
    /// Данные интерфейса: серверы, группы, команды, публичные части ключей.
    #[serde(default)]
    pub data: serde_json::Value,
    /// Приватные ключи в формате OpenSSH: id ключа → текст ключа.
    #[serde(default)]
    pub keys: BTreeMap<String, String>,
    /// Сохранённые пароли: id сервера → пароль.
    #[serde(default)]
    pub passwords: BTreeMap<String, String>,
    /// Известные серверы: "host:port" → публичный ключ сервера (строка OpenSSH).
    #[serde(default)]
    pub known_hosts: BTreeMap<String, String>,
}

impl Content {
    /// Затирает секреты в памяти.
    pub fn wipe(&mut self) {
        for m in [&mut self.keys, &mut self.passwords] {
            for v in m.values_mut() {
                v.zeroize();
            }
            m.clear();
        }
    }
}

impl Drop for Content {
    fn drop(&mut self) {
        self.wipe();
    }
}

#[derive(Serialize, Deserialize, Clone)]
struct Sealed {
    nonce: String,
    ct: String,
}

#[derive(Serialize, Deserialize, Clone)]
struct Kdf {
    alg: String,
    salt: String,
    m: u32,
    t: u32,
    p: u32,
}

#[derive(Serialize, Deserialize, Clone)]
struct VaultFile {
    v: u32,
    /// Параметры Argon2id, если задан мастер-пароль.
    kdf: Option<Kdf>,
    /// Ключ хранилища, зашифрованный ключом из мастер-пароля.
    pw: Option<Sealed>,
    /// Ключ хранилища, защищённый DPAPI (без пароля или для Windows Hello).
    os: Option<String>,
    #[serde(default)]
    hello: bool,
    body: Sealed,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Status {
    pub exists: bool,
    pub has_password: bool,
    pub hello: bool,
    pub hello_available: bool,
    pub unlocked: bool,
}

pub struct Vault {
    dir: PathBuf,
    key: Option<Zeroizing<[u8; 32]>>,
    file: Option<VaultFile>,
    pub content: Option<Content>,
}

type R<T> = Result<T, String>;

fn rand_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}

fn seal(key: &[u8; 32], plain: &[u8], aad: &[u8]) -> R<Sealed> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = rand_bytes::<24>();
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plain, aad })
        .map_err(|_| "Не удалось зашифровать данные".to_string())?;
    Ok(Sealed { nonce: B64.encode(nonce), ct: B64.encode(ct) })
}

fn open(key: &[u8; 32], s: &Sealed, aad: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let nonce = B64.decode(&s.nonce).ok()?;
    if nonce.len() != 24 {
        return None;
    }
    let ct = B64.decode(&s.ct).ok()?;
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .ok()
        .map(Zeroizing::new)
}

fn derive(password: &str, kdf: &Kdf) -> R<Zeroizing<[u8; 32]>> {
    let salt = B64.decode(&kdf.salt).map_err(|_| "Повреждено хранилище".to_string())?;
    let params = Params::new(kdf.m, kdf.t, kdf.p, Some(32)).map_err(|e| e.to_string())?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), &salt, out.as_mut())
        .map_err(|e| e.to_string())?;
    Ok(out)
}

fn key_from(bytes: &[u8]) -> R<Zeroizing<[u8; 32]>> {
    if bytes.len() != 32 {
        return Err("Повреждено хранилище".into());
    }
    let mut k = Zeroizing::new([0u8; 32]);
    k.copy_from_slice(bytes);
    Ok(k)
}

impl Vault {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir, key: None, file: None, content: None }
    }

    fn path(&self) -> PathBuf {
        self.dir.join("vault.json")
    }

    fn read_file(&self) -> R<Option<VaultFile>> {
        match fs::read(self.path()) {
            Ok(b) => serde_json::from_slice(&b)
                .map(Some)
                .map_err(|_| "Файл хранилища повреждён".into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("Не удалось прочитать хранилище: {e}")),
        }
    }

    pub fn status(&self) -> Status {
        let f = self.file.clone().or_else(|| self.read_file().ok().flatten());
        Status {
            exists: f.is_some(),
            has_password: f.as_ref().map(|f| f.pw.is_some()).unwrap_or(false),
            hello: f.as_ref().map(|f| f.hello && f.os.is_some()).unwrap_or(false),
            hello_available: winsec::hello_available(),
            unlocked: self.content.is_some(),
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.content.is_some()
    }

    /// Создаёт новое пустое хранилище и сразу открывает его.
    pub fn create(&mut self, password: Option<&str>, hello: bool) -> R<()> {
        if self.read_file()?.is_some() {
            return Err("Хранилище уже существует".into());
        }
        if let Some(p) = password {
            if p.chars().count() < 8 {
                return Err("Мастер-пароль должен быть не короче 8 символов".into());
            }
        }
        fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        let key = Zeroizing::new(rand_bytes::<32>());
        let (kdf, pw) = match password {
            Some(p) => {
                let kdf = Kdf {
                    alg: "argon2id".into(),
                    salt: B64.encode(rand_bytes::<16>()),
                    m: KDF_M,
                    t: KDF_T,
                    p: KDF_P,
                };
                let kek = derive(p, &kdf)?;
                let sealed = seal(&kek, key.as_ref(), AAD_KEY)?;
                (Some(kdf), Some(sealed))
            }
            None => (None, None),
        };
        let need_os = password.is_none() || hello;
        let os = if need_os { Some(B64.encode(winsec::protect(key.as_ref())?)) } else { None };
        let mut content = Content::default();
        content.data = serde_json::json!({});
        self.file = Some(VaultFile {
            v: 1,
            kdf,
            pw,
            os,
            hello: hello && password.is_some(),
            body: Sealed { nonce: String::new(), ct: String::new() },
        });
        self.key = Some(key);
        self.content = Some(content);
        self.save()
    }

    fn open_body(&mut self, key: Zeroizing<[u8; 32]>, file: VaultFile) -> R<()> {
        let plain = open(&key, &file.body, AAD_BODY).ok_or("Хранилище повреждено или изменено")?;
        let content: Content =
            serde_json::from_slice(&plain).map_err(|_| "Хранилище повреждено".to_string())?;
        self.key = Some(key);
        self.file = Some(file);
        self.content = Some(content);
        Ok(())
    }

    pub fn unlock_password(&mut self, password: &str) -> R<()> {
        let file = self.read_file()?.ok_or("Хранилище не найдено")?;
        let (kdf, pw) = match (&file.kdf, &file.pw) {
            (Some(k), Some(p)) => (k.clone(), p.clone()),
            _ => return Err("Для этого хранилища пароль не задан".into()),
        };
        let kek = derive(password, &kdf)?;
        let key_bytes = open(&kek, &pw, AAD_KEY).ok_or("Неверный пароль")?;
        let key = key_from(&key_bytes)?;
        self.open_body(key, file)
    }

    /// Открывает хранилище ключом, защищённым DPAPI (без пароля или после Windows Hello).
    pub fn unlock_os(&mut self) -> R<()> {
        let file = self.read_file()?.ok_or("Хранилище не найдено")?;
        let os = file.os.clone().ok_or("Вход без пароля выключен")?;
        let blob = B64.decode(os).map_err(|_| "Хранилище повреждено".to_string())?;
        let raw = Zeroizing::new(winsec::unprotect(&blob)?);
        let key = key_from(&raw)?;
        self.open_body(key, file)
    }

    pub fn lock(&mut self) {
        self.content = None; // Content обнуляет секреты при удалении
        self.key = None; // Zeroizing обнуляет ключ
    }

    pub fn save(&mut self) -> R<()> {
        let key = self.key.as_ref().ok_or("Хранилище заблокировано")?;
        let content = self.content.as_ref().ok_or("Хранилище заблокировано")?;
        let plain = Zeroizing::new(serde_json::to_vec(content).map_err(|e| e.to_string())?);
        let body = seal(key, &plain, AAD_BODY)?;
        let file = self.file.as_mut().ok_or("Хранилище не открыто")?;
        file.body = body;
        let bytes = serde_json::to_vec_pretty(file).map_err(|e| e.to_string())?;
        let tmp = self.dir.join("vault.json.tmp");
        fs::write(&tmp, bytes).map_err(|e| format!("Не удалось сохранить: {e}"))?;
        fs::rename(&tmp, self.path()).map_err(|e| format!("Не удалось сохранить: {e}"))?;
        Ok(())
    }

    /// Включает или выключает вход через Windows Hello (только при заданном пароле).
    pub fn set_hello(&mut self, on: bool) -> R<()> {
        let key = self.key.as_ref().ok_or("Хранилище заблокировано")?.clone();
        let file = self.file.as_mut().ok_or("Хранилище не открыто")?;
        if file.pw.is_none() {
            return Err("Сначала задайте мастер-пароль".into());
        }
        if on {
            file.os = Some(B64.encode(winsec::protect(key.as_ref())?));
        } else {
            file.os = None;
        }
        file.hello = on;
        self.save()
    }

    pub fn hello_enabled(&self) -> bool {
        self.read_file().ok().flatten().map(|f| f.hello && f.os.is_some()).unwrap_or(false)
    }

    /// Удаляет хранилище целиком.
    pub fn reset(&mut self) -> R<()> {
        self.lock();
        self.file = None;
        match fs::remove_file(self.path()) {
            Ok(_) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.to_string()),
        }
    }

    pub fn content(&self) -> R<&Content> {
        self.content.as_ref().ok_or_else(|| "Хранилище заблокировано".into())
    }

    pub fn content_mut(&mut self) -> R<&mut Content> {
        self.content.as_mut().ok_or_else(|| "Хранилище заблокировано".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("remnaterm-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn password_roundtrip() {
        let dir = tmpdir("pw");
        let mut v = Vault::new(dir.clone());
        v.create(Some("correct horse"), false).unwrap();
        v.content_mut().unwrap().keys.insert("k1".into(), "SECRET".into());
        v.save().unwrap();
        v.lock();
        assert!(!v.is_unlocked());

        let raw = fs::read_to_string(dir.join("vault.json")).unwrap();
        assert!(!raw.contains("SECRET"), "секреты не должны лежать открытым текстом");

        let mut v2 = Vault::new(dir.clone());
        assert_eq!(v2.unlock_password("wrong password").unwrap_err(), "Неверный пароль");
        v2.unlock_password("correct horse").unwrap();
        assert_eq!(v2.content().unwrap().keys.get("k1").unwrap(), "SECRET");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tamper_detected() {
        let dir = tmpdir("tamper");
        let mut v = Vault::new(dir.clone());
        v.create(Some("password123"), false).unwrap();
        v.lock();
        let p = dir.join("vault.json");
        let mut f: VaultFile = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let mut ct = B64.decode(&f.body.ct).unwrap();
        ct[0] ^= 1;
        f.body.ct = B64.encode(ct);
        fs::write(&p, serde_json::to_vec(&f).unwrap()).unwrap();
        let mut v2 = Vault::new(dir.clone());
        assert!(v2.unlock_password("password123").is_err());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn short_password_rejected() {
        let mut v = Vault::new(tmpdir("short"));
        assert!(v.create(Some("short"), false).is_err());
    }
}
