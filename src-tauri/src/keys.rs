//! SSH-ключи: создание, импорт и описание.
//!
//! Приватные ключи хранятся только в зашифрованном хранилище. В интерфейс
//! уходит лишь публичная часть, отпечаток и тип.

use russh::keys::ssh_key::private::Ed25519Keypair;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{decode_secret_key, HashAlg, PrivateKey};
use serde::Serialize;
use zeroize::Zeroizing;

#[derive(Serialize, Clone)]
#[serde(rename_all = "camelCase")]
pub struct KeyMeta {
    pub id: String,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub fp: String,
    #[serde(rename = "pub")]
    pub public: String,
}

pub fn new_id() -> String {
    use rand::RngCore;
    let mut b = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut b);
    format!("k{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

pub fn meta(id: &str, name: &str, key: &PrivateKey) -> Result<KeyMeta, String> {
    let pk = key.public_key();
    let line = pk.to_openssh().map_err(|e| e.to_string())?;
    let base = line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
    Ok(KeyMeta {
        id: id.to_string(),
        name: name.to_string(),
        kind: pk.algorithm().as_str().to_string(),
        fp: pk.fingerprint(HashAlg::Sha256).to_string(),
        public: format!("{base} remnaterm"),
    })
}

/// Создаёт новый ключ ed25519. Возвращает описание и приватный ключ в формате OpenSSH.
pub fn generate(name: &str) -> Result<(KeyMeta, Zeroizing<String>), String> {
    use rand::RngCore;
    let mut seed = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(seed.as_mut());
    let key = PrivateKey::from(Ed25519Keypair::from_seed(&seed));
    let text = key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;
    let id = new_id();
    Ok((meta(&id, name, &key)?, Zeroizing::new(text.to_string())))
}

/// Разбирает приватный ключ (OpenSSH или PEM), при необходимости с паролем ключа.
/// Возвращает описание и ключ, пересохранённый в OpenSSH без пароля
/// (он всё равно лежит в зашифрованном хранилище).
pub fn import(text: &str, passphrase: Option<&str>, name: &str) -> Result<(KeyMeta, Zeroizing<String>), String> {
    let t = text.trim();
    if t.starts_with("ssh-") || t.starts_with("ecdsa-") {
        return Err("Это публичный ключ. Нужен приватный — файл без .pub".into());
    }
    let key = decode_secret_key(t, passphrase.filter(|p| !p.is_empty())).map_err(|e| {
        let m = e.to_string().to_lowercase();
        if m.contains("encrypt") || m.contains("passphrase") || m.contains("password") || m.contains("decrypt") {
            if passphrase.map(|p| p.is_empty()).unwrap_or(true) {
                "NEED_PASSPHRASE".to_string()
            } else {
                "Неверный пароль ключа".to_string()
            }
        } else {
            "Не похоже на приватный SSH-ключ".to_string()
        }
    })?;
    let text = key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;
    let id = new_id();
    Ok((meta(&id, name, &key)?, Zeroizing::new(text.to_string())))
}

pub fn load(text: &str) -> Result<PrivateKey, String> {
    decode_secret_key(text, None).map_err(|e| format!("Ключ повреждён: {e}"))
}

/// Ищет приватные ключи в папке ~/.ssh текущего пользователя.
pub fn find_local() -> Vec<(String, String)> {
    let Some(home) = dirs::home_dir() else { return vec![] };
    let dir = home.join(".ssh");
    let Ok(rd) = std::fs::read_dir(&dir) else { return vec![] };
    let mut out = vec![];
    for e in rd.flatten() {
        let p = e.path();
        if !p.is_file() || p.extension().map(|x| x == "pub").unwrap_or(false) {
            continue;
        }
        if std::fs::metadata(&p).map(|m| m.len() > 64 * 1024).unwrap_or(true) {
            continue;
        }
        if let Ok(s) = std::fs::read_to_string(&p) {
            if s.contains("PRIVATE KEY-----") {
                let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                out.push((p.to_string_lossy().to_string(), name));
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_reimport() {
        let (m, text) = generate("Тест").unwrap();
        assert_eq!(m.kind, "ssh-ed25519");
        assert!(m.fp.starts_with("SHA256:"));
        assert!(text.contains("BEGIN OPENSSH PRIVATE KEY"));
        let (m2, _) = import(&text, None, "Копия").unwrap();
        assert_eq!(m.fp, m2.fp);
    }

    #[test]
    fn public_key_rejected() {
        let (m, _) = generate("x").unwrap();
        assert!(import(&m.public, None, "x").is_err());
    }
}
