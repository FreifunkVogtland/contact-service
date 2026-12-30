// SPDX-License-Identifier: MIT

use std::{
    net::SocketAddr,
    path::{
        Path,
        PathBuf,
    },
};

use anyhow::{
    Context,
    Result,
    ensure,
};
use axum::http::HeaderValue;
use lettre::message::Mailbox;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub allowed_origins: Vec<String>,
    pub success_url: String,
    pub error_url: String,
    pub mail: MailConfig,
    pub captcha: CaptchaConfig,
    /// No check when it is missing
    pub akismet: Option<AkismetConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailConfig {
    pub from: Mailbox,
    pub to: Mailbox,
    pub host: String,
    pub port: u16,
    pub tls: Tls,
    pub login: Option<Login>,
}

#[derive(Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    /// No encryption, only for a mail server on the same host
    None,
    /// Port 587
    Starttls,
    /// Port 465
    Implicit,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Login {
    pub username: String,
    pub password: Secret,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptchaConfig {
    pub secret: Secret,
    #[serde(default = "default_cost")]
    pub cost: u32,
    #[serde(default = "default_max_counter")]
    pub max_counter: u32,
    #[serde(default = "default_lifetime")]
    pub lifetime_seconds: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AkismetConfig {
    pub key: Secret,
}

fn default_cost() -> u32 {
    5_000
}

fn default_max_counter() -> u32 {
    5_000
}

fn default_lifetime() -> u32 {
    1_200
}

/// Configured as a file name, holds the content of that file. A relative name
/// refers to a systemd credential.
#[derive(Deserialize)]
#[serde(try_from = "PathBuf")]
pub struct Secret(pub String);

impl TryFrom<PathBuf> for Secret {
    type Error = String;

    fn try_from(path: PathBuf) -> Result<Self, String> {
        let path = match std::env::var_os("CREDENTIALS_DIRECTORY") {
            Some(dir) => Path::new(&dir).join(path),
            None => path,
        };
        let secret = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read secret {}: {e}", path.display()))?;
        Ok(Self(secret.trim().to_owned()))
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read {}", path.display()))?;
        Self::parse(&text).with_context(|| format!("invalid config {}", path.display()))
    }

    fn parse(text: &str) -> Result<Self> {
        let config: Self = toml::from_str(text)?;
        for url in [&config.success_url, &config.error_url] {
            ensure!(HeaderValue::from_str(url).is_ok(), "invalid URL {url:?}");
        }
        ensure!(
            config.captcha.secret.0.len() >= 32,
            "the captcha secret needs at least 32 characters"
        );
        ensure!(
            config.akismet.as_ref().is_none_or(|a| !a.key.0.is_empty()),
            "the Akismet key is empty"
        );
        ensure!(
            config.captcha.cost > 0 && config.captcha.max_counter >= 2,
            "captcha.cost and captcha.max_counter are too small"
        );
        ensure!(
            config.mail.login.is_none() || config.mail.tls != Tls::None,
            "refusing to send the mail password without TLS"
        );
        Ok(config)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn config(name: &str, tls: &str, login: bool) -> Result<Config> {
        let secret = std::env::temp_dir().join(format!(
            "contact-service-test-{}-{name}",
            std::process::id()
        ));
        std::fs::write(&secret, "0123456789abcdef0123456789abcdef\n")?;
        let secret_path = secret.display();
        let login = if login {
            format!("login = {{ username = \"u\", password = \"{secret_path}\" }}")
        } else {
            String::new()
        };
        let config = Config::parse(&format!(
            r#"
            listen = "127.0.0.1:0"
            allowed_origins = ["https://example.org"]
            success_url = "/ok/"
            error_url = "/error/"
            [mail]
            from = "Kontaktformular <form@example.org>"
            to = "kontakt@example.org"
            host = "localhost"
            port = 25
            tls = "{tls}"
            {login}
            [captcha]
            secret = "{secret_path}"
            cost = 1
            max_counter = 10
            "#
        ));
        std::fs::remove_file(secret)?;
        config
    }

    #[test]
    fn secret_is_trimmed() {
        let config = config("trim", "none", false).unwrap();
        assert_eq!(config.captcha.secret.0, "0123456789abcdef0123456789abcdef");
    }

    #[test]
    fn password_requires_tls() {
        assert!(config("plain", "none", true).is_err());
        assert!(config("starttls", "starttls", true).is_ok());
        assert!(config("implicit", "implicit", true).is_ok());
    }

    #[test]
    fn example_config_is_valid() {
        let secret =
            std::env::temp_dir().join(format!("contact-service-example-{}", std::process::id()));
        std::fs::write(&secret, "0123456789abcdef0123456789abcdef").unwrap();
        let example = include_str!("../debian/config.toml")
            .replace("\"captcha-secret\"", &format!("{secret:?}"))
            .replace("\"akismet-key\"", &format!("{secret:?}"));
        let config = Config::parse(&example);
        let with_akismet = Config::parse(
            &example
                .replace("#[akismet]", "[akismet]")
                .replace("#key =", "key ="),
        );
        std::fs::remove_file(secret).unwrap();
        assert!(config.unwrap().akismet.is_none());
        assert!(with_akismet.unwrap().akismet.is_some());
    }
}
