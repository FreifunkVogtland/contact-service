// SPDX-License-Identifier: MIT

use std::{
    net::IpAddr,
    time::Duration,
};

use anyhow::{
    Context,
    Result,
    bail,
};
use reqwest::Client;

use crate::{
    config::AkismetConfig,
    mail::ContactMessage,
};

const URL: &str = "https://rest.akismet.com/1.1/comment-check";

/// Together with SEND_TIMEOUT, it must be shorter than TimeoutStopSec= in debian/service
const TIMEOUT: Duration = Duration::from_secs(5);

/// Details about the request which help Akismet to detect spam
pub struct Visitor<'a> {
    pub ip: IpAddr,
    pub user_agent: &'a str,
    pub referrer: &'a str,
}

pub struct Akismet {
    client: Client,
    url: String,
    key: String,
}

impl Akismet {
    pub fn new(config: AkismetConfig) -> Result<Self> {
        Self::with_url(config, URL.to_owned())
    }

    pub fn with_url(config: AkismetConfig, url: String) -> Result<Self> {
        Ok(Self {
            client: Client::builder()
                .user_agent(concat!("contact-service/", env!("CARGO_PKG_VERSION")))
                .timeout(TIMEOUT)
                .build()?,
            url,
            key: config.key.0,
        })
    }

    pub async fn is_spam(
        &self,
        site: &str,
        visitor: &Visitor<'_>,
        contact: &ContactMessage,
    ) -> Result<bool> {
        let response = self
            .client
            .post(&self.url)
            .form(&[
                ("api_key", self.key.as_str()),
                ("blog", site),
                ("blog_lang", "de"),
                ("blog_charset", "UTF-8"),
                ("user_ip", &visitor.ip.to_string()),
                ("user_agent", visitor.user_agent),
                ("referrer", visitor.referrer),
                ("comment_type", "contact-form"),
                ("comment_author", &contact.name),
                ("comment_author_email", contact.email.as_ref()),
                (
                    "comment_content",
                    &format!("{}\n\n{}", contact.subject, contact.text),
                ),
            ])
            .send()
            .await?
            .error_for_status()?;

        let help = response
            .headers()
            .get("X-akismet-debug-help")
            .and_then(|help| help.to_str().ok())
            .unwrap_or("no details")
            .to_owned();
        match response.text().await.context("incomplete answer")?.trim() {
            "true" => Ok(true),
            "false" => Ok(false),
            answer => {
                let answer: String = answer.chars().take(40).collect();
                bail!("unexpected answer {answer:?} ({help})")
            }
        }
    }
}
