// SPDX-License-Identifier: MIT

use std::time::Duration;

use anyhow::{
    Context,
    Result,
};
use lettre::{
    Address,
    AsyncSmtpTransport,
    AsyncTransport,
    Message,
    Tokio1Executor,
    message::{
        Mailbox,
        header::ContentType,
    },
    transport::smtp::authentication::Credentials,
};

use crate::config::{
    MailConfig,
    Tls,
};

/// Together with the timeout of Akismet, it must be shorter than TimeoutStopSec= in debian/service
const SEND_TIMEOUT: Duration = Duration::from_secs(20);

pub struct ContactMessage {
    pub name: String,
    pub email: Address,
    pub subject: String,
    pub text: String,
}

pub struct Mailer {
    from: Mailbox,
    to: Mailbox,
    transport: Transport,
}

enum Transport {
    Smtp(AsyncSmtpTransport<Tokio1Executor>),
    #[cfg(test)]
    Stub(lettre::transport::stub::AsyncStubTransport),
}

impl Mailer {
    pub fn new(config: MailConfig) -> Result<Self> {
        type Smtp = AsyncSmtpTransport<Tokio1Executor>;
        let mut builder = match config.tls {
            Tls::None => Smtp::builder_dangerous(&config.host),
            Tls::Starttls => Smtp::starttls_relay(&config.host)?,
            Tls::Implicit => Smtp::relay(&config.host)?,
        }
        .port(config.port);
        if let Some(login) = config.login {
            builder = builder.credentials(Credentials::new(login.username, login.password.0));
        }

        Ok(Self {
            from: config.from,
            to: config.to,
            transport: Transport::Smtp(builder.build()),
        })
    }

    pub async fn send(&self, contact: &ContactMessage) -> Result<()> {
        let message = Message::builder()
            .from(self.from.clone())
            .to(self.to.clone())
            .reply_to(Mailbox::new(
                Some(contact.name.clone()),
                contact.email.clone(),
            ))
            .subject(format!("[Kontaktformular] {}", contact.subject))
            .message_id(None)
            .header(ContentType::TEXT_PLAIN)
            .body(format!(
                "Name: {}\nE-Mail: {}\nBetreff: {}\n\n{}\n",
                contact.name, contact.email, contact.subject, contact.text
            ))?;

        match &self.transport {
            Transport::Smtp(smtp) => {
                // The timeout of lettre only covers the connect
                tokio::time::timeout(SEND_TIMEOUT, smtp.send(message))
                    .await
                    .context("mail server does not answer")??;
            }
            #[cfg(test)]
            Transport::Stub(stub) => stub.send(message).await?,
        }
        Ok(())
    }
}

#[cfg(test)]
impl Mailer {
    pub fn stub(config: MailConfig, stub: lettre::transport::stub::AsyncStubTransport) -> Self {
        Self {
            from: config.from,
            to: config.to,
            transport: Transport::Stub(stub),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn silent_mail_server_does_not_block() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut config = crate::config::tests::config("silent", "none", false)
            .unwrap()
            .mail;
        config.host = "127.0.0.1".to_owned();
        config.port = listener.local_addr().unwrap().port();

        let result = Mailer::new(config)
            .unwrap()
            .send(&ContactMessage {
                name: "a".to_owned(),
                email: "a@example.com".parse().unwrap(),
                subject: String::new(),
                text: "a".to_owned(),
            })
            .await;
        assert!(result.is_err());
    }
}
