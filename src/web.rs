// SPDX-License-Identifier: MIT

use std::sync::Arc;

use anyhow::Result;
use axum::{
    Form,
    Json,
    Router,
    extract::{
        DefaultBodyLimit,
        State,
        rejection::FormRejection,
    },
    http::{
        HeaderMap,
        StatusCode,
        header,
    },
    response::{
        IntoResponse,
        Redirect,
        Response,
    },
    routing::{
        get,
        post,
    },
};
use serde::Deserialize;
use tracing::{
    error,
    info,
    warn,
};

use crate::{
    captcha::Captcha,
    config::Config,
    mail::{
        ContactMessage,
        Mailer,
    },
};

const MAX_BODY_BYTES: usize = 64 * 1024;

struct App {
    allowed_origins: Vec<String>,
    success_url: String,
    error_url: String,
    captcha: Captcha,
    mailer: Mailer,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct ContactForm {
    name: String,
    email: String,
    subject: String,
    message: String,
    accept: String,
    /// Honeypot, hidden from humans
    website: String,
    altcha: String,
}

pub fn router(config: Config) -> Result<Router> {
    let mailer = Mailer::new(config.mail)?;
    Ok(routes(Arc::new(App {
        allowed_origins: config.allowed_origins,
        success_url: config.success_url,
        error_url: config.error_url,
        captcha: Captcha::new(config.captcha),
        mailer,
    })))
}

fn routes(app: Arc<App>) -> Router {
    Router::new()
        .route("/api/challenge", get(challenge))
        .route("/api/contact", post(contact))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(app)
}

async fn challenge(State(app): State<Arc<App>>) -> Response {
    match app.captcha.challenge() {
        Ok(challenge) => ([(header::CACHE_CONTROL, "no-store")], Json(challenge)).into_response(),
        Err(e) => {
            error!("cannot create challenge: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

async fn contact(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    form: Result<Form<ContactForm>, FormRejection>,
) -> Redirect {
    // Never log form content here, it is personal data
    match process(&app, &headers, form).await {
        Ok(()) => {
            info!("message sent");
            Redirect::to(&app.success_url)
        }
        Err(reason) => {
            warn!("message rejected: {reason}");
            Redirect::to(&app.error_url)
        }
    }
}

async fn process(
    app: &App,
    headers: &HeaderMap,
    form: Result<Form<ContactForm>, FormRejection>,
) -> Result<(), String> {
    let origin = headers.get(header::ORIGIN).and_then(|o| o.to_str().ok());
    if !origin.is_some_and(|origin| app.allowed_origins.iter().any(|o| o == origin)) {
        return Err("origin not allowed".to_owned());
    }

    let Form(form) = form.map_err(|e| format!("unreadable form ({})", e.status()))?;
    if !form.website.is_empty() {
        return Err("honeypot filled".to_owned());
    }
    let altcha = form.altcha.clone();
    let message = validate(form)?;

    // Redeem last, so that a rejected form does not use up the solution
    let ticket = app
        .captcha
        .redeem(&altcha)
        .map_err(|e| format!("captcha: {e:?}"))?;
    if let Err(e) = app.mailer.send(message).await {
        app.captcha.release(ticket);
        error!("cannot send mail: {e:#}");
        return Err("mail not sent".to_owned());
    }
    Ok(())
}

fn validate(form: ContactForm) -> Result<ContactMessage, String> {
    let single_line = |field: &str, value: &str| {
        let value = value.replace('\t', " ").trim().to_owned();
        if value.chars().count() > 400 || value.chars().any(char::is_control) {
            return Err(format!("invalid {field}"));
        }
        Ok(value)
    };

    let name = single_line("name", &form.name)?;
    if name.is_empty() {
        return Err("name missing".to_owned());
    }
    let email = single_line("email", &form.email)?;
    // Not every mail server supports other characters in Reply-To
    if !email.is_ascii() {
        return Err("invalid email".to_owned());
    }
    let email = email.parse().map_err(|_| "invalid email")?;
    let subject = single_line("subject", &form.subject)?;

    // Browsers submit CRLF, but count a line break as one character
    let text = form.message.replace("\r\n", "\n").trim().to_owned();
    if text.is_empty() || text.chars().count() > 2000 {
        return Err("invalid message length".to_owned());
    }
    if form.accept.is_empty() {
        return Err("privacy notice not accepted".to_owned());
    }

    Ok(ContactMessage {
        name,
        email,
        subject,
        text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::captcha::tests::solve;
    use axum::{
        body::Body,
        http::Request,
    };
    use lettre::transport::stub::AsyncStubTransport;
    use tower::ServiceExt;

    struct Fixture {
        router: Router,
        app: Arc<App>,
        mails: AsyncStubTransport,
    }

    fn fixture(name: &str, mails: AsyncStubTransport) -> Fixture {
        let config = crate::config::tests::config(name, "none", false).unwrap();
        let app = Arc::new(App {
            allowed_origins: config.allowed_origins,
            success_url: config.success_url,
            error_url: config.error_url,
            captcha: Captcha::new(config.captcha),
            mailer: Mailer::stub(config.mail, mails.clone()),
        });
        let router = routes(app.clone());
        Fixture { router, app, mails }
    }

    impl Fixture {
        fn form(&self) -> Vec<(&'static str, String)> {
            vec![
                ("name", "Jörg Müller".into()),
                ("email", "joerg@example.com".into()),
                ("subject", "Grüße".into()),
                ("message", "Hallo,\r\nschöner Router".into()),
                ("accept", "ja".into()),
                ("website", String::new()),
                ("altcha", solve(self.app.captcha.challenge().unwrap())),
            ]
        }

        async fn post_from(&self, origin: Option<&str>, form: &[(&str, String)]) -> String {
            let mut request = Request::post("/api/contact")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
            if let Some(origin) = origin {
                request = request.header(header::ORIGIN, origin);
            }
            let body = Body::from(serde_urlencoded::to_string(form).unwrap());
            let response = self
                .router
                .clone()
                .oneshot(request.body(body).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            response.headers()[header::LOCATION]
                .to_str()
                .unwrap()
                .to_owned()
        }

        async fn post(&self, form: &[(&str, String)]) -> String {
            self.post_from(Some("https://example.org"), form).await
        }
    }

    fn set(form: &mut Vec<(&'static str, String)>, key: &'static str, value: &str) {
        form.retain(|(k, _)| *k != key);
        form.push((key, value.to_owned()));
    }

    #[tokio::test]
    async fn sends_mail_to_fixed_recipient() {
        let f = fixture("send", AsyncStubTransport::new_ok());
        assert_eq!(f.post(&f.form()).await, "/ok/");

        let mails = f.mails.messages().await;
        let [(envelope, mail)] = mails.as_slice() else {
            panic!("expected one mail");
        };
        assert_eq!(envelope.to(), ["kontakt@example.org".parse().unwrap()]);
        assert_eq!(envelope.from().unwrap().to_string(), "form@example.org");
        let reply_to = mail.lines().find(|l| l.starts_with("Reply-To:")).unwrap();
        assert!(reply_to.ends_with("<joerg@example.com>"), "{reply_to}");
    }

    #[tokio::test]
    async fn challenge_is_not_cached() {
        let f = fixture("cache", AsyncStubTransport::new_ok());
        let request = Request::get("/api/challenge").body(Body::empty()).unwrap();
        let response = f.router.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }

    #[tokio::test]
    async fn rejects_bad_forms() {
        let f = fixture("bad", AsyncStubTransport::new_ok());
        let long = "x".repeat(2001);
        let huge = "x".repeat(MAX_BODY_BYTES);
        for (key, value) in [
            ("name", ""),
            ("name", "a\r\nBcc: victim@example.com"),
            ("email", "nonsense"),
            ("email", "jörg@example.com"),
            ("email", "a@example.com, victim@example.com"),
            ("email", "a@example.com\r\nBcc: victim@example.com"),
            ("subject", "a\nBcc: victim@example.com"),
            ("message", " \r\n "),
            ("message", &long),
            ("ignored", &huge),
            ("accept", ""),
            ("website", "spam"),
            ("altcha", ""),
            ("altcha", "bogus"),
        ] {
            let mut form = f.form();
            set(&mut form, key, value);
            assert_eq!(f.post(&form).await, "/error/", "{key}");
        }

        let mut form = f.form();
        form.retain(|(k, _)| *k != "altcha");
        assert_eq!(f.post(&form).await, "/error/");
        assert!(f.mails.messages().await.is_empty());
    }

    #[tokio::test]
    async fn rejects_foreign_origin() {
        let f = fixture("origin", AsyncStubTransport::new_ok());
        for origin in [None, Some("null"), Some("https://evil.example")] {
            assert_eq!(f.post_from(origin, &f.form()).await, "/error/");
        }
        assert!(f.mails.messages().await.is_empty());
    }

    #[tokio::test]
    async fn accepts_line_breaks_and_tabs() {
        let f = fixture("crlf", AsyncStubTransport::new_ok());
        let mut form = f.form();
        set(&mut form, "message", &"x\r\n".repeat(1000));
        set(&mut form, "subject", "pasted\ttab");
        assert_eq!(f.post(&form).await, "/ok/");
    }

    #[tokio::test]
    async fn solution_cannot_be_replayed() {
        let f = fixture("replay", AsyncStubTransport::new_ok());
        let form = f.form();
        assert_eq!(f.post(&form).await, "/ok/");
        assert_eq!(f.post(&form).await, "/error/");
        assert_eq!(f.mails.messages().await.len(), 1);
    }

    #[tokio::test]
    async fn invalid_form_and_mail_error_keep_the_solution() {
        let f = fixture("retry", AsyncStubTransport::new_error());
        let form = f.form();
        let payload = &form.last().unwrap().1;

        let mut invalid = form.clone();
        set(&mut invalid, "name", "");
        assert_eq!(f.post(&invalid).await, "/error/");
        assert_eq!(f.post(&form).await, "/error/");
        assert!(f.app.captcha.redeem(payload).is_ok());
    }
}
