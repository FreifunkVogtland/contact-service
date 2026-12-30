// SPDX-License-Identifier: MIT

use std::{
    collections::HashMap,
    sync::Mutex,
    time::{
        SystemTime,
        UNIX_EPOCH,
    },
};

use altcha::{
    Challenge,
    CreateChallengeOptions,
    Payload,
    VerifySolutionOptions,
    create_challenge,
    verify_solution,
};
use base64::{
    Engine,
    prelude::BASE64_STANDARD,
};

use crate::config::CaptchaConfig;

pub struct Captcha {
    config: CaptchaConfig,
    challenge_key: String,
    solution_key: String,
    /// Nonce and expiry of redeemed challenges
    used: Mutex<HashMap<String, i64>>,
}

#[derive(Debug, PartialEq)]
pub enum Rejection {
    Malformed,
    Invalid,
    Expired,
    Reused,
}

/// Proof that a challenge was redeemed
#[derive(Debug, PartialEq)]
pub struct Ticket(String);

impl Captcha {
    pub fn new(config: CaptchaConfig) -> Self {
        Self {
            challenge_key: format!("challenge:{}", config.secret.0),
            solution_key: format!("solution:{}", config.secret.0),
            config,
            used: Mutex::default(),
        }
    }

    pub fn challenge(&self) -> altcha::Result<Challenge> {
        self.challenge_expiring_at(now() + i64::from(self.config.lifetime_seconds))
    }

    fn challenge_expiring_at(&self, expires_at: i64) -> altcha::Result<Challenge> {
        let max = self.config.max_counter;
        create_challenge(CreateChallengeOptions {
            algorithm: "PBKDF2/SHA-256".to_owned(),
            cost: self.config.cost,
            counter: Some(rand::random_range(max / 2..=max)),
            expires_at: Some(expires_at),
            hmac_signature_secret: Some(self.challenge_key.clone()),
            hmac_key_signature_secret: Some(self.solution_key.clone()),
            ..Default::default()
        })
    }

    /// Accepts each solved challenge only once
    pub fn redeem(&self, payload: &str) -> Result<Ticket, Rejection> {
        let json = BASE64_STANDARD
            .decode(payload)
            .map_err(|_| Rejection::Malformed)?;
        let Payload {
            challenge,
            solution,
        } = serde_json::from_slice(&json).map_err(|_| Rejection::Malformed)?;

        let result = verify_solution(VerifySolutionOptions {
            hmac_key_signature_secret: Some(self.solution_key.clone()),
            ..VerifySolutionOptions::new(&challenge, &solution, &self.challenge_key)
        })
        .map_err(|_| Rejection::Invalid)?;
        if result.expired {
            return Err(Rejection::Expired);
        }
        if !result.verified {
            return Err(Rejection::Invalid);
        }

        let expires_at = challenge.parameters.expires_at.ok_or(Rejection::Invalid)?;
        let nonce = challenge.parameters.nonce;

        let mut used = self.used.lock().unwrap();
        // The challenge may have expired since verify_solution(). Its nonce is
        // then possibly no longer in `used`.
        let now = now();
        if expires_at < now {
            return Err(Rejection::Expired);
        }
        used.retain(|_, expiry| *expiry >= now);
        if used.insert(nonce.clone(), expires_at).is_some() {
            return Err(Rejection::Reused);
        }
        Ok(Ticket(nonce))
    }

    /// Allows another attempt with the same solution
    pub fn release(&self, ticket: Ticket) {
        self.used.lock().unwrap().remove(&ticket.0);
    }
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock is before 1970")
        .as_secs() as i64
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use altcha::{
        SolveChallengeOptions,
        solve_challenge,
    };

    fn captcha(name: &str) -> Captcha {
        Captcha::new(
            crate::config::tests::config(name, "none", false)
                .unwrap()
                .captcha,
        )
    }

    pub fn solve(challenge: Challenge) -> String {
        let solution = solve_challenge(SolveChallengeOptions::new(&challenge))
            .unwrap()
            .unwrap();
        encode(&Payload {
            challenge,
            solution,
        })
    }

    fn encode(payload: &Payload) -> String {
        BASE64_STANDARD.encode(serde_json::to_vec(payload).unwrap())
    }

    #[test]
    fn solution_works_once() {
        let captcha = captcha("once");
        let payload = solve(captcha.challenge().unwrap());
        let ticket = captcha.redeem(&payload).unwrap();
        assert_eq!(captcha.redeem(&payload), Err(Rejection::Reused));
        captcha.release(ticket);
        assert!(captcha.redeem(&payload).is_ok());
    }

    #[test]
    fn rejects_garbage() {
        let captcha = captcha("garbage");
        assert_eq!(captcha.redeem(""), Err(Rejection::Malformed));
        assert_eq!(captcha.redeem("bogus"), Err(Rejection::Malformed));
        assert_eq!(captcha.redeem("e30="), Err(Rejection::Malformed));
    }

    #[test]
    fn rejects_expired_challenge() {
        let captcha = captcha("expired");
        let payload = solve(captcha.challenge_expiring_at(now() - 1).unwrap());
        assert_eq!(captcha.redeem(&payload), Err(Rejection::Expired));
    }

    #[test]
    fn rejects_manipulation() {
        let captcha = captcha("manipulated");
        let good = solve(captcha.challenge().unwrap());
        let decode = || -> Payload {
            serde_json::from_slice(&BASE64_STANDARD.decode(&good).unwrap()).unwrap()
        };

        let mut payload = decode();
        payload.challenge.parameters.expires_at = Some(now() + 1_000_000);
        assert_eq!(captcha.redeem(&encode(&payload)), Err(Rejection::Invalid));

        let mut payload = decode();
        payload.challenge.parameters.key_signature = None;
        assert_eq!(captcha.redeem(&encode(&payload)), Err(Rejection::Invalid));

        let mut payload = decode();
        payload.challenge.signature = None;
        assert_eq!(captcha.redeem(&encode(&payload)), Err(Rejection::Invalid));

        let mut payload = decode();
        payload.solution.derived_key = "00".repeat(32);
        assert_eq!(captcha.redeem(&encode(&payload)), Err(Rejection::Invalid));
    }

    #[test]
    fn forgets_expired_challenges() {
        let captcha = captcha("forget");
        captcha
            .used
            .lock()
            .unwrap()
            .insert("old".to_owned(), now() - 1);
        captcha
            .redeem(&solve(captcha.challenge().unwrap()))
            .unwrap();
        assert_eq!(captcha.used.lock().unwrap().len(), 1);
    }
}
