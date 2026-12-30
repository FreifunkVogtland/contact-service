# contact-service

Backend for the contact form of vogtland.freifunk.net. It sends each message to
a fixed recipient and uses ALTCHA (proof of work) against spam.

* `GET /api/challenge`: new ALTCHA challenge
* `POST /api/contact`: checks the form, sends the mail and redirects to
  `success_url` or `error_url`

It listens on localhost and expects a web server in front of it. There is no
rate limit.

## Build

Needs the current stable Rust from [rustup](https://rustup.rs/).

    cargo test
    cargo build --release

## Installation

Build a Debian package with [cargo-deb](https://crates.io/crates/cargo-deb) and
install it on the server:

    cargo deb                               # creates target/debian/*.deb
    apt install ./contact-service_*.deb     # on the server

The package starts the service and creates the secret for ALTCHA in
`/etc/contact-service/captcha-secret`. Adjust `/etc/contact-service/config.toml`
and run `systemctl restart contact-service`.

For a mail server with login, set `login` in `config.toml` and store the
password in `/etc/contact-service/smtp-password` (mode 600). Then add it to the
unit with `systemctl edit contact-service`:

    [Service]
    LoadCredential=smtp-password:/etc/contact-service/smtp-password

The binary must be built for the glibc of the server, so build it on the same or
an older Debian release.

`journalctl -u contact-service` shows why a message was rejected, but not its
content. Only an error of the mail server may quote the sender address.

## Akismet (optional)

Akismet can check the messages, too. It is disabled as long as there is no
`[akismet]` section in `config.toml`. Messages which are considered spam are
rejected and the visitor sees the error page. When Akismet is not available, the
message is sent without this check.

Store the API key in `/etc/contact-service/akismet-key` (mode 600), enable the
section in `config.toml` and add the key to the unit with
`systemctl edit contact-service`:

    [Service]
    LoadCredential=akismet-key:/etc/contact-service/akismet-key

The message, the name, the mail address and the IP address of the visitor are
sent to Akismet. Mention this in the privacy policy first. To test it, use
`akismet-guaranteed-spam@example.com` as the mail address.
