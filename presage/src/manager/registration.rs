use libsignal_service::configuration::SignalServers;
use libsignal_service::prelude::phonenumber::PhoneNumber;
use libsignal_service::push_service::PushService;
use libsignal_service::websocket::registration::VerificationTransport;
use rand::distr::{Alphanumeric, SampleString};
use tracing::trace;

use crate::store::{ClearParams, Store};
use crate::{Error, Manager};

use super::Confirmation;

/// Options when registering a new main device
#[derive(Debug)]
pub struct RegistrationOptions<'a> {
    pub signal_servers: SignalServers,
    pub phone_number: PhoneNumber,
    pub use_voice_call: bool,
    pub captcha: Option<&'a str>,
    pub force: bool,
}

/// Manager state where it is possible to register a new main device
pub struct Registration;

impl<S: Store> Manager<S, Registration> {
    /// Registers a new account with a phone number (and some options).
    ///
    /// The returned value is a [confirmation manager](Manager::confirm_verification_code) which you then
    /// have to use to send the confirmation code.
    ///
    /// You will need to fill out a captcha and give it via [RegistrationOptions]; for production servers this can be done at [this website](https://signalcaptchas.org/registration/generate.html), for staging servers on [this website](https://signalcaptchas.org/staging/registration/generate)
    ///
    /// ```no_run
    /// use std::str::FromStr;
    ///
    /// use presage::libsignal_service::{
    ///     configuration::SignalServers, prelude::phonenumber::PhoneNumber,
    /// };
    /// use presage::manager::RegistrationOptions;
    /// use presage::Manager;
    /// use presage::model::identity::OnNewIdentity;
    ///
    /// use presage_store_sqlite::SqliteStore;
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
    ///
    ///     let manager = Manager::register(
    ///         store,
    ///         RegistrationOptions {
    ///             signal_servers: SignalServers::Production,
    ///             phone_number: PhoneNumber::from_str("+16137827274")?,
    ///             use_voice_call: false,
    ///             captcha: Some("signalcaptcha://..."),
    ///             force: false,
    ///         },
    ///     )
    ///     .await?;
    ///
    ///     Ok(())
    /// }
    /// ```
    pub async fn register(
        mut store: S,
        registration_options: RegistrationOptions<'_>,
    ) -> Result<Manager<S, Confirmation>, Error<S::Error>> {
        let RegistrationOptions {
            signal_servers,
            phone_number,
            use_voice_call,
            mut captcha,
            force,
        } = registration_options;

        if let Some(c) = captcha {
            let no_prefix = c.strip_prefix("signalcaptcha://").unwrap_or(c);
            let no_suffix = no_prefix.strip_suffix('/').unwrap_or(no_prefix);
            captcha = Some(no_suffix);
        }

        // check if we are already registered
        if !force && store.is_registered().await {
            return Err(Error::AlreadyRegisteredError);
        }

        store.clear(ClearParams::everything()).await?;

        // generate a random alphanumeric 24 chars password
        let mut rng = rand::rng();
        let password = Alphanumeric.sample_string(&mut rng, 24);

        let mut unidentified_push_service =
            PushService::new(signal_servers, None, crate::USER_AGENT);
        let mut unidentified_websocket = unidentified_push_service
            .ws("/v1/websocket/", "/v1/keepalive", &[], None)
            .await?;

        trace!("creating registration verification session");

        let phone_number_string = phone_number.to_string();
        let mut session = unidentified_websocket
            .create_verification_session(&phone_number_string, None, None, None)
            .await?;

        if !session.allowed_to_request_code {
            if session.captcha_required() {
                trace!("captcha required");
                if captcha.is_none() {
                    return Err(Error::CaptchaRequired);
                }
                session = unidentified_websocket
                    .patch_verification_session(&session.id, None, None, None, captcha, None)
                    .await?
            }
            if session.push_challenge_required() {
                return Err(Error::PushChallengeRequired);
            }
        }

        if !session.allowed_to_request_code {
            return Err(Error::RequestingCodeForbidden(session));
        }

        trace!("requesting verification code");

        session = unidentified_websocket
            .request_verification_code(
                &session.id,
                crate::USER_AGENT,
                if use_voice_call {
                    VerificationTransport::Voice
                } else {
                    VerificationTransport::Sms
                },
            )
            .await?;

        let manager = Manager {
            store,
            state: Confirmation {
                signal_servers,
                phone_number,
                password,
                session_id: session.id,
                unidentified_websocket,
            },
        };

        Ok(manager)
    }
}
