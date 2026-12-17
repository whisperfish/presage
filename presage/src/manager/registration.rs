use libsignal_service::configuration::SignalServers;
use libsignal_service::prelude::phonenumber::PhoneNumber;
use libsignal_service::push_service::{PushService, ServiceError};
use libsignal_service::websocket::registration::{
    RegistrationSessionMetadataResponse, VerificationTransport,
};
use libsignal_service::websocket::{SignalWebSocket, Unidentified};
use rand::distr::{Alphanumeric, SampleString};
use tracing::trace;

use crate::store::Store;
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
    /// Verification session of an earlier attempt for the same number, reused while the
    /// server still knows it. See [`RegistrationProgress`].
    pub session_id: Option<&'a str>,
}

/// The verification session as last seen by [`Manager::register_with_progress`], also when
/// registration fails (e.g. with [`Error::CaptchaRequired`]).
#[derive(Debug, Clone, Default)]
pub struct RegistrationProgress {
    pub session: Option<RegistrationSessionMetadataResponse>,
}

impl RegistrationProgress {
    fn saw(&mut self, session: &RegistrationSessionMetadataResponse) {
        self.session = Some(session.clone());
    }

    fn saw_error(&mut self, error: &ServiceError) {
        match error {
            ServiceError::VerificationSessionRateLimited { session, .. }
            | ServiceError::TokenNotAccepted(session)
            | ServiceError::RegistrationSessionConflict(session)
            | ServiceError::InvalidTransportMode(session) => self.saw(session),
            _ => {}
        }
    }
}

async fn reuse_or_create_session(
    ws: &mut SignalWebSocket<Unidentified>,
    number: &str,
    session_id: Option<&str>,
) -> Result<RegistrationSessionMetadataResponse, ServiceError> {
    if let Some(id) = session_id {
        // An empty PATCH changes nothing and returns the session's metadata.
        match ws
            .patch_verification_session(id, None, None, None, None, None)
            .await
        {
            Ok(session) => return Ok(session),
            Err(ServiceError::NoSuchSession | ServiceError::InvalidVerificationSessionId) => {
                trace!("verification session expired, creating a new one");
            }
            Err(e) => return Err(e),
        }
    }
    ws.create_verification_session(number, None, None, None)
        .await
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
    ///             session_id: None,
    ///         },
    ///     )
    ///     .await?;
    ///
    ///     Ok(())
    /// }
    /// ```
    pub async fn register(
        store: S,
        registration_options: RegistrationOptions<'_>,
    ) -> Result<Manager<S, Confirmation>, Error<S::Error>> {
        Self::register_with_progress(
            store,
            registration_options,
            &mut RegistrationProgress::default(),
        )
        .await
    }

    /// Like [`Manager::register`], but records the verification session in `progress`, so a
    /// retry (e.g. after solving a captcha) can pass its id in
    /// [`RegistrationOptions::session_id`] instead of opening a new session.
    pub async fn register_with_progress(
        mut store: S,
        registration_options: RegistrationOptions<'_>,
        progress: &mut RegistrationProgress,
    ) -> Result<Manager<S, Confirmation>, Error<S::Error>> {
        let RegistrationOptions {
            signal_servers,
            phone_number,
            use_voice_call,
            mut captcha,
            force,
            session_id,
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

        store.clear_registration().await?;

        // generate a random alphanumeric 24 chars password
        let mut rng = rand::rng();
        let password = Alphanumeric.sample_string(&mut rng, 24);

        let mut unidentified_push_service =
            PushService::new(signal_servers, None, crate::USER_AGENT);
        let mut unidentified_websocket = unidentified_push_service
            .ws("/v1/websocket/", "/v1/keepalive", &[], None)
            .await?;

        trace!("getting registration verification session");

        let phone_number_string = phone_number.to_string();
        let mut session = reuse_or_create_session(
            &mut unidentified_websocket,
            &phone_number_string,
            session_id,
        )
        .await
        .inspect_err(|e| progress.saw_error(e))?;
        progress.saw(&session);

        if !session.allowed_to_request_code {
            if session.captcha_required() {
                trace!("captcha required");
                if captcha.is_none() {
                    return Err(Error::CaptchaRequired);
                }
                session = unidentified_websocket
                    .patch_verification_session(&session.id, None, None, None, captcha, None)
                    .await
                    .inspect_err(|e| progress.saw_error(e))?;
                progress.saw(&session);
            }
            if session.push_challenge_required() {
                return Err(Error::PushChallengeRequired);
            }
        }

        if !session.allowed_to_request_code {
            return Err(Error::RequestingCodeForbidden(session));
        }

        // Requesting a code before the session allows it again only gets a 429.
        let next_request = if use_voice_call {
            session.next_call
        } else {
            session.next_sms
        };
        if let Some(seconds) = next_request.filter(|&s| s > 0) {
            return Err(ServiceError::VerificationSessionRateLimited {
                session,
                retry_after: Some(chrono::Duration::seconds(seconds.into())),
            }
            .into());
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
            .await
            .inspect_err(|e| progress.saw_error(e))?;
        progress.saw(&session);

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

#[cfg(test)]
mod tests {
    use libsignal_service::push_service::ServiceError;

    use super::RegistrationProgress;

    #[test]
    fn progress_keeps_session_from_errors() {
        let session: super::RegistrationSessionMetadataResponse = serde_json::from_str(
            r#"{"id":"abc","nextSms":30,"allowedToRequestCode":true,"verified":false}"#,
        )
        .unwrap();

        let mut progress = RegistrationProgress::default();
        progress.saw_error(&ServiceError::NoSuchSession);
        assert!(progress.session.is_none());

        progress.saw_error(&ServiceError::VerificationSessionRateLimited {
            session,
            retry_after: None,
        });
        let kept = progress.session.unwrap();
        assert_eq!(kept.id, "abc");
        assert_eq!(kept.next_sms, Some(30));
    }
}
