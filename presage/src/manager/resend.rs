//! Answering retry requests: a device asks again for a message it could not decrypt.

use std::collections::{HashSet, VecDeque};
use std::time::{Duration, Instant};

use libsignal_service::content::ContentBody;
use libsignal_service::protocol::{
    DeviceId, ProtocolAddress, PublicKey, ServiceId, SessionStore, SignalProtocolError,
};

/// Messages kept for sending again, and for how long. In memory only.
const KEPT: usize = 200;
const KEPT_FOR: Duration = Duration::from_secs(24 * 60 * 60);

/// Limits per device. A repair fetches pre-keys, which the server rate limits tightly.
const HOUR: Duration = Duration::from_secs(60 * 60);
const REPAIRS_PER_HOUR: usize = 3;
const RESENDS_PER_HOUR: usize = 20;

type Device = (ServiceId, DeviceId);

struct Sent {
    timestamp: u64,
    at: Instant,
    recipients: HashSet<ServiceId>,
    body: ContentBody,
    resent_to: HashSet<Device>,
}

#[derive(Default)]
pub(crate) struct SentLog {
    sent: VecDeque<Sent>,
    repairs: VecDeque<(Device, Instant)>,
    resends: VecDeque<(Device, Instant)>,
}

impl SentLog {
    /// Keeps a data or edit message; other content is not worth sending again.
    pub(crate) fn note(
        &mut self,
        timestamp: u64,
        recipients: impl IntoIterator<Item = ServiceId>,
        body: &ContentBody,
        now: Instant,
    ) {
        if !matches!(
            body,
            ContentBody::DataMessage(_) | ContentBody::EditMessage(_)
        ) {
            return;
        }
        self.expire(now);
        // The same message sent again, for example to the members a group send missed.
        let same = self.sent.iter_mut().find(|sent| {
            sent.timestamp == timestamp
                && sent.body.clone().into_proto() == body.clone().into_proto()
        });
        if let Some(sent) = same {
            sent.recipients.extend(recipients);
            return;
        }
        if self.sent.len() >= KEPT {
            self.sent.pop_front();
        }
        self.sent.push_back(Sent {
            timestamp,
            at: now,
            recipients: recipients.into_iter().collect(),
            body: body.clone(),
            resent_to: HashSet::new(),
        });
    }

    /// Whether the session with this device may be replaced once more.
    pub(crate) fn may_repair(&mut self, device: Device, now: Instant) -> bool {
        self.expire(now);
        count(&self.repairs, device) < REPAIRS_PER_HOUR
    }

    pub(crate) fn repaired(&mut self, device: Device, now: Instant) {
        self.repairs.push_back((device, now));
    }

    /// The message to send again: once per device, and only to an account it was sent to.
    pub(crate) fn take(
        &mut self,
        timestamp: u64,
        device: Device,
        now: Instant,
    ) -> Option<ContentBody> {
        self.expire(now);
        if count(&self.resends, device) >= RESENDS_PER_HOUR {
            return None;
        }
        let sent = self
            .sent
            .iter_mut()
            .find(|sent| sent.timestamp == timestamp && sent.recipients.contains(&device.0))?;
        if !sent.resent_to.insert(device) {
            return None;
        }
        self.resends.push_back((device, now));
        Some(sent.body.clone())
    }

    fn expire(&mut self, now: Instant) {
        self.sent
            .retain(|sent| now.duration_since(sent.at) < KEPT_FOR);
        for asked in [&mut self.repairs, &mut self.resends] {
            asked.retain(|(_, at)| now.duration_since(*at) < HOUR);
        }
    }
}

fn count(asked: &VecDeque<(Device, Instant)>, device: Device) -> usize {
    asked.iter().filter(|(asker, _)| *asker == device).count()
}

/// Archives the session with `address` if it still sends with `ratchet_key`, so that the next
/// message starts a new one. A request about an older session changes nothing.
pub(crate) async fn archive_if_current<S: SessionStore>(
    store: &mut S,
    address: &ProtocolAddress,
    ratchet_key: &[u8],
) -> Result<bool, SignalProtocolError> {
    let ratchet_key = PublicKey::deserialize(ratchet_key)?;
    let Some(mut session) = store.load_session(address).await? else {
        return Ok(false);
    };
    if !session.current_ratchet_key_matches(&ratchet_key)? {
        return Ok(false);
    }
    session.archive_current_state()?;
    store.store_session(address, &session).await?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use libsignal_service::prelude::Uuid;
    use libsignal_service::proto::{DataMessage, TypingMessage};
    use libsignal_service::protocol::{
        kem, message_encrypt, process_prekey_bundle, Aci, DecryptionErrorMessage, IdentityKeyPair,
        IdentityKeyStore, InMemSignalProtocolStore, KeyPair, PreKeyBundle, Timestamp,
    };

    use super::*;

    fn device(account: u128, device: u8) -> Device {
        (
            Aci::from(Uuid::from_u128(account)).into(),
            DeviceId::new(device).expect("valid device"),
        )
    }

    fn message(text: &str) -> ContentBody {
        DataMessage {
            body: Some(text.into()),
            ..Default::default()
        }
        .into()
    }

    fn text(body: Option<ContentBody>) -> Option<String> {
        match body? {
            ContentBody::DataMessage(message) => message.body,
            _ => None,
        }
    }

    #[test]
    fn a_message_goes_again_once_to_each_device_it_was_for() {
        let now = Instant::now();
        let mut log = SentLog::default();
        log.note(1, [device(1, 1).0, device(2, 1).0], &message("a"), now);

        assert!(log.take(1, device(3, 1), now).is_none(), "not for them");
        assert!(log.take(2, device(1, 1), now).is_none(), "never sent");
        assert_eq!(text(log.take(1, device(1, 1), now)).as_deref(), Some("a"));
        assert!(log.take(1, device(1, 1), now).is_none(), "asked again");
        assert!(log.take(1, device(1, 2), now).is_some());
        assert!(log.take(1, device(2, 1), now).is_some());
    }

    #[test]
    fn a_repeated_send_counts_as_the_same_message() {
        let now = Instant::now();
        let mut log = SentLog::default();
        log.note(1, [device(1, 1).0], &message("a"), now);
        log.note(1, [device(2, 1).0], &message("a"), now);
        assert_eq!(log.sent.len(), 1);
        assert!(log.take(1, device(2, 1), now).is_some());
        // Two different messages of one millisecond stay apart.
        log.note(1, [device(4, 1).0], &message("b"), now);
        assert_eq!(text(log.take(1, device(4, 1), now)).as_deref(), Some("b"));
    }

    #[test]
    fn what_a_device_can_ask_for_is_limited() {
        let now = Instant::now();
        let later = now + HOUR;
        let mut log = SentLog::default();
        for _ in 0..REPAIRS_PER_HOUR {
            assert!(log.may_repair(device(1, 1), now));
            log.repaired(device(1, 1), now);
        }
        assert!(!log.may_repair(device(1, 1), now));
        assert!(log.may_repair(device(1, 2), now));
        assert!(log.may_repair(device(1, 1), later));

        for timestamp in 0..=RESENDS_PER_HOUR as u64 {
            log.note(timestamp, [device(1, 1).0], &message("a"), now);
        }
        let answered = (0..=RESENDS_PER_HOUR as u64)
            .filter(|timestamp| log.take(*timestamp, device(1, 1), now).is_some())
            .count();
        assert_eq!(answered, RESENDS_PER_HOUR);
        assert!(log
            .take(RESENDS_PER_HOUR as u64, device(1, 1), later)
            .is_some());
    }

    #[test]
    fn only_recent_data_and_edit_messages_are_kept() {
        let now = Instant::now();
        let mut log = SentLog::default();
        log.note(
            0,
            [device(1, 1).0],
            &ContentBody::TypingMessage(TypingMessage::default()),
            now,
        );
        assert!(log.sent.is_empty());
        for timestamp in 0..=KEPT as u64 {
            log.note(timestamp, [device(1, 1).0], &message("a"), now);
        }
        assert_eq!(log.sent.len(), KEPT);
        assert!(log.take(0, device(1, 1), now).is_none());
        assert!(log.take(1, device(1, 1), now + KEPT_FOR).is_none());
        assert!(log.sent.is_empty());
    }

    fn store() -> InMemSignalProtocolStore {
        let identity = IdentityKeyPair::generate(&mut rand::rng());
        InMemSignalProtocolStore::new(identity, 1).expect("store")
    }

    /// The ratchet key a device would put in its retry request for a message from `us`.
    async fn send_one(
        us: &mut InMemSignalProtocolStore,
        our_address: &ProtocolAddress,
        their_address: &ProtocolAddress,
    ) -> Vec<u8> {
        let message = message_encrypt(
            b"hello",
            their_address,
            our_address,
            &mut us.session_store,
            &mut us.identity_store,
            SystemTime::now(),
            &mut rand::rng(),
        )
        .await
        .expect("encrypt");
        let request = DecryptionErrorMessage::for_original(
            message.serialize(),
            message.message_type(),
            Timestamp::from_epoch_millis(1),
            1,
        )
        .expect("retry request");
        request
            .ratchet_key()
            .expect("ratchet key")
            .serialize()
            .into()
    }

    async fn start_session(
        us: &mut InMemSignalProtocolStore,
        them: &InMemSignalProtocolStore,
        our_address: &ProtocolAddress,
        their_address: &ProtocolAddress,
    ) {
        let mut rng = rand::rng();
        let identity = them.get_identity_key_pair().await.expect("identity");
        let signed = KeyPair::generate(&mut rng);
        let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
        let signed_signature = identity
            .private_key()
            .calculate_signature(&signed.public_key.serialize(), &mut rng)
            .expect("signature");
        let kyber_signature = identity
            .private_key()
            .calculate_signature(&kyber.public_key.serialize(), &mut rng)
            .expect("signature");
        let bundle = PreKeyBundle::new(
            1,
            their_address.device_id(),
            None,
            1.into(),
            signed.public_key,
            signed_signature.into(),
            1.into(),
            kyber.public_key,
            kyber_signature.into(),
            *identity.identity_key(),
        )
        .expect("bundle");
        process_prekey_bundle(
            their_address,
            our_address,
            &mut us.session_store,
            &mut us.identity_store,
            &bundle,
            SystemTime::now(),
            &mut rng,
        )
        .await
        .expect("session");
    }

    #[tokio::test]
    async fn only_the_session_the_failed_message_used_is_archived() {
        let address = |account: u128| {
            ProtocolAddress::new(
                Uuid::from_u128(account).to_string(),
                DeviceId::new(1).expect("valid device"),
            )
        };
        let (ours, theirs) = (address(1), address(2));
        let (mut us, them) = (store(), store());

        start_session(&mut us, &them, &ours, &theirs).await;
        let old_key = send_one(&mut us, &ours, &theirs).await;
        start_session(&mut us, &them, &ours, &theirs).await;
        let key = send_one(&mut us, &ours, &theirs).await;

        let sessions = &mut us.session_store;
        assert!(!archive_if_current(sessions, &theirs, &old_key)
            .await
            .expect("older session"));
        assert!(archive_if_current(sessions, &theirs, &key)
            .await
            .expect("current session"));
        assert!(!archive_if_current(sessions, &theirs, &key)
            .await
            .expect("already archived"));
        assert!(!archive_if_current(sessions, &address(3), &key)
            .await
            .expect("no session"));
        assert!(archive_if_current(sessions, &theirs, b"junk")
            .await
            .is_err());
    }
}
