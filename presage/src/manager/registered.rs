use std::collections::HashMap;
use std::fmt;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, OnceLock, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{TimeDelta, TimeZone, Utc};
use futures::{future, AsyncReadExt, Stream, StreamExt};
use libsignal_service::pre_keys::PreKeysStore;
use libsignal_service::prelude::SessionStoreExt;
use libsignal_service::protocol::{ProtocolAddress, SessionStore};
use libsignal_service::provisioning::ProvisioningSecrets;
use libsignal_service::{
    attachment_cipher::decrypt_in_place,
    cipher,
    configuration::{Endpoint, ServiceConfiguration, SignalServers},
    content::{Content, ContentBody, Metadata},
    encrypt_device_name,
    groups_v2::{
        decrypt_group, AccessRequired, GroupInviteLink, GroupJoinInfo, GroupsManager,
        InMemoryCredentialsCache,
    },
    messagepipe::{Incoming, MessagePipe, ServiceCredentials},
    prelude::{phonenumber::PhoneNumber, MessageSenderError, ProtobufMessage, ServiceError, Uuid},
    profile_cipher::ProfileCipher,
    proto::{
        data_message::Delete,
        receipt_message,
        sync_message::{
            self, sticker_pack_operation, Content as SyncContent, StickerPackOperation,
        },
        AttachmentPointer, CallMessage, ContactRecord, DataMessage, EditMessage, GroupContextV2,
        NullMessage, ReceiptMessage, StoryMessage, SyncMessage, Verified,
    },
    protocol::{
        Aci, DeviceId, IdentityKey, IdentityKeyStore, PublicKey, SenderCertificate, ServiceId,
        ServiceIdKind, Username,
    },
    provisioning::ProvisioningError,
    push_service::{HttpAuthOverride, PushService, ServiceIds, DEFAULT_DEVICE_ID},
    sender::{AttachmentSpec, AttachmentUploadError},
    session_lock::SessionLock,
    sticker_cipher::derive_key,
    unidentified_access::UnidentifiedAccess,
    utils::TryIntoE164,
    websocket::{
        self,
        account::{AccountAttributes, DeviceCapabilities, DeviceInfo, WhoAmIResponse},
        calling::TurnServer,
        SignalWebSocket,
    },
    zkgroup::{
        groups::{GroupMasterKey, GroupSecretParams},
        profiles::ProfileKey,
        GroupMasterKeyBytes,
    },
    AccountManager, Profile, ServiceIdExt,
};
use libsignal_service::{
    libsignal_account_keys::AccountEntropyPool, proto::addressable_message::Author,
};
use rand::rng;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tokio::sync::Mutex;
use tracing::{debug, error, info, trace, warn};
use url::Url;

use crate::model::contacts::Contact;
use crate::model::previews;
use crate::model::settings::Settings;
use crate::model::stories::Story;
use crate::serde::serde_profile_key;
use crate::store::{ContentsStore, Sticker, StickerPack, StickerPackManifest, Store, Thread};
use crate::{model::groups::Group, AvatarBytes, Error, Manager};
use libsignal_service::master_key::StorageServiceKey;
use libsignal_service::proto::{manifest_record, storage_record};
use libsignal_service::StorageService;

// Signal-Android refetches profiles that are older than a day.
const PROFILE_MAX_AGE: TimeDelta = TimeDelta::days(1);

pub use crate::model::messages::Received;

type ServiceCipher<S> = cipher::ServiceCipher<S>;
type MessageSender<S> = libsignal_service::prelude::MessageSender<S>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistrationType {
    Primary,
    Secondary,
}

/// The parts of a [`ServiceCipher`] that don't depend on the store.
struct ServiceCipherContext {
    trust_roots: Vec<PublicKey>,
    aci_address: ProtocolAddress,
    pni_address: ProtocolAddress,
    session_lock: SessionLock,
}

impl ServiceCipherContext {
    fn new(data: &RegistrationData) -> Self {
        let configuration: ServiceConfiguration = data.signal_servers.into();
        let device_id = data.device_id();
        Self {
            trust_roots: configuration.unidentified_sender_trust_roots,
            aci_address: ProtocolAddress::new(
                data.service_ids.aci().service_id_string(),
                device_id,
            ),
            pni_address: ProtocolAddress::new(
                data.service_ids.pni().service_id_string(),
                device_id,
            ),
            session_lock: SessionLock::default(),
        }
    }
}

/// Manager state when the client is registered and can send and receive messages from Signal
#[derive(Clone)]
pub struct Registered {
    service_cipher_context: Arc<ServiceCipherContext>,
    pub(crate) identified_push_service: OnceLock<PushService>,
    pub(crate) unidentified_push_service: OnceLock<PushService>,
    pub(crate) identified_websocket: Arc<Mutex<Option<SignalWebSocket<websocket::Identified>>>>,
    pub(crate) unidentified_websocket: Arc<Mutex<Option<SignalWebSocket<websocket::Unidentified>>>>,
    pub(crate) unidentified_sender_certificate: Arc<Mutex<Option<SenderCertificate>>>,
    pub(crate) link_preview_client: OnceLock<reqwest::Client>,
    pub(crate) settings: Arc<RwLock<Settings>>,

    pub(crate) data: Arc<RegistrationData>,
}

impl fmt::Debug for Registered {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Registered").finish_non_exhaustive()
    }
}

impl Registered {
    pub(crate) fn with_data(data: RegistrationData) -> Self {
        Self {
            service_cipher_context: Arc::new(ServiceCipherContext::new(&data)),
            identified_push_service: Default::default(),
            unidentified_push_service: Default::default(),
            identified_websocket: Default::default(),
            unidentified_websocket: Default::default(),
            unidentified_sender_certificate: Default::default(),
            link_preview_client: Default::default(),
            settings: Default::default(),
            data: Arc::new(data),
        }
    }

    fn servers(&self) -> SignalServers {
        self.data.signal_servers
    }

    fn service_configuration(&self) -> ServiceConfiguration {
        self.servers().into()
    }

    pub fn device_id(&self) -> DeviceId {
        self.data.device_id()
    }

    pub(crate) fn identified_push_service(&self) -> PushService {
        self.identified_push_service
            .get_or_init(|| {
                PushService::new(self.servers(), Some(self.credentials()), crate::USER_AGENT)
            })
            .clone()
    }

    pub(crate) fn credentials(&self) -> ServiceCredentials {
        ServiceCredentials {
            aci: Some(self.data.service_ids.aci),
            pni: Some(self.data.service_ids.pni),
            phonenumber: (&self.data.phone_number)
                .try_into_e164()
                .expect("valid phone number"),
            password: Some(self.data.password.clone()),
            device_id: self.data.device_id.and_then(|d| d.try_into().ok()),
        }
    }
}

/// Registration data like device name, and credentials to connect to Signal
#[derive(Serialize, Deserialize, Clone)]
pub struct RegistrationData {
    pub signal_servers: SignalServers,
    pub device_name: Option<String>,
    pub phone_number: PhoneNumber,
    #[serde(flatten)]
    pub service_ids: ServiceIds,
    pub(crate) password: String,
    pub device_id: Option<u32>,
    pub registration_id: u32,
    #[serde(default)]
    pub pni_registration_id: Option<u32>,
    #[serde(with = "serde_profile_key")]
    pub(crate) profile_key: ProfileKey,
    /// Decrypts the link-time message history archive. Single-use, so not persisted.
    #[serde(skip)]
    pub(crate) ephemeral_backup_key: Option<[u8; 32]>,
}

impl RegistrationData {
    fn device_id(&self) -> DeviceId {
        self.device_id
            .and_then(|d| d.try_into().ok())
            .unwrap_or(*DEFAULT_DEVICE_ID)
    }

    /// Our own profile key
    pub fn profile_key(&self) -> ProfileKey {
        self.profile_key
    }

    /// The name of the device (if linked as secondary)
    pub fn device_name(&self) -> Option<&str> {
        self.device_name.as_deref()
    }

    /// Set right after [`Manager::link_secondary_device`][crate::Manager::link_secondary_device]
    /// if the primary device offered to transfer message history.
    pub fn ephemeral_backup_key(&self) -> Option<[u8; 32]> {
        self.ephemeral_backup_key
    }
}

impl<S: Store> Manager<S, Registered> {
    /// Loads a previously registered account from the implemented [Store].
    ///
    /// Returns a instance of [Manager] you can use to send & receive messages.
    pub async fn load_registered(store: S) -> Result<Self, Error<S::Error>> {
        let registration_data = store
            .load_registration_data()
            .await?
            .ok_or(Error::NotYetRegisteredError)?;

        let registered = Registered::with_data(registration_data);

        if let Some(sender_certificate) = store.sender_certificate().await? {
            registered
                .unidentified_sender_certificate
                .lock()
                .await
                .replace(sender_certificate);
        }

        if let Some(settings) = store.load_settings().await? {
            *registered.settings.write().expect("settings lock poisoned") = settings;
        }

        Ok(Self {
            store,
            state: registered,
        })
    }

    /// Returns a handle to the [Store] implementation.
    pub fn store(&self) -> &S {
        &self.store
    }

    /// Returns a handle on the [RegistrationData].
    pub fn registration_data(&self) -> &RegistrationData {
        &self.state.data
    }

    /// Returns a clone of a cached push service (with credentials).
    ///
    /// If no service is yet cached, it will create and cache one.
    fn identified_push_service(&self) -> PushService {
        self.state.identified_push_service()
    }

    /// Returns a clone of a cached push service (without credentials).
    ///
    /// If no service is yet cached, it will create and cache one.
    fn unidentified_push_service(&self) -> PushService {
        self.state
            .unidentified_push_service
            .get_or_init(|| PushService::new(self.state.servers(), None, crate::USER_AGENT))
            .clone()
    }

    /// Returns the current identified websocket, or creates a new one
    ///
    /// A new one is created if the current websocket is closed, or if there is none yet.
    async fn identified_websocket(
        &self,
        require_unused: bool,
    ) -> Result<SignalWebSocket<websocket::Identified>, Error<S::Error>> {
        let mut identified_ws = self.state.identified_websocket.lock().await;
        match identified_ws
            .as_ref()
            .filter(|ws| !ws.is_closed())
            .filter(|ws| !(require_unused && ws.is_used()))
        {
            Some(ws) => Ok(ws.clone()),
            None => {
                let receive_stories = if self.settings().stories {
                    "true"
                } else {
                    "false"
                };
                let headers = &[("X-Signal-Receive-Stories", receive_stories)];
                let ws = self
                    .identified_push_service()
                    .ws(
                        "/v1/websocket/",
                        "/v1/keepalive",
                        headers,
                        Some(self.credentials()),
                    )
                    .await?;
                identified_ws.replace(ws.clone());
                debug!("initialized identified websocket");

                Ok(ws)
            }
        }
    }

    /// Returns the current unidentified websocket, or creates a new one
    ///
    /// A new one is created if the current websocket is closed, or if there is none yet.
    async fn unidentified_websocket(
        &self,
    ) -> Result<SignalWebSocket<websocket::Unidentified>, Error<S::Error>> {
        let mut unidentified_ws = self.state.unidentified_websocket.lock().await;
        match unidentified_ws.as_ref().filter(|ws| !ws.is_closed()) {
            Some(ws) => Ok(ws.clone()),
            None => {
                let ws = self
                    .unidentified_push_service()
                    .ws("/v1/websocket/", "/v1/keepalive", &[], None)
                    .await?;
                unidentified_ws.replace(ws.clone());
                debug!("initialized unidentified websocket");

                Ok(ws)
            }
        }
    }

    async fn sender_certificate(&self) -> Result<SenderCertificate, Error<S::Error>> {
        let needs_renewal = |sender_certificate: Option<&SenderCertificate>| -> bool {
            if sender_certificate.is_none() {
                return true;
            }

            let seconds_since_epoch = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("Time went backwards")
                .as_secs();

            if let Some(expiration) = sender_certificate.and_then(|s| s.expiration().ok()) {
                expiration.epoch_millis() / 1000 <= seconds_since_epoch + 600
            } else {
                true
            }
        };

        let mut unidentified_sender_certificate =
            self.state.unidentified_sender_certificate.lock().await;
        if needs_renewal(unidentified_sender_certificate.as_ref()) {
            let sender_certificate = self
                .identified_websocket(false)
                .await?
                .get_uuid_only_sender_certificate()
                .await?;
            self.store
                .save_sender_certificate(&sender_certificate)
                .await?;
            unidentified_sender_certificate.replace(sender_certificate);
        }

        Ok(unidentified_sender_certificate
            .clone()
            .expect("logic error"))
    }

    async fn unidentified_access(
        &self,
        recipient: &ServiceId,
        certificate: &SenderCertificate,
    ) -> Result<Option<UnidentifiedAccess>, Error<S::Error>> {
        Ok(self
            .store
            .profile_key(recipient)
            .await?
            .map(|profile_key| UnidentifiedAccess {
                key: profile_key.derive_access_key().to_vec(),
                certificate: certificate.clone(),
            }))
    }

    async fn send_receipt(
        &self,
        message_sender: &mut MessageSender<S::AciStore>,
        recipient: ServiceId,
        receipt_type: receipt_message::Type,
        message_timestamps: Vec<u64>,
    ) -> Result<(), Error<S::Error>> {
        let certificate = self.sender_certificate().await?;
        let unidentified_access = self.unidentified_access(&recipient, &certificate).await?;
        let receipt = ReceiptMessage {
            r#type: Some(receipt_type.into()),
            timestamp: message_timestamps,
        };
        let timestamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;
        message_sender
            .send_message(
                &recipient,
                unidentified_access.as_ref(),
                receipt,
                timestamp,
                false,
                false,
            )
            .await?;
        Ok(())
    }

    async fn account_entropy_pool(&self) -> Result<Option<AccountEntropyPool>, Error<S::Error>> {
        let from_store = self.store().fetch_account_entropy_pool().await?;

        if let Some(key) = from_store {
            Ok(Some(key))
        } else if self.registration_type() == RegistrationType::Primary {
            let key = AccountEntropyPool::generate(&mut rand::rng());
            self.store().store_account_entropy_pool(Some(&key)).await?;
            Ok(Some(key))
        } else {
            Ok(None)
        }
    }

    pub async fn send_read_sync(
        &mut self,
        messages: impl IntoIterator<Item = (ServiceId, u64)>,
    ) -> Result<(), Error<S::Error>> {
        let own: ServiceId = self.registration_data().service_ids.aci().into();
        let read: Vec<_> = messages
            .into_iter()
            .filter(|&(sender, _)| sender != own)
            .map(|(sender, timestamp)| sync_message::Read {
                sender_aci: Some(sender.service_id_string()),
                sender_aci_binary: Some(sender.service_id_binary()),
                timestamp: Some(timestamp),
            })
            .collect();

        if read.is_empty() {
            return Ok(());
        }

        let sync = SyncMessage {
            read,
            ..SyncMessage::with_padding(&mut rng())
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Clock may have gone backwards")
            .as_millis() as u64;

        self.send_message(own, sync, now).await?;
        Ok(())
    }

    pub async fn submit_recaptcha_challenge(
        &self,
        token: &str,
        captcha: &str,
    ) -> Result<(), Error<S::Error>> {
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            None,
        );
        account_manager
            .submit_recaptcha_challenge(token, captcha)
            .await?;
        Ok(())
    }

    /// Fetches basic information on the registered device.
    pub async fn whoami(&self) -> Result<WhoAmIResponse, Error<S::Error>> {
        Ok(self.identified_websocket(false).await?.whoami().await?)
    }

    pub fn device_id(&self) -> DeviceId {
        self.state.device_id()
    }

    /// Fetches the profile (name, about, status emoji) of the registered user.
    pub async fn retrieve_profile(&mut self) -> Result<Profile, Error<S::Error>> {
        self.retrieve_profile_by_uuid(self.state.data.service_ids.aci, self.state.data.profile_key)
            .await
    }

    /// Returns the profile of the provided user, fetching it again once the stored copy is stale.
    pub async fn retrieve_profile_by_uuid(
        &mut self,
        aci: impl Into<Aci>,
        profile_key: ProfileKey,
    ) -> Result<Profile, Error<S::Error>> {
        let aci = aci.into();

        let stored = self
            .store
            .profile(aci.into(), profile_key)
            .await
            .ok()
            .flatten();
        let fetched_at = self
            .store
            .profile_fetched_at(aci.into(), profile_key)
            .await
            .ok()
            .flatten();
        if let (Some(profile), Some(fetched_at)) = (&stored, fetched_at) {
            if Utc::now() - fetched_at < PROFILE_MAX_AGE {
                return Ok(profile.clone());
            }
        }

        match self.fetch_profile(aci, profile_key).await {
            Ok(profile) => Ok(profile),
            Err(error) => match stored {
                Some(profile) => {
                    warn!(%error, "failed to refresh profile, using the stored one");
                    Ok(profile)
                }
                None => Err(error),
            },
        }
    }

    async fn fetch_profile(
        &mut self,
        aci: Aci,
        profile_key: ProfileKey,
    ) -> Result<Profile, Error<S::Error>> {
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(profile_key),
        );

        let profile = account_manager.retrieve_profile(aci).await?;

        let _ = self
            .store
            .save_profile(aci.into(), profile_key, profile.clone(), Utc::now())
            .await;
        Ok(profile)
    }

    /// Updates the user's profile information.
    pub async fn update_profile(
        &mut self,
        name: libsignal_service::profile_name::ProfileName<String>,
        about: Option<String>,
        emoji: Option<String>,
    ) -> Result<(), Error<S::Error>> {
        let aci = self.state.data.service_ids.aci();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.data.profile_key),
        );

        account_manager
            .upload_versioned_profile_without_avatar::<_, String>(
                aci,
                name,
                about,
                emoji,
                true, // retain_avatar
                &mut rand::rng(),
            )
            .await?;

        // Retrieve and save locally so we have the updated version
        let profile = account_manager.retrieve_profile(aci).await?;
        let _ = self
            .store
            .save_profile(aci.into(), self.state.data.profile_key, profile, Utc::now())
            .await;

        Ok(())
    }

    pub async fn retrieve_group_avatar(
        &mut self,
        context: GroupContextV2,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        let master_key_bytes = context
            .master_key()
            .try_into()
            .expect("Master key bytes to be of size 32.");

        // The avatar path changes with the avatar, so a copy cached from another path is outdated.
        let stored_group = self.store.group(master_key_bytes).await.ok().flatten();
        if let Some(group) = stored_group.filter(|group| group.revision >= context.revision()) {
            if group.avatar.is_empty() {
                return Ok(None);
            }
            if let Some(avatar) = self
                .store
                .group_avatar(master_key_bytes, &group.avatar)
                .await
                .ok()
                .flatten()
            {
                return Ok(Some(avatar));
            }
        }

        let mut gm = Box::pin(self.groups_manager()).await?;
        let Some(group) = upsert_group(
            &self.store,
            &mut gm,
            context.master_key(),
            &context.revision(),
        )
        .await?
        else {
            return Ok(None);
        };

        // Empty path means no avatar was set.
        if group.avatar.is_empty() {
            return Ok(None);
        }

        let avatar = gm
            .retrieve_avatar(
                &group.avatar,
                GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master_key_bytes)),
            )
            .await?;
        if let Some(avatar) = &avatar {
            let _ = self
                .store
                .save_group_avatar(master_key_bytes, &group.avatar, avatar)
                .await;
        }
        Ok(avatar)
    }

    pub async fn retrieve_profile_avatar_by_uuid(
        &mut self,
        uuid: Uuid,
        profile_key: ProfileKey,
    ) -> Result<Option<AvatarBytes>, Error<S::Error>> {
        let profile = self.retrieve_profile_by_uuid(uuid, profile_key).await?;

        let Some(path) = profile.avatar.as_ref() else {
            return Ok(None);
        };

        if let Some(avatar) = self
            .store
            .profile_avatar(uuid, profile_key, path)
            .await
            .ok()
            .flatten()
        {
            return Ok(Some(avatar));
        }

        let mut websocket = self.unidentified_websocket().await?;

        let mut avatar_stream = websocket.retrieve_profile_avatar(path).await?;
        // 10MB is what Signal Android allocates
        let mut contents = Vec::with_capacity(10 * 1024 * 1024);
        let len = avatar_stream.read_to_end(&mut contents).await?;
        contents.truncate(len);

        let cipher = ProfileCipher::new(profile_key);

        let avatar = cipher.decrypt_avatar(&contents)?;
        let _ = self
            .store
            .save_profile_avatar(uuid, profile_key, path, &avatar)
            .await;
        Ok(Some(avatar))
    }

    async fn groups_manager(
        &self,
    ) -> Result<GroupsManager<InMemoryCredentialsCache>, Error<S::Error>> {
        let service_configuration = self.state.service_configuration();
        let server_public_params = service_configuration.zkgroup_server_public_params;

        let groups_credentials_cache = InMemoryCredentialsCache::default();
        let groups_manager = GroupsManager::new(
            self.state.data.service_ids.clone(),
            self.identified_push_service(),
            self.unidentified_websocket().await?,
            groups_credentials_cache,
            server_public_params,
        );

        Ok(groups_manager)
    }

    /// Syncs the account settings, contacts and groups from the storage service.
    ///
    /// Also runs after linking, and whenever another device reports a storage service change.
    pub async fn sync_from_storage_service(&self) -> Result<(), Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        sync_from_storage_service(
            &mut self.store.clone(),
            self.identified_push_service(),
            &mut groups_manager,
            &self.state.settings,
        )
        .await
    }

    /// Starts receiving and storing messages.
    ///
    /// As a client, it is heavily recommended to process incoming messages and wait for the `Received::QueueEmpty` messages
    /// until giving the ability for users to send messages. That way, all possible updates (sessions, profile keys, sender keys)
    /// are processed _before_ trying to encrypt and send messages, which might get rejected by recipients otherwise.
    ///
    /// Returns a [futures::Stream] of messages to consume. Messages will also be stored by the implementation of the [Store].
    pub async fn receive_messages(
        &mut self,
    ) -> Result<impl Stream<Item = Received>, Error<S::Error>> {
        // NB: here, we initialise a *fresh* Signal websocket, which means any other use of the previous one will go into nirvana
        let identified_websocket = self.identified_websocket(true).await?;

        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            identified_websocket.clone(),
            None,
        );

        let store_inner = self.store.clone();
        let registration_data_inner = self.registration_data().clone();

        // We make a task to update the account attributes and refresh pre keys as needed that will
        // only yield a value if one of the two operations fail (stop signal).
        //
        // This is necessary because in this context, we can't do the classic tokio::spawn with a
        // oneshot::channel() or CancellationToken because of !Send constraints in the Store.
        let refresh_registration_task = async move {
            if let Err(error) =
                set_account_attributes(&mut account_manager, &store_inner, &registration_data_inner)
                    .await
            {
                error!(%error, "failed to set account attributes, this is problematic and should never happen!");
            }

            if let Err(error) = register_pre_keys(&store_inner, &mut account_manager).await {
                error!(%error, "failed to register pre-keys, this is problematic and should never happen!");
            }

            // Never return, which keeps the messages stream alive.
            future::pending::<()>().await
        };

        let init = StreamState::new(self.clone(), identified_websocket).await?;

        debug!("starting to consume incoming message stream");

        let incoming_messages_stream = futures::stream::unfold(init, |mut state| {
            async move {
                loop {
                    match state.encrypted_messages.next().await {
                        Some(Ok(Incoming::Envelope { envelope, ack })) => {
                            let envelope = {
                                // the permit is released at the end of the block (impl Drop)
                                match envelope.parse_destination_service_id() {
                                    None => {
                                        warn!("Message has no destination service ID, dropping.");
                                        ack.ack();
                                        continue;
                                    }
                                    Some(ServiceId::Aci(_)) => {
                                        state
                                            .manager
                                            .new_service_cipher_aci()
                                            .open_envelope(envelope, &mut rand::rng())
                                            .await
                                    }
                                    Some(ServiceId::Pni(pni)) => {
                                        if pni == state.manager.state.data.service_ids.pni()
                                            && envelope.parse_source_service_id().is_none()
                                        {
                                            warn!("Got a sealed sender message to our PNI? Invalid message, ignoring.");
                                            ack.ack();
                                            continue;
                                        }
                                        state
                                            .manager
                                            .new_service_cipher_pni()
                                            .open_envelope(envelope, &mut rng())
                                            .await
                                    }
                                }
                            };
                            match envelope {
                                Ok(Some(mut content)) => {
                                    match is_blocked(&state.manager.store, &content).await {
                                        Ok(true) => {
                                            debug!(sender = %content.metadata.sender.service_id_string(), "dropping message from blocked contact or group");
                                            ack.ack();
                                            continue;
                                        }
                                        Ok(false) => {}
                                        Err(error) => {
                                            warn!(%error, "failed to check blocked state")
                                        }
                                    }

                                    if let ContentBody::DecryptionErrorMessage(e) = &content.body {
                                        error!(
                                            error = ?e,
                                            "got error decrypting a message"
                                        );
                                        ack.ack();
                                        return Some((
                                            Received::DecryptionError(content.metadata.sender),
                                            state,
                                        ));
                                    }

                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::Request(request)),
                                        ..
                                    }) = &content.body
                                    {
                                        use libsignal_service::content::sync_message::request::Type as RequestType;

                                        match request.r#type() {
                                            RequestType::Contacts => {
                                                let contacts = state
                                                    .manager
                                                    .store
                                                    .contacts()
                                                    .await
                                                    .map(|i| {
                                                        i.collect::<Result<Vec<_>, _>>()
                                                            .unwrap_or_default()
                                                    })
                                                    .unwrap_or_default();

                                                let mut message_sender =
                                                    state.message_sender.clone();
                                                let aci =
                                                    state.manager.state.data.service_ids.aci();
                                                tokio::task::spawn_local(async move {
                                                    let result = message_sender
                                                    .send_contact_details(
                                                        &ServiceId::Aci(aci),
                                                        None,
                                                        contacts.into_iter().map(|c| libsignal_service::sender::ContactDetails {
                                                            number: c.phone_number.map(|p| p.to_string()),
                                                            aci: Some(c.uuid.to_string()),
                                                            aci_binary: Some(c.uuid.into_bytes().into()),
                                                            name: Some(c.name),
                                                            // send_contact_details doesn't write avatar data yet.
                                                            avatar: None,
                                                            expire_timer: Some(c.expire_timer),
                                                            expire_timer_version: Some(c.expire_timer_version),
                                                            inbox_position: None,
                                                        }),
                                                        false,
                                                        true,
                                                    )
                                                    .await;

                                                    if let Err(error) = result {
                                                        warn!(%error, "Error sending contact details to other devices");
                                                    }
                                                });
                                            }
                                            RequestType::Keys => {
                                                let mut message_sender =
                                                    state.message_sender.clone();
                                                let account_entropy_pool = match state
                                                    .manager
                                                    .account_entropy_pool()
                                                    .await
                                                {
                                                    Ok(aep) => aep.map(|aep| aep.to_string()),
                                                    Err(error) => {
                                                        warn!(%error, "failed to load account entropy pool");
                                                        None
                                                    }
                                                };
                                                tokio::task::spawn_local(async move {
                                                    let result = message_sender.send_sync_message(SyncMessage {
                                                        content: Some(SyncContent::Keys(libsignal_service::content::sync_message::Keys {
                                                            account_entropy_pool,
                                                            media_root_backup_key: None,
                                                        })),
                                                        ..SyncMessage::with_padding(&mut rand::rng())
                                                    }).await;

                                                    if let Err(error) = result {
                                                        warn!(%error, "Error sending keys to other devices");
                                                    }
                                                });
                                            }
                                            RequestType::Blocked => {
                                                let blocked = match state
                                                    .manager
                                                    .store
                                                    .blocked()
                                                    .await
                                                {
                                                    Ok(blocked) => blocked,
                                                    Err(error) => {
                                                        warn!(%error, "failed to load blocked contacts and groups");
                                                        Vec::new()
                                                    }
                                                };
                                                let mut message_sender =
                                                    state.message_sender.clone();
                                                tokio::task::spawn_local(async move {
                                                    let result = message_sender
                                                        .send_sync_message(SyncMessage {
                                                            content: Some(SyncContent::Blocked(
                                                                blocked_sync_message(&blocked),
                                                            )),
                                                            ..SyncMessage::with_padding(
                                                                &mut rand::rng(),
                                                            )
                                                        })
                                                        .await;

                                                    if let Err(error) = result {
                                                        warn!(%error, "Error sending blocked contacts to other devices");
                                                    }
                                                });
                                            }
                                            t => {
                                                info!(type = ?t, "Got sync request of currently unhandled type")
                                            }
                                        }
                                    }

                                    // sticker pack operations
                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        sticker_pack_operation,
                                        ..
                                    }) = &content.body
                                    {
                                        for operation in sticker_pack_operation {
                                            match operation.r#type() {
                                                sticker_pack_operation::Type::Install => {
                                                    // the primary resends every installed pack on
                                                    // a configuration request
                                                    match state
                                                        .manager
                                                        .store
                                                        .has_sticker_pack(operation.pack_id())
                                                        .await
                                                    {
                                                        Ok(true) => {
                                                            debug!(
                                                                "sticker pack already installed"
                                                            );
                                                            continue;
                                                        }
                                                        Ok(false) => {}
                                                        Err(error) => warn!(
                                                            %error,
                                                            "failed to look up sticker pack, downloading it"
                                                        ),
                                                    }
                                                    let store = state.manager.store.clone();
                                                    let unidentified_websocket = match state
                                                        .manager
                                                        .unidentified_websocket()
                                                        .await
                                                    {
                                                        Ok(ws) => ws,
                                                        Err(error) => {
                                                            warn!(%error, "failed to open unidentified websocket, skipping sticker pack");
                                                            continue;
                                                        }
                                                    };
                                                    let operation = operation.clone();

                                                    // download stickers in the background
                                                    tokio::spawn(async move {
                                                        match download_sticker_pack(
                                                            store,
                                                            unidentified_websocket,
                                                            &operation,
                                                        )
                                                        .await
                                                        {
                                                            Ok(sticker_pack) => {
                                                                debug!(
                                                                "downloaded sticker pack: {} made by {}",
                                                                sticker_pack.manifest.title,
                                                                sticker_pack.manifest.author
                                                            );
                                                            }
                                                            Err(error) => error!(
                                                                %error,
                                                                "failed to download sticker pack"
                                                            ),
                                                        }
                                                    });
                                                }
                                                sticker_pack_operation::Type::Remove => match state
                                                    .manager
                                                    .store
                                                    .remove_sticker_pack(operation.pack_id())
                                                    .await
                                                {
                                                    Ok(was_present) => {
                                                        debug!(was_present, "removed stick pack")
                                                    }
                                                    Err(error) => {
                                                        error!(
                                                            %error,
                                                            "failed to remove sticker pack"
                                                        )
                                                    }
                                                },
                                            }
                                        }
                                    }

                                    // key synchronization sent from the primary device
                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::Keys(keys)),
                                        ..
                                    }) = &content.body
                                    {
                                        debug!("received key sync message");
                                        if state.manager.registration_type()
                                            == RegistrationType::Primary
                                        {
                                            warn!("received a key sync message as a primary device; ignoring")
                                        } else {
                                            match keys
                                                .account_entropy_pool
                                                .as_ref()
                                                .map(|s| AccountEntropyPool::from_str(s))
                                            {
                                                Some(Ok(aep)) => {
                                                    if let Err(error) = state
                                                        .manager
                                                        .store
                                                        .store_account_entropy_pool(Some(&aep))
                                                        .await
                                                    {
                                                        error!(%error, "failed to store account entropy pool");
                                                    }
                                                }
                                                Some(Err(error)) => {
                                                    warn!(%error, "cannot convert account entropy pool from string")
                                                }
                                                None => {}
                                            }
                                        }
                                    }

                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::Configuration(configuration)),
                                        ..
                                    }) = &content.body
                                    {
                                        debug!(
                                            ?configuration,
                                            "received configuration sync message"
                                        );
                                        if state.manager.registration_type()
                                            == RegistrationType::Primary
                                        {
                                            warn!("received a configuration sync message as a primary device; ignoring")
                                        } else if let Err(error) = super::settings::update_settings(
                                            &mut state.manager.store,
                                            &state.manager.state.settings,
                                            |s| s.apply(configuration),
                                        )
                                        .await
                                        {
                                            error!(%error, "failed to store settings");
                                        }
                                    }

                                    // The primary device told us to fetch stuff again from the storage service.
                                    if let ContentBody::SynchronizeMessage(SyncMessage {
                                        content: Some(SyncContent::FetchLatest(fetch_latest)),
                                        ..
                                    }) = &content.body
                                    {
                                        if fetch_latest.r#type()
                                            == sync_message::fetch_latest::Type::StorageManifest
                                        {
                                            let stories = state.manager.settings().stories;
                                            if let Err(error) = sync_from_storage_service(
                                                &mut state.manager.store,
                                                state.manager.state.identified_push_service(),
                                                &mut state.groups_manager,
                                                &state.manager.state.settings,
                                            )
                                            .await
                                            {
                                                warn!(%error, "failed to sync from the storage service");
                                            }

                                            // The stories header is only read on connect; the server kicks the old socket.
                                            if stories != state.manager.settings().stories {
                                                debug!("stories setting changed, reconnecting identified websocket");
                                                if let Err(error) =
                                                    state.reconnect_identified_websocket().await
                                                {
                                                    error!(%error, "failed to reconnect identified websocket");
                                                }
                                            }
                                        }
                                    }

                                    // group update
                                    if let ContentBody::DataMessage(DataMessage {
                                        group_v2:
                                            Some(GroupContextV2 {
                                                master_key: Some(master_key_bytes),
                                                revision: Some(revision),
                                                ..
                                            }),
                                        ..
                                    })
                                    | ContentBody::SynchronizeMessage(SyncMessage {
                                        content:
                                            Some(SyncContent::Sent(sync_message::Sent {
                                                message:
                                                    Some(DataMessage {
                                                        group_v2:
                                                            Some(GroupContextV2 {
                                                                master_key: Some(master_key_bytes),
                                                                revision: Some(revision),
                                                                ..
                                                            }),
                                                        ..
                                                    }),
                                                ..
                                            })),
                                        ..
                                    })
                                    | ContentBody::StoryMessage(StoryMessage {
                                        group:
                                            Some(GroupContextV2 {
                                                master_key: Some(master_key_bytes),
                                                revision: Some(revision),
                                                ..
                                            }),
                                        ..
                                    }) = &content.body
                                    {
                                        // there's two things to implement: the group metadata (fetched from HTTP API)
                                        // and the group changes, which are part of the protobuf messages
                                        // this means we kinda need our own internal representation of groups inside of presage?
                                        if let Ok(Some(group)) = upsert_group(
                                            &state.manager.store,
                                            &mut state.groups_manager,
                                            master_key_bytes,
                                            revision,
                                        )
                                        .await
                                        {
                                            trace!(?group, "upserted group");
                                        }
                                    }

                                    if let Some(data_message) = data_message_mut(&mut content.body)
                                    {
                                        if let Some(pointer) = data_message
                                            .attachments
                                            .iter()
                                            .find(|a| a.content_type() == LONG_TEXT_CONTENT_TYPE)
                                        {
                                            match state.manager.get_attachment(pointer).await {
                                                Ok(bytes) => {
                                                    debug!("downloaded long-text attachment");
                                                    data_message.body = Some(
                                                        String::from_utf8_lossy(&bytes)
                                                            .into_owned(),
                                                    );
                                                }
                                                Err(error) => {
                                                    warn!(%error, "failed to download long-text attachment, keeping truncated body")
                                                }
                                            }
                                        }
                                    }

                                    if let Some(timestamp) = delivery_receipt_timestamp(&content) {
                                        state.queue_delivery_receipt(
                                            content.metadata.sender,
                                            timestamp,
                                        );
                                    }

                                    let saved =
                                        match state.manager.identified_websocket(false).await {
                                            Ok(mut websocket) => {
                                                save_message(
                                                    &mut state.manager.store,
                                                    &mut websocket,
                                                    content.clone(),
                                                    None,
                                                )
                                                .await
                                            }
                                            Err(error) => Err(error),
                                        };
                                    if let Err(error) = saved {
                                        error!(%error, "error saving message to store");
                                    }

                                    ack.ack();
                                    return Some((Received::Content(Box::new(content)), state));
                                }
                                Ok(None) => {
                                    debug!("empty envelope, message will be skipped!")
                                }
                                Err(error) => {
                                    error!(%error, "error opening envelope, message will be skipped!");
                                    if let libsignal_service::prelude::ServiceError::SealedSenderDecryptionError(libsignal_service::cipher::SealedSenderDecryptionError { sender: Some(sender), .. }) = &error {
                                        if let Some(sender) = ServiceId::parse_from_service_id_string(sender.name()) {
                                            ack.ack();
                                            return Some((Received::DecryptionError(sender), state));
                                        }
                                    }
                                }
                            }
                            ack.ack();
                        }
                        Some(Ok(Incoming::QueueEmpty)) => {
                            debug!("got empty queue");
                            state.queue_empty = true;
                            state.flush_delivery_receipts();
                            if matches!(state.manager.account_entropy_pool().await, Ok(None)) {
                                debug!("device does not have the needed keys; requesting from primary device");

                                let mut message_sender = state.message_sender.clone();
                                tokio::task::spawn_local(async move {
                                    let result = message_sender
                                        .send_sync_message(SyncMessage {
                                            content: Some(SyncContent::Request(
                                                sync_message::Request {
                                                    r#type: Some(
                                                        sync_message::request::Type::Keys.into(),
                                                    ),
                                                },
                                            )),
                                            ..SyncMessage::with_padding(&mut rand::rng())
                                        })
                                        .await;

                                    if let Err(error) = result {
                                        warn!(%error, "Error sending blocked contacts to other devices");
                                    }
                                });
                            }
                            return Some((Received::QueueEmpty, state));
                        }
                        Some(Err(error)) => {
                            error!(%error, "unexpected error in message receiving loop")
                        }
                        None => return None,
                    }
                }
            }
        });

        Ok(Box::pin(
            // We use the returning of the async closure in take_until as a stop signal
            // if the future resolves *anything* the stream will end.
            incoming_messages_stream.take_until(refresh_registration_task),
        ))
    }

    /// Uses Signal's SGX contact discovery service to resolve a phone number to its matching account identity
    #[cfg(feature = "cdsi")]
    pub async fn discover_contacts_by_phone_number<P: TryIntoE164>(
        &mut self,
        phone_numbers: impl IntoIterator<Item = P>,
    ) -> Result<Vec<(PhoneNumber, Option<ServiceId>)>, Error<S::Error>> {
        use libsignal_service::websocket::directory::LookupRequest;

        let mut ws = self.identified_websocket(false).await?;

        let lookup_request = LookupRequest {
            new_e164s: phone_numbers
                .into_iter()
                .filter_map(|p| p.try_into_e164().ok())
                .collect(),
            ..Default::default()
        };

        Ok(ws
            .discover_contacts(lookup_request)
            .await?
            .into_iter()
            .map(|(e164, service_id)| {
                use libsignal_service::utils::phonenumber_from_signal;
                (phonenumber_from_signal(&e164), service_id)
            })
            .collect())
    }

    /// Resolves a username (which has a text part and an additional random number) to its account identity
    /// for sending messages.
    pub async fn lookup_username(
        &mut self,
        username: &str,
    ) -> Result<Option<Aci>, Error<S::Error>> {
        let username = Username::new(username)?;
        let mut ws = self.unidentified_websocket().await?;
        let resolved_username = ws.look_up_username(&username).await?;
        Ok(resolved_username)
    }

    /// Sends a messages to the provided [ServiceId].
    /// The timestamp should be set to now and is used by Signal mobile apps
    /// to order messages later, and apply reactions.
    ///
    /// This method will automatically update the [DataMessage::expire_timer] if it is set to
    /// [None] such that the chat will keep the current expire timer. If the expire timer is set,
    /// it will be used as is, and the expire timer version will be incremented. It will also
    /// potentially attach link previews. The actually sent message is returned.
    pub async fn send_message(
        &mut self,
        recipient: impl Into<ServiceId>,
        message: impl Into<ContentBody>,
        timestamp: u64,
    ) -> Result<Content, Error<S::Error>> {
        let mut sender = self.new_message_sender().await?;
        let recipient = recipient.into();

        let online_only = false;
        // TODO: Populate this flag based on the recipient information
        //
        // Issue <https://github.com/whisperfish/presage/issues/252>
        let include_pni_signature = false;
        let thread = Thread::Contact(recipient);
        let mut content_body: ContentBody = message.into();

        self.restore_thread_timer(&thread, &mut content_body)
            .await?;
        self.fetch_link_previews(&mut content_body).await;

        let sender_certificate = self.sender_certificate().await?;
        let unidentified_access = self
            .unidentified_access(&recipient, &sender_certificate)
            .await?;

        // we need to put our profile key in DataMessage
        if let ContentBody::DataMessage(message) = &mut content_body {
            message
                .profile_key
                .get_or_insert(self.state.data.profile_key().get_bytes().to_vec());
            message.required_protocol_version = Some(0);
        }

        let full_body = self
            .attach_long_text(&mut sender, &mut content_body)
            .await?;
        ensure_data_message_timestamp(&mut content_body, timestamp);

        sender
            .send_message(
                &recipient,
                unidentified_access.as_ref(),
                content_body.clone(),
                timestamp,
                include_pni_signature,
                online_only,
            )
            .await?;

        // save the message
        if let (Some(body), Some(data_message)) = (full_body, data_message_mut(&mut content_body)) {
            data_message.body = Some(body);
        }

        let content = Content {
            metadata: Metadata {
                sender: self.state.data.service_ids.aci().into(),
                sender_device: self.state.device_id(),
                destination: recipient,
                server_guid: None,
                client_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                // Note: Currently no way to get the timestamp the server received the message; just use our timestamp as a fallback.
                server_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: content_body,
        };

        let mut identified_websocket = self.identified_websocket(false).await?;
        save_message(
            &mut self.store,
            &mut identified_websocket,
            content.clone(),
            Some(thread),
        )
        .await?;

        Ok(content)
    }

    /// Fetches a preview (title, description, image) for the first link in `body`, and
    /// uploads its image as an attachment, ready to be set as the `preview` of the
    /// `DataMessage` sending `body`.
    ///
    /// Returns `None` if `body` has no link to preview.
    ///
    /// This fetches the linked page, which reveals the user's IP address to its server.
    pub async fn link_preview(
        &self,
        body: &str,
    ) -> Result<Option<libsignal_service::proto::Preview>, Error<S::Error>> {
        let client = match self.state.link_preview_client.get() {
            Some(client) => client,
            None => {
                let client = previews::client_builder()
                    .build()
                    .map_err(previews::Error::from)?;
                self.state.link_preview_client.get_or_init(|| client)
            }
        };
        let Some(content) = previews::generate_preview_from_message(body, client).await? else {
            return Ok(None);
        };

        // the preview is still useful without its image
        let image = match previews::build_preview_image(&content) {
            Some((spec, bytes)) => match self.upload_attachment(spec, bytes).await {
                Ok(Ok(pointer)) => Some(pointer),
                Ok(Err(error)) => {
                    warn!(%error, "failed to upload link preview image");
                    None
                }
                Err(error) => {
                    warn!(%error, "failed to upload link preview image");
                    None
                }
            },
            None => None,
        };

        Ok(Some(libsignal_service::proto::Preview {
            url: content.url,
            title: content.title,
            image,
            description: content.description,
            date: content.date,
        }))
    }

    /// Sets a preview of the first link of a data message that has no preview yet.
    async fn fetch_link_previews(&self, content_body: &mut ContentBody) {
        if !self.settings().link_previews {
            return;
        }
        let ContentBody::DataMessage(message) = content_body else {
            return;
        };
        if !message.preview.is_empty() {
            return;
        }
        let Some(body) = message.body.as_deref() else {
            return;
        };
        match self.link_preview(body).await {
            Ok(preview) => message.preview.extend(preview),
            Err(error) => warn!(%error, "failed to build link preview, sending without"),
        }
    }

    /// Uploads one attachment prior to linking them in a message.
    pub async fn upload_attachment(
        &self,
        spec: AttachmentSpec,
        contents: Vec<u8>,
    ) -> Result<Result<AttachmentPointer, AttachmentUploadError>, Error<S::Error>> {
        Ok(self
            .new_message_sender()
            .await?
            .upload_attachment(spec, contents, &mut rng())
            .await)
    }

    /// Uploads attachments prior to linking them in a message.
    pub async fn upload_attachments(
        &self,
        attachments: Vec<(AttachmentSpec, Vec<u8>)>,
    ) -> Result<Vec<Result<AttachmentPointer, AttachmentUploadError>>, Error<S::Error>> {
        if attachments.is_empty() {
            return Ok(Vec::new());
        }
        let sender = self.new_message_sender().await?;
        let upload = future::join_all(attachments.into_iter().map(move |(spec, contents)| {
            let mut sender = sender.clone();
            async move { sender.upload_attachment(spec, contents, &mut rng()).await }
        }));
        Ok(upload.await)
    }

    /// Members without a known profile key are invited. Returns the master key and the
    /// timestamp of the message telling the members.
    pub async fn create_group(
        &mut self,
        title: &str,
        members: &[Aci],
    ) -> Result<([u8; 32], u64), Error<S::Error>> {
        use libsignal_service::groups_v2::{
            AccessControl, AccessRequired, GroupMemberCandidate, GroupOperations,
        };
        use libsignal_service::zkgroup::groups::{GroupMasterKey, GroupSecretParams};

        let master_key: [u8; 32] = rand::random();
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(master_key),
        ));
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let server_public_params = groups_manager.server_public_params().clone();
        let own = self.state.data.service_ids.aci();
        let own_credential = self
            .profile_key_credential(own, self.state.data.profile_key(), &server_public_params)
            .await?;
        let mut candidates = Vec::new();
        for member in members.iter().filter(|m| **m != own) {
            let credential = match self.store.profile_key(&(*member).into()).await? {
                Some(key) => self
                    .profile_key_credential(*member, key, &server_public_params)
                    .await
                    .inspect_err(|error| warn!(%error, "no profile key credential; inviting"))
                    .ok(),
                None => None,
            };
            candidates.push(GroupMemberCandidate {
                service_id: (*member).into(),
                credential,
            });
        }
        // Signal's defaults for new groups.
        let access = AccessControl {
            attributes: AccessRequired::Member,
            members: AccessRequired::Member,
            add_from_invite_link: AccessRequired::Unsatisfiable,
            member_label: AccessRequired::Member,
        };
        let group = operations
            .encrypt_group_with_credentials(
                title,
                None,
                None,
                Some(&access),
                &own_credential,
                &candidates,
                &server_public_params,
                String::new(),
                &mut rng(),
            )
            .map_err(|e| Error::ServiceError(e.into()))?;
        groups_manager
            .create_group(&mut rng(), &master_key, group)
            .await?;
        upsert_group(&self.store, &mut groups_manager, &master_key, &0).await?;
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(0),
                ..Default::default()
            }),
            ..Default::default()
        };
        let recipients: Vec<ServiceId> = members
            .iter()
            .copied()
            .filter(|m| *m != own)
            .map(ServiceId::Aci)
            .collect();
        let timestamp = Self::now();
        self.send_to_members(&master_key, &recipients, message, timestamp)
            .await?;
        Ok((master_key, timestamp))
    }

    /// Returns the timestamp of the message telling the members. Retried on a 409 conflict,
    /// as Signal's apps do.
    pub async fn change_group(
        &mut self,
        master_key: &[u8; 32],
        change: GroupEdit,
    ) -> Result<u64, Error<S::Error>> {
        use libsignal_service::groups_v2::GroupOperations;
        use libsignal_service::zkgroup::groups::{GroupMasterKey, GroupSecretParams};
        const ATTEMPTS: usize = 3;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(*master_key),
        ));
        let own = self.state.data.service_ids.aci();
        let pni = self.state.data.service_ids.pni();
        let leaving = matches!(change, GroupEdit::Leave | GroupEdit::DeclineInvitation);
        // Uploaded once, whatever the attempts below.
        let avatar_key = match &change {
            GroupEdit::Avatar(avatar) if avatar.is_empty() => Some(String::new()),
            GroupEdit::Avatar(avatar) => Some(
                groups_manager
                    .upload_avatar(&mut rng(), master_key, avatar)
                    .await?,
            ),
            _ => None,
        };
        let mut attempt = 0;
        let (group, revision, mut told, signed) = loop {
            attempt += 1;
            // The change must build on the latest revision.
            let Some(group) =
                upsert_group(&self.store, &mut groups_manager, master_key, &u32::MAX).await?
            else {
                return Err(Error::UnknownGroup);
            };
            let (actions, told) = self
                .group_change_actions(
                    &groups_manager,
                    &operations,
                    &group,
                    change.clone(),
                    avatar_key.clone(),
                )
                .await?;
            let revision = actions.version;
            match groups_manager
                .modify_group(&mut rng(), master_key, actions)
                .await
            {
                Ok(signed) => break (group, revision, told, signed),
                Err(error) if is_conflict(&error) && attempt < ATTEMPTS => {
                    debug!(
                        attempt,
                        "the group changed meanwhile; building the change again"
                    );
                }
                Err(error) => return Err(error.into()),
            }
        };
        // After leaving, the server no longer shows us the group: update our copy here.
        if leaving {
            let mut left = group;
            left.members.retain(|m| m.aci != own);
            left.pending_members
                .retain(|m| m.uuid != Uuid::from(own) && m.uuid != Uuid::from(pni));
            left.revision = revision;
            self.store.save_group(*master_key, left).await?;
        } else {
            upsert_group(&self.store, &mut groups_manager, master_key, &revision).await?;
        }
        if let (GroupEdit::Avatar(avatar), Some(path)) = (&change, &avatar_key) {
            if !path.is_empty() {
                self.store
                    .save_group_avatar(*master_key, path, avatar)
                    .await?;
            }
        }
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(revision),
                group_change: Some(libsignal_service::prelude::ProtobufMessage::encode_to_vec(
                    &signed,
                )),
            }),
            ..Default::default()
        };
        told.retain(|member| *member != ServiceId::Aci(own));
        told.sort();
        told.dedup();
        let timestamp = Self::now();
        self.send_to_members(master_key, &told, message, timestamp)
            .await?;
        Ok(timestamp)
    }

    /// The actions, and who is told: members and invitees before the change, plus those added.
    async fn group_change_actions(
        &self,
        groups_manager: &GroupsManager<InMemoryCredentialsCache>,
        operations: &libsignal_service::groups_v2::GroupOperations,
        group: &Group,
        change: GroupEdit,
        avatar_key: Option<String>,
    ) -> Result<
        (
            libsignal_service::proto::group_change::Actions,
            Vec<ServiceId>,
        ),
        Error<S::Error>,
    > {
        use libsignal_service::groups_v2::{GroupInviteLink, Role};
        use libsignal_service::proto::group_change::Actions;
        let decoding =
            |e| Error::ServiceError(libsignal_service::push_service::ServiceError::from(e));
        let own = self.state.data.service_ids.aci();
        let pni = self.state.data.service_ids.pni();
        let invited_as = invited_as(group, own, pni);
        let mut actions = Actions {
            version: group.revision + 1,
            ..Default::default()
        };
        let mut told = told_of_changes(group, own, pni);
        match change {
            GroupEdit::Title(title) => {
                actions.modify_title =
                    Some(operations.build_modify_title_action(&title, &mut rng()));
            }
            GroupEdit::Description(description) => {
                actions.modify_description =
                    Some(operations.build_modify_description_action(&description, &mut rng()));
            }
            GroupEdit::Avatar(_) => {
                actions.modify_avatar =
                    Some(operations.build_modify_avatar_action(avatar_key.unwrap_or_default()));
            }
            GroupEdit::Timer(seconds) => {
                actions.modify_disappearing_message_timer = Some(
                    operations.build_modify_disappearing_messages_timer_action(seconds, &mut rng()),
                );
            }
            GroupEdit::AddMembers(members) => {
                let server_public_params = groups_manager.server_public_params().clone();
                for member in members {
                    // Only an ACI with a profile key we have can be added outright.
                    let credential = match member {
                        ServiceId::Aci(aci) => match self.store.profile_key(&member).await? {
                            Some(key) => self
                                .profile_key_credential(aci, key, &server_public_params)
                                .await
                                .ok(),
                            None => None,
                        },
                        ServiceId::Pni(_) => None,
                    };
                    match credential {
                        Some(credential) => actions.add_members.push(
                            operations.build_add_member_action_with_credential(
                                &credential,
                                Role::Default,
                                &server_public_params,
                            ),
                        ),
                        None => actions.add_members_pending_profile_key.push(
                            operations
                                .build_add_pending_member_action(member, own, Role::Default)
                                .map_err(decoding)?,
                        ),
                    }
                    told.push(member);
                }
            }
            GroupEdit::RemoveMember(member) => {
                actions.delete_members.push(
                    operations
                        .build_remove_member_action(member)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::SetAdmin(member, admin) => {
                let role = if admin {
                    Role::Administrator
                } else {
                    Role::Default
                };
                actions.modify_member_roles.push(
                    operations
                        .build_modify_member_role_action(member, role)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::Leave => {
                actions.delete_members.push(
                    operations
                        .build_remove_member_action(own)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::AcceptInvitation => {
                use libsignal_service::proto::group_change::actions::{
                    PromoteMemberPendingPniAciProfileKeyAction,
                    PromoteMemberPendingProfileKeyAction,
                };
                let invited_as = invited_as.ok_or(Error::NotInvited)?;
                // The server takes who we are and our profile key from the presentation.
                let server_public_params = groups_manager.server_public_params().clone();
                let credential = self
                    .profile_key_credential(own, self.state.data.profile_key, &server_public_params)
                    .await?;
                let presentation =
                    operations.create_member_presentation(&server_public_params, &credential);
                match invited_as {
                    ServiceId::Aci(_) => actions.promote_members_pending_profile_key.push(
                        PromoteMemberPendingProfileKeyAction {
                            presentation,
                            ..Default::default()
                        },
                    ),
                    // Invited by phone number: joining tells them our ACI too.
                    ServiceId::Pni(_) => actions.promote_members_pending_pni_aci_profile_key.push(
                        PromoteMemberPendingPniAciProfileKeyAction {
                            presentation,
                            ..Default::default()
                        },
                    ),
                }
            }
            GroupEdit::DeclineInvitation => {
                let invited_as = invited_as.ok_or(Error::NotInvited)?;
                actions.delete_members_pending_profile_key.push(
                    operations
                        .build_remove_pending_member_action(invited_as)
                        .map_err(decoding)?,
                );
            }
            GroupEdit::InviteLinkAccess(access) => {
                actions.modify_add_from_invite_link_access =
                    Some(operations.build_modify_invite_link_access_action(access));
                if access != AccessRequired::Unsatisfiable && group.invite_link_password.is_empty()
                {
                    actions.modify_invite_link_password =
                        Some(operations.build_modify_invite_link_password_action(
                            GroupInviteLink::new_password(&mut rng()),
                        ));
                }
            }
            GroupEdit::ResetInviteLink => {
                actions.modify_invite_link_password =
                    Some(operations.build_modify_invite_link_password_action(
                        GroupInviteLink::new_password(&mut rng()),
                    ));
            }
            GroupEdit::ApproveRequest(aci) => {
                actions.promote_members_pending_admin_approval.push(
                    operations
                        .build_promote_requesting_member_action(aci, Role::Default)
                        .map_err(decoding)?,
                );
                told.push(ServiceId::Aci(aci));
            }
            GroupEdit::DenyRequest(aci) => {
                actions.delete_members_pending_admin_approval.push(
                    operations
                        .build_remove_requesting_member_action(aci)
                        .map_err(decoding)?,
                );
            }
        }
        Ok((actions, told))
    }

    /// What a group shows to whoever has its invite link, and whether we asked to join
    /// already.
    pub async fn group_join_info(
        &mut self,
        link: &GroupInviteLink,
    ) -> Result<GroupJoinInfo, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        Ok(groups_manager.group_join_info(&mut rng(), link).await?)
    }

    /// Joins a group through its invite link, or asks to where administrators approve
    /// members. Retried on a 409 conflict, as Signal's apps do.
    pub async fn join_group(
        &mut self,
        link: &GroupInviteLink,
    ) -> Result<GroupJoin, Error<S::Error>> {
        use libsignal_service::groups_v2::GroupOperations;
        use libsignal_service::proto::group_change::Actions;
        const ATTEMPTS: usize = 3;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let server_public_params = groups_manager.server_public_params().clone();
        let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
            GroupMasterKey::new(link.master_key),
        ));
        let own = self.state.data.service_ids.aci();
        let credential = self
            .profile_key_credential(own, self.state.data.profile_key, &server_public_params)
            .await?;
        let mut attempt = 0;
        let (info, change) = loop {
            attempt += 1;
            let info = groups_manager.group_join_info(&mut rng(), link).await?;
            if info.pending_admin_approval {
                break (info, None);
            }
            let mut actions = Actions {
                version: info.version + 1,
                ..Default::default()
            };
            let member = match info.add_from_invite_link {
                AccessRequired::Any => {
                    actions.add_members.push(
                        operations
                            .build_join_from_invite_link_action(&credential, &server_public_params),
                    );
                    true
                }
                AccessRequired::Administrator => {
                    actions.add_members_pending_admin_approval.push(
                        operations.build_request_to_join_action(&credential, &server_public_params),
                    );
                    false
                }
                _ => return Err(Error::InviteLinkClosed),
            };
            let revision = actions.version;
            match groups_manager
                .modify_group_from_invite_link(&mut rng(), link, actions)
                .await
            {
                Ok(signed) => break (info, Some((signed, revision, member))),
                Err(error) if is_conflict(&error) && attempt < ATTEMPTS => {
                    debug!(attempt, "the group changed meanwhile; joining again");
                }
                Err(error) => return Err(error.into()),
            }
        };
        let Some((signed, revision, true)) = change else {
            // Not a member: the server shows us nothing more until we are let in. The members of
            // a group we were in stay as we have them, to tell them we asked.
            let known = self.store.group(link.master_key).await?;
            let (members, pending_members) = known
                .map(|known| (known.members, known.pending_members))
                .unwrap_or_default();
            let group = Group {
                title: info.title,
                avatar: info.avatar.clone(),
                disappearing_messages_timer: None,
                access_control: Some(crate::model::groups::AccessControl {
                    attributes: AccessRequired::Member,
                    members: AccessRequired::Member,
                    add_from_invite_link: info.add_from_invite_link,
                    member_label: AccessRequired::Member,
                }),
                revision: info.version,
                members,
                pending_members,
                requesting_members: vec![crate::model::groups::RequestingMember {
                    aci: own,
                    profile_key: self.state.data.profile_key,
                    timestamp: Self::now(),
                }],
                invite_link_password: link.password.clone(),
                description: info.description_text,
            };
            let mut group = group;
            let avatar = if info.avatar.is_empty() {
                None
            } else {
                match groups_manager
                    .retrieve_avatar(&info.avatar, operations.group_secret_params)
                    .await
                {
                    Ok(Some(avatar)) => Some(avatar),
                    // Not cached: leave the path out, so the next fetch of the group gets it.
                    Ok(None) => {
                        group.avatar = String::new();
                        None
                    }
                    Err(error) => {
                        warn!(%error, "failed to fetch the group's avatar");
                        group.avatar = String::new();
                        None
                    }
                }
            };
            let told = told_of_changes(&group, own, self.state.data.service_ids.pni());
            self.store.save_group(link.master_key, group).await?;
            // After the group: its picture refers to it.
            if let Some(avatar) = avatar {
                self.store
                    .save_group_avatar(link.master_key, &info.avatar, &avatar)
                    .await?;
            }
            if let Some((signed, revision, _)) = change {
                self.tell_of_change(&link.master_key, &told, revision, &signed)
                    .await?;
            }
            return Ok(GroupJoin::Requested);
        };
        let Some(group) = upsert_group(
            &self.store,
            &mut groups_manager,
            &link.master_key,
            &u32::MAX,
        )
        .await?
        else {
            return Err(Error::UnknownGroup);
        };
        let told: Vec<ServiceId> = group
            .members
            .iter()
            .map(|m| ServiceId::Aci(m.aci))
            .filter(|m| *m != ServiceId::Aci(own))
            .collect();
        let timestamp = self
            .tell_of_change(&link.master_key, &told, revision, &signed)
            .await?;
        Ok(GroupJoin::Joined { timestamp })
    }

    /// Sends a signed change of a group to `told`; returns the message's timestamp.
    async fn tell_of_change(
        &mut self,
        master_key: &[u8; 32],
        told: &[ServiceId],
        revision: u32,
        signed: &libsignal_service::proto::GroupChange,
    ) -> Result<u64, Error<S::Error>> {
        let message = DataMessage {
            group_v2: Some(GroupContextV2 {
                master_key: Some(master_key.to_vec()),
                revision: Some(revision),
                group_change: Some(libsignal_service::prelude::ProtobufMessage::encode_to_vec(
                    signed,
                )),
            }),
            ..Default::default()
        };
        let timestamp = Self::now();
        self.send_to_members(master_key, told, message, timestamp)
            .await?;
        Ok(timestamp)
    }

    /// Withdraws the request made with [`Self::join_group`].
    pub async fn cancel_join_request(
        &mut self,
        master_key: &[u8; 32],
    ) -> Result<(), Error<S::Error>> {
        use libsignal_service::groups_v2::GroupOperations;
        use libsignal_service::proto::group_change::Actions;

        let Some(group) = self.store.group(*master_key).await? else {
            return Err(Error::UnknownGroup);
        };
        let link = GroupInviteLink {
            master_key: *master_key,
            password: group.invite_link_password,
        };
        let own = self.state.data.service_ids.aci();
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let info = groups_manager.group_join_info(&mut rng(), &link).await?;
        let mut cancelled = None;
        if info.pending_admin_approval {
            let operations = GroupOperations::new(GroupSecretParams::derive_from_master_key(
                GroupMasterKey::new(*master_key),
            ));
            let mut actions = Actions {
                version: info.version + 1,
                ..Default::default()
            };
            actions.delete_members_pending_admin_approval.push(
                operations
                    .build_remove_requesting_member_action(own)
                    .map_err(|e| Error::ServiceError(e.into()))?,
            );
            let revision = actions.version;
            let signed = groups_manager
                .modify_group_from_invite_link(&mut rng(), &link, actions)
                .await?;
            cancelled = Some((signed, revision));
        }
        // Read again: receiving may have replaced the group meanwhile.
        let Some(mut group) = self.store.group(*master_key).await? else {
            return Err(Error::UnknownGroup);
        };
        group.requesting_members.retain(|m| m.aci != own);
        let told = told_of_changes(&group, own, self.state.data.service_ids.pni());
        self.store.save_group(*master_key, group).await?;
        if let Some((signed, revision)) = cancelled {
            self.tell_of_change(master_key, &told, revision, &signed)
                .await?;
        }
        Ok(())
    }

    /// Fetches the group from the server whatever revision is stored, and stores it; an
    /// error (403) if we are not in it.
    pub async fn fetch_group(&mut self, master_key: &[u8; 32]) -> Result<Group, Error<S::Error>> {
        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        fetch_group(&self.store, &mut groups_manager, *master_key).await?;
        self.store
            .group(*master_key)
            .await?
            .ok_or(Error::UnknownGroup)
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("after 1970")
            .as_millis() as u64
    }

    async fn profile_key_credential(
        &self,
        aci: Aci,
        profile_key: ProfileKey,
        server_public_params: &libsignal_service::zkgroup::ServerPublicParams,
    ) -> Result<libsignal_service::zkgroup::profiles::ExpiringProfileKeyCredential, Error<S::Error>>
    {
        let mut websocket = self.identified_websocket(false).await?;
        Ok(websocket
            .retrieve_expiring_profile_key_credential(
                &mut rng(),
                aci,
                profile_key,
                server_public_params,
            )
            .await?)
    }

    /// For group changes, whose audience isn't the group as it is now. Failures are only
    /// logged: the change is already made.
    async fn send_to_members(
        &mut self,
        master_key: &[u8; 32],
        members: &[ServiceId],
        message: DataMessage,
        timestamp: u64,
    ) -> Result<(), Error<S::Error>> {
        let mut content_body: ContentBody = message.into();
        ensure_data_message_timestamp(&mut content_body, timestamp);
        let mut sender = self.new_message_sender().await?;
        let sender_certificate = self.sender_certificate().await?;
        let mut recipients = Vec::new();
        for member in members {
            let unidentified_access =
                self.store
                    .profile_key(member)
                    .await?
                    .map(|profile_key| UnidentifiedAccess {
                        key: profile_key.derive_access_key().to_vec(),
                        certificate: sender_certificate.clone(),
                    });
            recipients.push((*member, unidentified_access, false));
        }
        let results = sender
            .send_message_to_group(recipients, content_body.clone(), timestamp, false)
            .await;
        for result in results {
            match result {
                Ok(_) | Err(MessageSenderError::NotFound { .. }) => {}
                Err(error) => warn!(%error, "failed to tell a member of a group change"),
            }
        }
        let own = self.state.data.service_ids.aci();
        let at = chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap();
        let content = Content {
            metadata: Metadata {
                sender: own.into(),
                destination: own.into(),
                sender_device: self.state.device_id(),
                server_guid: None,
                client_timestamp: at,
                server_timestamp: at,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: content_body,
        };
        self.store
            .save_message(&Thread::Group(*master_key), content)
            .await?;
        Ok(())
    }

    /// Sends one message in a group (v2). The `master_key_bytes` is required to have 32 elements.
    ///
    /// This method will automatically update the [DataMessage::expire_timer] if it is set to
    /// [None] such that the chat will keep the current expire timer, as well as potentially attach
    /// link previews. The actually sent message is returned.
    pub async fn send_message_to_group(
        &mut self,
        master_key_bytes: &[u8],
        message: impl Into<ContentBody>,
        timestamp: u64,
    ) -> Result<Content, Error<S::Error>> {
        let mut content_body = message.into();
        let master_key_bytes = master_key_bytes
            .try_into()
            .expect("Master key bytes to be of size 32.");
        let thread = Thread::Group(master_key_bytes);

        self.restore_thread_timer(&thread, &mut content_body)
            .await?;
        self.fetch_link_previews(&mut content_body).await;
        ensure_data_message_timestamp(&mut content_body, timestamp);

        let mut sender = self.new_message_sender().await?;
        let full_body = self
            .attach_long_text(&mut sender, &mut content_body)
            .await?;

        let mut groups_manager = Box::pin(self.groups_manager()).await?;
        let Some(group) =
            upsert_group(&self.store, &mut groups_manager, &master_key_bytes, &0).await?
        else {
            return Err(Error::UnknownGroup);
        };

        if let ContentBody::DataMessage(message) = &mut content_body {
            message.group_v2 = Some(GroupContextV2 {
                master_key: Some(master_key_bytes.to_vec()),
                revision: Some(group.revision),
                group_change: None,
            });
        }

        let sender_certificate = self.sender_certificate().await?;
        let mut recipients = Vec::new();
        for member in group
            .members
            .into_iter()
            .filter(|m| m.aci != self.state.data.service_ids.aci())
        {
            let unidentified_access = self
                .unidentified_access(&member.aci.into(), &sender_certificate)
                .await?;
            let include_pni_signature = false;
            recipients.push((
                member.aci.into(),
                unidentified_access,
                include_pni_signature,
            ));
        }

        let online_only = false;
        let results = sender
            .send_message_to_group(recipients, content_body.clone(), timestamp, online_only)
            .await;

        // TODO: Handle the NotFound error in the future by removing all sessions to this UUID and marking it as unregistered, not sending any messages to this contact anymore.
        results
            .into_iter()
            .find(|res| match res {
                Ok(_) => false,
                // Ignore any NotFound errors, those mean that e.g. some contact in a group deleted his account.
                Err(MessageSenderError::NotFound { service_id }) => {
                    debug!(service_id = %service_id.service_id_string(), "recipient not found, skipping sent message result");
                    false
                }
                // return first error if any
                Err(_) => true,
            })
            .transpose()?;

        if let (Some(body), Some(data_message)) = (full_body, data_message_mut(&mut content_body)) {
            data_message.body = Some(body);
        }

        let content = Content {
            metadata: Metadata {
                sender: self.state.data.service_ids.aci().into(),
                destination: self.state.data.service_ids.aci().into(),
                sender_device: self.state.device_id(),
                server_guid: None,
                client_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                // Note: Currently no way to get the timestamp the server received the message; just use our timestamp as a fallback.
                server_timestamp: chrono::Utc.timestamp_millis_opt(timestamp as i64).unwrap(),
                needs_receipt: false, // TODO: this is just wrong
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: content_body,
        };

        let mut identified_websocket = self.identified_websocket(false).await?;
        save_message(
            &mut self.store,
            &mut identified_websocket,
            content.clone(),
            Some(thread),
        )
        .await?;

        Ok(content)
    }

    async fn attach_long_text(
        &self,
        sender: &mut MessageSender<S::AciStore>,
        content_body: &mut ContentBody,
    ) -> Result<Option<String>, Error<S::Error>> {
        let data_message = match content_body {
            ContentBody::DataMessage(m) => m,
            ContentBody::EditMessage(EditMessage {
                data_message: Some(m),
                ..
            }) => {
                // NB: An edit carries only its own long-text attachment
                strip_long_text_attachments(m);
                m
            }
            _ => return Ok(None),
        };

        let Some(body) = data_message.body.clone() else {
            return Ok(None);
        };

        if body.len() <= MAX_INLINE_BODY_SIZE_BYTES {
            return Ok(None);
        }

        let split = body.floor_char_boundary(MAX_INLINE_BODY_SIZE_BYTES);
        data_message.body = Some(body[..split].to_owned());

        let attachment = sender
            .upload_attachment(
                AttachmentSpec {
                    content_type: LONG_TEXT_CONTENT_TYPE.to_owned(),
                    length: body.len(),
                    file_name: None,
                    preview: None,
                    voice_note: None,
                    borderless: None,
                    width: None,
                    height: None,
                    caption: None,
                    blur_hash: None,
                },
                body.as_bytes().to_vec(),
                &mut rng(),
            )
            .await?;

        strip_long_text_attachments(data_message);
        data_message.attachments.insert(0, attachment);
        debug!("uploaded long body as long-text attachment");

        Ok(Some(body))
    }

    async fn restore_thread_timer(
        &mut self,
        thread: &Thread,
        content_body: &mut ContentBody,
    ) -> Result<(), S::Error> {
        if let ContentBody::DataMessage(DataMessage {
            expire_timer: ref mut timer,
            expire_timer_version: ref mut version,
            ..
        }) = content_body
        {
            let store_expire_timer = self.store.expire_timer(thread).await?;
            if timer.is_none() {
                *timer = store_expire_timer.and_then(|(t, _)| if t == 0 { None } else { Some(t) });
                *version = Some(store_expire_timer.map(|(_, v)| v).unwrap_or_default());
            } else {
                *version = Some(store_expire_timer.map(|(_, v)| v).unwrap_or_default() + 1);
            }
        }
        Ok(())
    }

    /// Clears all sessions established with [recipient](ServiceId).
    pub async fn clear_sessions(&self, recipient: &ServiceId) -> Result<(), Error<S::Error>> {
        use libsignal_service::session_store::SessionStoreExt;
        self.store
            .aci_protocol_store()
            .delete_all_sessions(recipient)
            .await?;
        self.store
            .pni_protocol_store()
            .delete_all_sessions(recipient)
            .await?;
        Ok(())
    }

    /// Downloads and decrypts a single attachment.
    pub async fn get_attachment(
        &self,
        attachment_pointer: &AttachmentPointer,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let expected_digest = attachment_pointer
            .digest
            .as_ref()
            .ok_or_else(|| Error::UnexpectedAttachmentChecksum)?;

        let mut service = self.identified_push_service();
        let mut attachment_stream = service.get_attachment(attachment_pointer).await?;

        let plaintext_len = attachment_pointer.size.and_then(|len| len.try_into().ok());

        // We need the whole file for the crypto to check out
        let mut ciphertext = Vec::with_capacity(plaintext_len.unwrap_or(0));
        let size_bytes = attachment_stream
            .stream
            .read_to_end(&mut ciphertext)
            .await?;
        trace!(size_bytes, "downloaded encrypted attachment");

        let digest = sha2::Sha256::digest(&ciphertext);
        if &digest[..] != expected_digest {
            return Err(Error::UnexpectedAttachmentChecksum);
        }

        let key: [u8; 64] = attachment_pointer.key().try_into()?;

        // Offload decryption of large attachments to another thread.
        // Chose arbitrary threshold here.
        const DECRYPT_IN_THREAD_THRESHOLD: usize = 100 * 1024;
        if ciphertext.len() > DECRYPT_IN_THREAD_THRESHOLD {
            ciphertext = tokio::task::spawn_blocking(move || {
                decrypt_in_place(key, &mut ciphertext).map(|_| ciphertext)
            })
            .await
            .expect("decryption in another thread")?;
        } else {
            decrypt_in_place(key, &mut ciphertext)?;
        };

        if let Some(len) = plaintext_len {
            if len < ciphertext.len() {
                // remove padding
                ciphertext.truncate(len);
            }
        }

        Ok(ciphertext)
    }

    /// Gets the metadata of a sticker
    pub async fn sticker_metadata(
        &mut self,
        pack_id: &[u8],
        sticker_id: u32,
    ) -> Result<Option<Sticker>, Error<S::Error>> {
        Ok(self.store.sticker_pack(pack_id).await?.and_then(|pack| {
            pack.manifest
                .stickers
                .iter()
                .find(|&x| x.id == sticker_id)
                .cloned()
        }))
    }

    /// Downloads and decrypts one sticker of a pack, without installing the pack.
    ///
    /// A sticker message's attachment expires on the attachment CDN; the pack's copy doesn't.
    pub async fn download_sticker(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
        sticker_id: u32,
    ) -> Result<Vec<u8>, Error<S::Error>> {
        let mut unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker::<S>(&mut unidentified_websocket, pack_id, pack_key, sticker_id).await
    }

    /// Downloads and decrypts a sticker pack's manifest, without installing the pack.
    ///
    /// The stickers come without their bytes; fetch them with [`Self::download_sticker`].
    pub async fn sticker_pack_manifest(
        &self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<StickerPackManifest, Error<S::Error>> {
        let mut unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker_pack_manifest::<S>(&mut unidentified_websocket, pack_id, pack_key).await
    }

    /// Installs a sticker pack and notifies other registered devices
    pub async fn install_sticker_pack(
        &mut self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<(), Error<S::Error>> {
        let sticker_pack_operation = StickerPackOperation {
            pack_id: Some(pack_id.to_vec()),
            pack_key: Some(pack_key.to_vec()),
            r#type: Some(sticker_pack_operation::Type::Install as i32),
        };

        let unidentified_websocket = self.unidentified_websocket().await?;
        download_sticker_pack(
            self.store.clone(),
            unidentified_websocket,
            &sticker_pack_operation,
        )
        .await?;

        // Sync the change with the other devices
        let sync_message = SyncMessage {
            sticker_pack_operation: vec![sticker_pack_operation],
            ..Default::default()
        };

        let timestamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        self.send_message(self.state.data.service_ids.aci(), sync_message, timestamp)
            .await?;

        Ok(())
    }

    /// Removes an installed sticker pack
    pub async fn remove_sticker_pack(
        &mut self,
        pack_id: &[u8],
        pack_key: &[u8],
    ) -> Result<(), Error<S::Error>> {
        // Sync the change with the other clients
        let sync_message = SyncMessage {
            sticker_pack_operation: vec![StickerPackOperation {
                pack_id: Some(pack_id.to_vec()),
                pack_key: Some(pack_key.to_vec()), // The pack key might not be neccesary in the message
                r#type: Some(sticker_pack_operation::Type::Remove as i32),
            }],
            ..Default::default()
        };

        let timestamp = std::time::SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("Time went backwards")
            .as_millis() as u64;

        self.send_message(self.state.data.service_ids.aci(), sync_message, timestamp)
            .await?;

        self.store.remove_sticker_pack(pack_id).await?;

        Ok(())
    }

    pub async fn send_session_reset(
        &mut self,
        recipient: &ServiceId,
        timestamp: u64,
    ) -> Result<(), Error<S::Error>> {
        trace!(recipient = %recipient.service_id_string(), "resetting session for address");

        let mut store = self.store.aci_protocol_store();

        // Archive all sessions with all receiver devices.
        // Note that the "get_sub_device_sessions" does not include the main device, therefore add it.
        // Note that deleting the session is not equivalent to archiving:
        // If we deleted the session, we would also delete the information on the list of devices the peer has, failing message sending.
        for device in store
            .get_sub_device_sessions(recipient)
            .await?
            .into_iter()
            .chain(vec![*DEFAULT_DEVICE_ID])
        {
            let address = recipient
                .aci()
                .expect("Recipient to be given as ACI")
                .to_protocol_address(device)
                .expect("Could not construct protocol address from recipient");
            if let Some(mut session) = store.load_session(&address).await? {
                session.archive_current_state()?;
                store.store_session(&address, &session).await?;
            }
        }

        // TODO: Signal Android also deletes entries in some sender_key_shared table; we don't have such a table yet.
        // Does not seem necessary though.

        // Send a null message.
        let message = NullMessage::generate(&mut rand::rng());
        self.send_message(*recipient, message, timestamp).await?;

        Ok(())
    }

    /// Stories that haven't expired, oldest first.
    pub async fn stories(&mut self) -> Result<Vec<Story>, Error<S::Error>> {
        self.store
            .delete_stories_before(now_millis() - STORY_LIFESPAN_MILLIS)
            .await?;
        Ok(self.store.stories().await?)
    }

    /// The story from `sender` sent at `timestamp`, unless it has expired.
    pub async fn story(
        &mut self,
        sender: &Aci,
        timestamp: u64,
    ) -> Result<Option<Story>, Error<S::Error>> {
        self.store
            .delete_stories_before(now_millis() - STORY_LIFESPAN_MILLIS)
            .await?;
        Ok(self.store.story(sender, timestamp).await?)
    }

    /// Marks a story as viewed on all our devices, and tells its author if
    /// [story view receipts](Settings::story_view_receipts) are enabled.
    ///
    /// Returns whether the story was stored, unexpired and not viewed before.
    pub async fn mark_story_viewed(
        &mut self,
        sender: Aci,
        timestamp: u64,
    ) -> Result<bool, Error<S::Error>> {
        if self
            .story(&sender, timestamp)
            .await?
            .is_none_or(|story| story.viewed)
        {
            return Ok(false);
        }
        let mut message_sender = self.new_message_sender().await?;
        message_sender
            .send_sync_message(SyncMessage {
                viewed: vec![sync_message::Viewed {
                    sender_aci: Some(sender.service_id_string()),
                    sender_aci_binary: Some(sender.service_id_binary()),
                    timestamp: Some(timestamp),
                }],
                ..SyncMessage::with_padding(&mut rand::rng())
            })
            .await?;
        if self.settings().story_view_receipts() {
            self.send_receipt(
                &mut message_sender,
                sender.into(),
                receipt_message::Type::Viewed,
                vec![timestamp],
            )
            .await?;
        }
        self.store.mark_story_viewed(&sender, timestamp).await?;
        Ok(true)
    }

    /// Records a finished call in the thread with the peer of `event` and tells our other
    /// devices about it, so their call logs agree. Returns the stored content.
    pub async fn send_call_event(
        &mut self,
        event: sync_message::CallEvent,
    ) -> Result<Content, Error<S::Error>> {
        let sync_message = SyncMessage {
            content: Some(SyncContent::CallEvent(event.clone())),
            ..SyncMessage::with_padding(&mut rand::rng())
        };
        self.new_message_sender()
            .await?
            .send_sync_message(sync_message.clone())
            .await?;

        let aci = self.state.data.service_ids.aci();
        // Filed under the start of the call.
        let timestamp = event
            .timestamp
            .and_then(|ts| chrono::Utc.timestamp_millis_opt(ts as i64).single())
            .unwrap_or_else(chrono::Utc::now);
        let content = Content {
            metadata: Metadata {
                sender: aci.into(),
                sender_device: self.state.device_id(),
                destination: aci.into(),
                server_guid: None,
                client_timestamp: timestamp,
                server_timestamp: timestamp,
                needs_receipt: false,
                unidentified_sender: false,
                was_plaintext: false,
                pni_verified: None,
            },
            body: ContentBody::SynchronizeMessage(sync_message),
        };

        let mut identified_websocket = self.identified_websocket(false).await?;
        save_message(
            &mut self.store,
            &mut identified_websocket,
            content.clone(),
            None,
        )
        .await?;
        Ok(content)
    }

    /// Fetches short-lived TURN credentials for 1:1 calls.
    pub async fn calling_relays(&self) -> Result<Vec<TurnServer>, Error<S::Error>> {
        Ok(self
            .identified_websocket(false)
            .await?
            .get_calling_relays()
            .await?)
    }

    fn credentials(&self) -> ServiceCredentials {
        self.state.credentials()
    }

    /// Creates a new message sender.
    async fn new_message_sender(&self) -> Result<MessageSender<S::AciStore>, Error<S::Error>> {
        let identified_websocket = self.identified_websocket(false).await?;
        let unidentified_websocket = self.unidentified_websocket().await?;

        let aci_protocol_store = self.store.aci_protocol_store();
        let aci_identity_keypair = aci_protocol_store.get_identity_key_pair().await?;
        let pni_identity_keypair = self
            .store
            .pni_protocol_store()
            .get_identity_key_pair()
            .await?;

        Ok(MessageSender::new(
            identified_websocket,
            unidentified_websocket,
            self.identified_push_service(),
            self.new_service_cipher_aci(),
            aci_protocol_store,
            self.state.data.service_ids.aci,
            self.state.data.service_ids.pni,
            aci_identity_keypair,
            Some(pni_identity_keypair),
            self.state.device_id(),
        ))
    }

    fn new_service_cipher_aci(&self) -> ServiceCipher<S::AciStore> {
        let context = &self.state.service_cipher_context;
        ServiceCipher::new(
            self.store.aci_protocol_store(),
            context.trust_roots.clone(),
            context.aci_address.clone(),
        )
        .with_session_lock(context.session_lock.clone())
    }

    fn new_service_cipher_pni(&self) -> ServiceCipher<S::PniStore> {
        let context = &self.state.service_cipher_context;
        ServiceCipher::new(
            self.store.pni_protocol_store(),
            context.trust_roots.clone(),
            context.pni_address.clone(),
        )
        .with_session_lock(context.session_lock.clone())
    }

    /// Returns the title of a thread (contact or group).
    pub async fn thread_title(&self, thread: &Thread) -> Result<String, Error<S::Error>> {
        match thread {
            Thread::Contact(service_id) => {
                let contact = match self.store.contact_by_id(service_id).await {
                    Ok(contact) => contact,
                    Err(error) => {
                        info!(%error, service_id =% service_id.service_id_string(), "error getting contact by id");
                        None
                    }
                };
                Ok(match contact {
                    Some(contact) => contact.name,
                    None => service_id.service_id_string(),
                })
            }
            Thread::Group(id) => match self.store.group(*id).await? {
                Some(group) => Ok(group.title),
                None => Ok("".to_string()),
            },
        }
    }

    /// Returns how this client was registered, either as a primary or secondary device.
    pub fn registration_type(&self) -> RegistrationType {
        if self.state.data.device_name.is_some() {
            RegistrationType::Secondary
        } else {
            RegistrationType::Primary
        }
    }

    /// As a primary device, link a secondary device.
    pub async fn link_secondary(&mut self, secondary: Url) -> Result<(), Error<S::Error>> {
        // XXX: What happens if secondary device? Possible to use static typing to make this method call impossible in that case?
        if self.registration_type() != RegistrationType::Primary {
            return Err(Error::NotPrimaryDevice);
        }

        let credentials = self.credentials();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.data.profile_key),
        );

        account_manager
            .link_device(
                &mut rand::rng(),
                secondary,
                &self.store.aci_protocol_store(),
                &self.store.pni_protocol_store(),
                ProvisioningSecrets {
                    credentials,
                    account_entropy_pool: self
                        .account_entropy_pool()
                        .await?
                        .expect("Primary device to always have an account entropy pool"),
                    ephemeral_backup_key: None,
                    media_root_backup_key: None,
                    read_receipts: None,
                },
            )
            .await?;
        Ok(())
    }

    /// As a primary device, unlink a secondary device.
    pub async fn unlink_secondary(
        &self,
        device_id: impl TryInto<DeviceId>,
    ) -> Result<(), Error<S::Error>> {
        // secondary devices can only unlink themselves, see `unlink_self`
        if self.registration_type() != RegistrationType::Primary {
            return Err(Error::NotPrimaryDevice);
        }
        self.identified_websocket(false)
            .await?
            .unlink_device(device_id.try_into().map_err(|_| Error::InvalidDeviceId)?)
            .await?;
        Ok(())
    }

    /// As a primary device, list all the devices (including the current device).
    pub async fn devices(&self) -> Result<Vec<DeviceInfo>, Error<S::Error>> {
        let aci_protocol_store = self.store.aci_protocol_store();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.data.profile_key),
        );

        Ok(account_manager.linked_devices(&aci_protocol_store).await?)
    }

    /// Removes this linked device from the account, e.g. before linking again.
    pub async fn unlink_self(&self) -> Result<(), Error<S::Error>> {
        if self.registration_type() == RegistrationType::Primary {
            return Err(Error::NotSecondaryDevice);
        }
        self.identified_websocket(false)
            .await?
            .unlink_device(self.device_id())
            .await?;
        Ok(())
    }

    /// Update the name of this device.
    pub async fn update_device_name(&mut self, name: &str) -> Result<(), Error<S::Error>> {
        let aci = self.state.data.service_ids.aci;
        let aci_protocol_store = self.store.aci_protocol_store();
        let mut account_manager = AccountManager::new(
            self.identified_push_service(),
            self.identified_websocket(false).await?,
            Some(self.state.data.profile_key),
        );
        account_manager
            .update_device_name(
                self.device_id(),
                name,
                aci.into(),
                &aci_protocol_store,
                &mut rng(),
            )
            .await?;
        Ok(())
    }

    /// Waits up to `timeout` for the primary device to upload the history archive; `Ok(None)`
    /// if it hasn't yet. Keep `timeout` well below the HTTP client's 65 seconds.
    pub async fn transfer_archive(
        &self,
        timeout: std::time::Duration,
    ) -> Result<Option<TransferArchive>, Error<S::Error>> {
        let response = self
            .identified_push_service()
            .request(
                reqwest::Method::GET,
                Endpoint::service(format!(
                    "/v1/devices/transfer_archive?timeout={}",
                    timeout.as_secs().max(1)
                )),
                HttpAuthOverride::NoOverride,
            )?
            .send()
            .await
            .map_err(ServiceError::from)?;
        match response.status() {
            reqwest::StatusCode::NO_CONTENT => Ok(None),
            reqwest::StatusCode::OK => {
                let body = response.bytes().await.map_err(ServiceError::from)?;
                let archive: TransferArchiveResponse = serde_json::from_slice(&body)?;
                Ok(Some(archive.into()))
            }
            status => Err(ServiceError::UnhandledResponseCode {
                status,
                body: response.text().await.unwrap_or_default(),
            }
            .into()),
        }
    }
}

/// See [`Manager::transfer_archive`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransferArchive {
    /// Download from `attachments/{key}` on CDN `cdn`.
    Uploaded { cdn: u32, key: String },
    /// The user asked to try linking again.
    RelinkRequested,
    /// The upload failed and the user chose to continue without history.
    ContinueWithoutUpload,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum TransferArchiveResponse {
    Uploaded { cdn: u32, key: String },
    Error { error: TransferArchiveError },
}

#[derive(Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum TransferArchiveError {
    RelinkRequested,
    ContinueWithoutUpload,
}

impl From<TransferArchiveResponse> for TransferArchive {
    fn from(response: TransferArchiveResponse) -> Self {
        match response {
            TransferArchiveResponse::Uploaded { cdn, key } => Self::Uploaded { cdn, key },
            TransferArchiveResponse::Error {
                error: TransferArchiveError::RelinkRequested,
            } => Self::RelinkRequested,
            TransferArchiveResponse::Error {
                error: TransferArchiveError::ContinueWithoutUpload,
            } => Self::ContinueWithoutUpload,
        }
    }
}

// Signal-Android and Signal-iOS drop messages whose body exceeds this.
const MAX_INLINE_BODY_SIZE_BYTES: usize = 2048;

pub const LONG_TEXT_CONTENT_TYPE: &str = "text/x-signal-plain";

fn data_message_mut(body: &mut ContentBody) -> Option<&mut DataMessage> {
    match body {
        ContentBody::DataMessage(m) => Some(m),
        ContentBody::EditMessage(EditMessage { data_message, .. }) => data_message.as_mut(),
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::Sent(sent)),
            ..
        }) => match (&mut sent.message, &mut sent.edit_message) {
            (Some(m), _) => Some(m),
            (None, Some(edit)) => edit.data_message.as_mut(),
            (None, None) => None,
        },
        _ => None,
    }
}

fn strip_long_text_attachments(data_message: &mut DataMessage) {
    data_message
        .attachments
        .retain(|a| a.content_type() != LONG_TEXT_CONTENT_TYPE);
}

/// Set the timestamp in any DataMessage so it matches its envelope's
fn ensure_data_message_timestamp(content_body: &mut ContentBody, timestamp: u64) {
    if let Some(data_message) = data_message_mut(content_body) {
        data_message.timestamp = Some(timestamp);
    }
}

async fn sync_from_storage_service<S: Store>(
    store: &mut S,
    push_service: PushService,
    groups_manager: &mut GroupsManager<InMemoryCredentialsCache>,
    settings: &RwLock<Settings>,
) -> Result<(), Error<S::Error>> {
    const READ_CHUNK: usize = 100;

    let master_key = store
        .fetch_master_key()
        .await?
        .ok_or(Error::MissingKeyError("master_key".into()))?;
    let storage_key = StorageServiceKey::from_master_key(&master_key);
    let storage = StorageService::new(push_service, storage_key).await?;

    let manifest = storage.manifest().await?;

    use manifest_record::identifier::Type;
    let ids: Vec<Vec<u8>> = manifest
        .identifiers
        .iter()
        .filter(|id| matches!(id.r#type(), Type::Account | Type::Contact | Type::Groupv2))
        .map(|id| id.raw.clone())
        .collect();
    debug!(count = ids.len(), "records listed in the storage service");

    let (mut contacts, mut groups) = (0, 0);
    for chunk in ids.chunks(READ_CHUNK) {
        let records = match storage
            .read_items(chunk.to_vec(), Some(&manifest.record_ikm))
            .await
        {
            Ok(records) => records,
            Err(error) => {
                warn!(%error, "failed to read records from the storage service");
                continue;
            }
        };
        for record in records {
            match record.record {
                Some(storage_record::Record::Account(record)) => {
                    if let Err(error) = super::settings::update_settings(store, settings, |s| {
                        s.apply_account_record(&record);
                        debug!(settings = ?s, "applying settings from the storage service account record");
                    })
                    .await
                    {
                        error!(%error, "failed to store settings");
                    }
                }
                Some(storage_record::Record::Contact(record)) => {
                    match save_contact_record(store, &record).await {
                        Ok(true) => contacts += 1,
                        Ok(false) => {}
                        Err(error) => warn!(%error, "failed to save contact from the storage service"),
                    }
                }
                Some(storage_record::Record::GroupV2(record)) => {
                    if let Ok(master_key) = GroupMasterKeyBytes::try_from(record.master_key.as_slice()) {
                        if let Err(error) = store
                            .set_blocked(&Thread::Group(master_key), record.blocked)
                            .await
                        {
                            warn!(%error, "failed to store blocked state of group");
                        }
                        if let Err(error) = store
                            .set_stories_hidden(&Thread::Group(master_key), record.hide_story)
                            .await
                        {
                            warn!(%error, "failed to store hidden stories state of group");
                        }
                    }
                    match save_unknown_group(store, groups_manager, &record.master_key).await {
                        Ok(_) => groups += 1,
                        Err(error) => {
                            warn!(%error, "failed to fetch group listed in the storage service")
                        }
                    }
                }
                _ => {}
            }
        }
    }
    debug!(contacts, groups, "synced from the storage service");
    Ok(())
}

/// Returns whether the record was saved, i.e. it has an ACI.
async fn save_contact_record<S: Store>(
    store: &mut S,
    record: &ContactRecord,
) -> Result<bool, Error<S::Error>> {
    let Some(aci) = crate::model::contacts::contact_record_aci(record) else {
        return Ok(false);
    };
    let existing = store.contact_by_id(&Aci::from(aci).into()).await?;
    let Some(contact) = Contact::from_contact_record(record, existing) else {
        return Ok(false);
    };
    store.save_contact(&contact).await?;
    store
        .set_blocked(&Thread::Contact(Aci::from(aci).into()), record.blocked)
        .await?;
    store
        .set_stories_hidden(&Thread::Contact(Aci::from(aci).into()), record.hide_story)
        .await?;
    if let Ok(bytes) = <[u8; 32]>::try_from(record.profile_key.as_slice()) {
        store
            .upsert_profile_key(&contact.uuid, ProfileKey::create(bytes))
            .await?;
    }
    if !record.identity_key.is_empty() {
        match IdentityKey::decode(&record.identity_key) {
            Ok(identity_key) => {
                let address =
                    ProtocolAddress::new(Aci::from(aci).service_id_string(), *DEFAULT_DEVICE_ID);
                let mut protocol_store = store.aci_protocol_store();
                let known = protocol_store.get_identity(&address).await?;
                if known.as_ref() != Some(&identity_key) {
                    if known.is_some() {
                        warn!(%aci, "identity key changed by the storage service");
                    }
                    protocol_store
                        .save_identity(&address, &identity_key)
                        .await?;
                }
            }
            Err(error) => warn!(%error, %aci, "invalid identity key in contact record"),
        }
    }
    Ok(true)
}

/// Incoming messages keep known groups current, so only unknown ones are fetched.
async fn save_unknown_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<InMemoryCredentialsCache>,
    master_key_bytes: &[u8],
) -> Result<(), Error<S::Error>> {
    let master_key: GroupMasterKeyBytes = master_key_bytes.try_into()?;
    if store.group(master_key).await?.is_some() || store.is_group_left(master_key).await? {
        return Ok(());
    }
    match groups_manager
        .fetch_encrypted_group(&mut rand::rng(), master_key_bytes)
        .await
    {
        Ok(encrypted_group) => {
            let group = decrypt_group(master_key_bytes, encrypted_group)?;
            store.save_group(master_key, group).await?;
        }
        // The group server refuses groups the account has left or was only invited to.
        Err(libsignal_service::prelude::ServiceError::Unauthorized) => {
            debug!("not a member of a group listed in the storage service");
            store.mark_group_left(master_key).await?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

async fn upsert_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<InMemoryCredentialsCache>,
    master_key_bytes: &[u8],
    revision: &u32,
) -> Result<Option<Group>, Error<S::Error>> {
    let upsert_group = match store.group(master_key_bytes.try_into()?).await {
        Ok(Some(group)) => {
            debug!(group_name =% group.title, "loaded group from local db");
            group.revision < *revision
        }
        Ok(None) => true,
        Err(error) => {
            warn!(%error, "failed to retrieve group from local db");
            true
        }
    };

    if upsert_group {
        debug!("fetching and saving group");
        if let Err(error) = fetch_group(store, groups_manager, master_key_bytes.try_into()?).await {
            warn!(%error, "failed to fetch encrypted group");
        }
    }

    Ok(store.group(master_key_bytes.try_into()?).await?)
}

/// Download and decrypt a sticker manifest
async fn download_sticker_pack<C: ContentsStore>(
    mut store: C,
    mut unidentified_websocket: SignalWebSocket<websocket::Unidentified>,
    operation: &StickerPackOperation,
) -> Result<StickerPack, Error<C::ContentsStoreError>> {
    debug!("downloading sticker pack");
    let pack_key = operation.pack_key();
    let pack_id = operation.pack_id();

    let mut sticker_pack_manifest =
        download_sticker_pack_manifest::<C>(&mut unidentified_websocket, pack_id, pack_key).await?;

    // a pack is stored whole or not at all, so that an installed pack is never downloaded again
    for sticker in &mut sticker_pack_manifest.stickers {
        let decrypted_sticker_bytes =
            download_sticker::<C>(&mut unidentified_websocket, pack_id, pack_key, sticker.id)
                .await
                .inspect_err(|error| error!(sticker.id, %error, "failed to download sticker"))?;
        debug!(id = sticker.id, "downloaded sticker");
        sticker.bytes = Some(decrypted_sticker_bytes);
    }

    let sticker_pack = StickerPack {
        id: pack_id.to_vec(),
        key: pack_key.to_vec(),
        manifest: sticker_pack_manifest,
    };

    // save everything in store
    store.add_sticker_pack(&sticker_pack).await?;

    Ok(sticker_pack)
}

/// Downloads and decrypts a sticker pack manifest
async fn download_sticker_pack_manifest<C: ContentsStore>(
    unidentified_websocket: &mut SignalWebSocket<websocket::Unidentified>,
    pack_id: &[u8],
    pack_key: &[u8],
) -> Result<StickerPackManifest, Error<C::ContentsStoreError>> {
    let key = derive_key(pack_key)?;

    let mut ciphertext = Vec::new();

    let size_bytes = unidentified_websocket
        .get_sticker_pack_manifest(&hex::encode(pack_id))
        .await?
        .read_to_end(&mut ciphertext)
        .await?;

    trace!(size_bytes, "downloaded encrypted sticker pack manifest");

    decrypt_in_place(key, &mut ciphertext)?;

    Ok(
        libsignal_service::proto::Pack::decode(ciphertext.as_slice())
            .map_err(ProvisioningError::from)?
            .into(),
    )
}

/// Downloads and decrypts a single sticker
async fn download_sticker<C: ContentsStore>(
    unidentified_websocket: &mut SignalWebSocket<websocket::Unidentified>,
    pack_id: &[u8],
    pack_key: &[u8],
    sticker_id: u32,
) -> Result<Vec<u8>, Error<C::ContentsStoreError>> {
    let key = derive_key(pack_key)?;

    let mut sticker_stream = unidentified_websocket
        .get_sticker(&hex::encode(pack_id), sticker_id)
        .await?;

    let mut ciphertext = Vec::new();
    let size_bytes = sticker_stream.read_to_end(&mut ciphertext).await?;

    trace!(size_bytes, "downloaded encrypted sticker");

    decrypt_in_place(key, &mut ciphertext)?;

    Ok(ciphertext)
}

struct StreamState<S: Store> {
    manager: Manager<S, Registered>,
    encrypted_messages: Pin<Box<dyn Stream<Item = Result<Incoming, ServiceError>> + Send>>,
    groups_manager: GroupsManager<InMemoryCredentialsCache>,
    message_sender: MessageSender<S::AciStore>,
    /// Delivery receipts batched while the queued messages are drained.
    ///
    /// NB: not persisted; receipts still pending when the stream is dropped are lost.
    pending_delivery_receipts: HashMap<ServiceId, Vec<u64>>,
    pending_delivery_receipts_count: usize,
    queue_empty: bool,
}

// Same batch size as Signal-Android's `IncomingMessageObserver`.
const DELIVERY_RECEIPT_BATCH_SIZE: usize = 30;

impl<S: Store> StreamState<S> {
    async fn new(
        manager: Manager<S, Registered>,
        identified_websocket: SignalWebSocket<websocket::Identified>,
    ) -> Result<Self, Error<S::Error>> {
        Ok(Self {
            encrypted_messages: Box::pin(MessagePipe::from_socket(identified_websocket).stream()),
            groups_manager: Box::pin(manager.groups_manager()).await?,
            message_sender: manager.new_message_sender().await?,
            pending_delivery_receipts: HashMap::new(),
            pending_delivery_receipts_count: 0,
            queue_empty: false,
            manager,
        })
    }

    fn queue_delivery_receipt(&mut self, sender: ServiceId, timestamp: u64) {
        self.pending_delivery_receipts
            .entry(sender)
            .or_default()
            .push(timestamp);
        self.pending_delivery_receipts_count += 1;
        if self.queue_empty || self.pending_delivery_receipts_count >= DELIVERY_RECEIPT_BATCH_SIZE {
            self.flush_delivery_receipts();
        }
    }

    fn flush_delivery_receipts(&mut self) {
        self.pending_delivery_receipts_count = 0;
        for (recipient, timestamps) in self.pending_delivery_receipts.drain() {
            let manager = self.manager.clone();
            let mut message_sender = self.message_sender.clone();
            tokio::task::spawn_local(async move {
                if let Err(error) = manager
                    .send_receipt(
                        &mut message_sender,
                        recipient,
                        receipt_message::Type::Delivery,
                        timestamps,
                    )
                    .await
                {
                    warn!(%error, "failed to send delivery receipt");
                }
            });
        }
    }

    async fn reconnect_identified_websocket(&mut self) -> Result<(), Error<S::Error>> {
        let ws = self.manager.identified_websocket(true).await?;
        self.message_sender = self.manager.new_message_sender().await?;
        self.encrypted_messages = Box::pin(MessagePipe::from_socket(ws).stream());
        // The new socket drains its own queue first.
        self.queue_empty = false;
        debug!("reconnected identified websocket");
        Ok(())
    }
}

fn delivery_receipt_timestamp(content: &Content) -> Option<u64> {
    // Signal-Android only acknowledges sealed sender messages.
    if !content.metadata.needs_receipt {
        return None;
    }
    match &content.body {
        ContentBody::DataMessage(DataMessage { timestamp, .. })
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(DataMessage { timestamp, .. }),
            ..
        }) => *timestamp,
        _ => None,
    }
}

// Same rules as Signal-Android's `MessageContentProcessor.shouldIgnore`.
async fn is_blocked<S: Store>(store: &S, content: &Content) -> Result<bool, S::Error> {
    if matches!(
        content.body,
        ContentBody::SynchronizeMessage(_) | ContentBody::ReceiptMessage(_)
    ) {
        return Ok(false);
    }
    if store
        .is_blocked(&Thread::Contact(content.metadata.sender))
        .await?
    {
        return Ok(true);
    }
    let group = match &content.body {
        ContentBody::DataMessage(message)
        | ContentBody::EditMessage(EditMessage {
            data_message: Some(message),
            ..
        }) => message.group_v2.as_ref(),
        ContentBody::StoryMessage(story) => story.group.as_ref(),
        _ => None,
    };
    match group
        .and_then(|group| group.master_key.as_deref())
        .and_then(|key| GroupMasterKeyBytes::try_from(key).ok())
    {
        Some(master_key) => store.is_blocked(&Thread::Group(master_key)).await,
        None => Ok(false),
    }
}

fn blocked_sync_message(blocked: &[Thread]) -> sync_message::Blocked {
    let mut message = sync_message::Blocked::default();
    for thread in blocked {
        match thread {
            Thread::Contact(service_id) => {
                message.acis.push(service_id.service_id_string());
                message
                    .acis_binary
                    .push(service_id.raw_uuid().into_bytes().to_vec());
            }
            Thread::Group(master_key) => {
                let params =
                    GroupSecretParams::derive_from_master_key(GroupMasterKey::new(*master_key));
                message
                    .group_ids
                    .push(params.get_group_identifier().to_vec());
            }
        }
    }
    message
}

/// Save a message into the store.
/// Note that `override_thread` can be used to specify the thread the message will be stored in.
/// This is required when storing outgoing messages, as in this case the appropriate storage place cannot be derived from the message itself.
async fn save_message<S: Store>(
    store: &mut S,
    identified_websocket: &mut websocket::SignalWebSocket<websocket::Identified>,
    message: Content,
    override_thread: Option<Thread>,
) -> Result<(), Error<S::Error>> {
    // derive the thread from the message type
    let received = override_thread.is_none();
    let thread = override_thread.unwrap_or(Thread::try_from(&message)?);

    // only save DataMessage and SynchronizeMessage (sent)
    let message = match message.body {
        ContentBody::DecryptionErrorMessage(e) => {
            warn!(error = ?e, "was asked to save a DecryptionErrorMessage; this should not happen");
            None
        }
        ContentBody::NullMessage(_) => Some(message),
        ContentBody::DataMessage(
            ref data_message @ DataMessage {
                ref profile_key, ..
            },
        )
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    message:
                        Some(
                            ref data_message @ DataMessage {
                                ref profile_key, ..
                            },
                        ),
                    ..
                })),
            ..
        }) => {
            // update recipient profile key if changed
            if let Some(profile_key_bytes) = profile_key.clone().and_then(|p| p.try_into().ok()) {
                let sender = message.metadata.sender;
                let profile_key = ProfileKey::create(profile_key_bytes);
                debug!(sender = %sender.service_id_string(), "inserting profile key for");

                // Either:
                // - insert a new contact with the profile information
                // - update the contact if the profile key has changed
                // TODO: mark this contact as "created by us" maybe to know whether we should update it or not
                // NOTE: this needs to happen in the background!
                let store_inner = store.clone();
                let websocket_inner = identified_websocket.clone();
                let data_message_inner = data_message.clone();
                tokio::spawn(async move {
                    if let Err(error) = upsert_contact_from_profile(
                        store_inner,
                        websocket_inner,
                        &data_message_inner,
                        sender,
                        profile_key,
                    )
                    .await
                    {
                        error!(%error, "failed to upsert newly seen contact!");
                    }
                });
            }

            // Note: The expire timer fields of data messages are only for contacts.
            // Expire timers are handled for groups via upsert_group due to a revision change.
            if let Thread::Contact(_) = thread {
                let version = data_message.expire_timer_version.unwrap_or(1);
                store
                    .update_expire_timer(
                        &thread,
                        data_message.expire_timer.unwrap_or_default(),
                        version,
                    )
                    .await?;
            }

            match data_message {
                DataMessage {
                    delete:
                        Some(Delete {
                            target_sent_timestamp: Some(ts),
                        }),
                    ..
                } => {
                    let deleted_story = match message.metadata.sender {
                        ServiceId::Aci(sender) => store.delete_story(&sender, *ts).await?,
                        ServiceId::Pni(_) => false,
                    };
                    if deleted_story {
                        debug!(ts, "story deleted");
                        None
                    } else if let Some(mut existing_msg) = store.message(&thread, *ts).await? {
                        // replace an existing message by an empty NullMessage
                        existing_msg.metadata.sender = Aci::from(Uuid::nil()).into();
                        existing_msg.body = NullMessage::default().into();
                        store.save_message(&thread, existing_msg).await?;
                        debug!(%thread, ts, "message in thread deleted");
                        None
                    } else {
                        warn!(%thread, ts, "could not find message to delete in thread");
                        None
                    }
                }
                DataMessage {
                    story_context: Some(_),
                    group_v2: Some(_),
                    ..
                } => {
                    debug!(%thread, "skipping group story reply");
                    None
                }
                _ => Some(message),
            }
        }
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::DeleteForMe(ref delete)),
            ..
        }) => {
            // TODO: Conversations, local-only deletes, attachments
            for d in delete.message_deletes.iter().flat_map(|m| &m.messages) {
                let sender = match &d.author {
                    Some(Author::AuthorServiceId(id)) => {
                        ServiceId::parse_from_service_id_string(id)
                    }
                    Some(Author::AuthorServiceIdBinary(id)) => {
                        ServiceId::parse_from_service_id_binary(id)
                    }
                    Some(Author::AuthorE164(_)) => None,
                    None => None,
                };
                let Some(sender) = sender else {
                    tracing::warn!("Could not parse author of delete-for-self message; ignoring.");
                    continue;
                };
                let Some(timestamp) = d.sent_timestamp else {
                    tracing::warn!("Timestamp of delete-for-self message not given; ignoring.");
                    continue;
                };
                let Ok(Some(thread)) = store
                    .thread_for_sender_and_timestamp(&sender, timestamp)
                    .await
                else {
                    tracing::warn!(
                        "Message referenced by delete-for-self message not found; ignoring."
                    );
                    continue;
                };
                // Note: Not marking the message as deleted, like when receiving deletion requests by others.
                // This matches the behavior of Signal Desktop, where the message completely disappears from the timeline.
                let result = store.delete_message(&thread, timestamp).await;
                if !result.is_ok_and(|d| d) {
                    tracing::warn!(
                        "Could not delete message referenced by delete-for-self message; ignoring."
                    );
                }
            }
            None
        }
        ContentBody::EditMessage(EditMessage {
            target_sent_timestamp: Some(_),
            data_message: Some(_),
        })
        | ContentBody::SynchronizeMessage(SyncMessage {
            content:
                Some(SyncContent::Sent(sync_message::Sent {
                    edit_message:
                        Some(EditMessage {
                            target_sent_timestamp: Some(_),
                            data_message: Some(_),
                        }),
                    ..
                })),
            ..
        }) => Some(message),
        // Received offers and hangups start and end a call; the rest of the signaling is transient.
        // Our own calls are recorded by `CallEvent`s.
        ContentBody::CallMessage(CallMessage { offer: Some(_), .. })
        | ContentBody::CallMessage(CallMessage {
            hangup: Some(_), ..
        }) if received => Some(message),
        ContentBody::CallMessage(_) => None,
        ContentBody::SynchronizeMessage(SyncMessage {
            content: Some(SyncContent::CallEvent(_)),
            ..
        }) => Some(message),
        ContentBody::SynchronizeMessage(SyncMessage { ref viewed, .. }) if !viewed.is_empty() => {
            for viewed in viewed {
                if let (Some(sender), Some(timestamp)) =
                    (viewed.parse_sender_aci(), viewed.timestamp)
                {
                    store.mark_story_viewed(&sender, timestamp).await?;
                }
            }
            None
        }
        ContentBody::SynchronizeMessage(msg) => {
            trace!(
                ?msg,
                "skipping saving sync message without interesting fields"
            );
            None
        }
        ContentBody::ReceiptMessage(_) => Some(message),
        ContentBody::TypingMessage(msg) => {
            debug!(?msg, "skipping saving typing message");
            None
        }
        ContentBody::StoryMessage(story) => {
            save_story(store, &message.metadata, story).await?;
            None
        }
        ContentBody::EditMessage(msg) => {
            debug!(?msg, "invalid edited");
            None
        }
    };

    if let Some(message) = message {
        store.save_message(&thread, message).await?;
    }

    Ok(())
}

const STORY_LIFESPAN_MILLIS: u64 = 24 * 60 * 60 * 1000;

fn now_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time went backwards")
        .as_millis() as u64
}

async fn save_story<S: Store>(
    store: &mut S,
    metadata: &Metadata,
    message: StoryMessage,
) -> Result<(), Error<S::Error>> {
    let ServiceId::Aci(sender) = metadata.sender else {
        return Ok(());
    };
    // The receive-stories header only takes effect on reconnect, so queued stories still arrive.
    if !store.load_settings().await?.unwrap_or_default().stories {
        debug!("skipping story, stories are disabled");
        return Ok(());
    }
    let expired_before = now_millis() - STORY_LIFESPAN_MILLIS;
    store.delete_stories_before(expired_before).await?;

    let story = Story {
        sender,
        timestamp: metadata.client_timestamp.timestamp_millis() as u64,
        message,
        viewed: false,
    };
    if story.timestamp < expired_before {
        debug!(sender = %sender.service_id_string(), story.timestamp, "skipping expired story");
        return Ok(());
    }
    // Same rules as Signal-Android's `StoryMessageProcessor`, with known contacts standing in for profile sharing.
    let thread = match story.group_master_key() {
        Some(master_key) => {
            let is_member = !store.is_group_left(master_key).await?
                && store
                    .group(master_key)
                    .await?
                    .is_some_and(|group| group.members.iter().any(|m| m.aci == sender));
            if !is_member {
                debug!(sender = %sender.service_id_string(), "skipping group story from non-member");
                return Ok(());
            }
            Thread::Group(master_key)
        }
        None => {
            if store.contact_by_id(&sender.into()).await?.is_none() {
                debug!(sender = %sender.service_id_string(), "skipping story from unknown contact");
                return Ok(());
            }
            Thread::Contact(sender.into())
        }
    };
    if store.are_stories_hidden(&thread).await? {
        debug!(%thread, "skipping hidden story");
        return Ok(());
    }
    store.save_story(&story).await?;
    Ok(())
}

async fn upsert_contact_from_profile<S: Store>(
    mut store: S,
    mut identified_websocket: SignalWebSocket<websocket::Identified>,
    data_message: &DataMessage,
    sender: ServiceId,
    profile_key: ProfileKey,
) -> Result<(), Error<<S as Store>::Error>> {
    if store.contact_by_id(&sender).await?.is_none()
        || store
            .profile_key(&sender)
            .await?
            .is_none_or(|p| p.bytes != profile_key.bytes)
    {
        if let Some(aci) = sender.aci() {
            let sender_uuid: Uuid = aci.into();
            let encrypted_profile = identified_websocket
                .retrieve_profile_by_id(aci, Some(profile_key))
                .await?;
            let profile_cipher = ProfileCipher::new(profile_key);
            let decrypted_profile = profile_cipher.decrypt(encrypted_profile)?;

            let contact = Contact {
                uuid: sender_uuid,
                phone_number: None,
                name: decrypted_profile
                    .name
                    // FIXME: this assumes [firstname] [lastname]
                    .map(|pn| {
                        if let Some(family_name) = pn.family_name {
                            format!("{} {}", pn.given_name, family_name)
                        } else {
                            pn.given_name
                        }
                    })
                    .unwrap_or_default(),
                profile_key: profile_key.bytes.to_vec(),
                expire_timer: data_message.expire_timer.unwrap_or_default(),
                expire_timer_version: data_message.expire_timer_version.unwrap_or(1),
                inbox_position: 0,
                avatar: None,
                verified: Verified::default(),
            };

            info!(%sender_uuid, "saved contact on first sight");
            store.save_contact(&contact).await?;
            store.upsert_profile_key(&sender_uuid, profile_key).await?;
        } else {
            debug!("not storing profile for PNI contact");
        }
    }
    Ok(())
}

async fn set_account_attributes<S: Store>(
    account_manager: &mut AccountManager,
    store: &S,
    data: &RegistrationData,
) -> Result<(), Error<S::Error>> {
    trace!("setting account attributes");

    let pni_registration_id = data.pni_registration_id.ok_or(Error::RelinkNecessary)?;

    let name = if let Some(device_name) = data.device_name() {
        let aci_key_pair = store.aci_protocol_store().get_identity_key_pair().await?;
        let mut rng = rng();
        Some(encrypt_device_name(
            &mut rng,
            device_name,
            aci_key_pair.identity_key(),
        )?)
    } else {
        None
    };

    account_manager
        .set_account_attributes(AccountAttributes {
            fetches_messages: true,
            registration_id: data.registration_id,
            pni_registration_id,
            name,
            registration_lock: None,
            unidentified_access_key: Some(data.profile_key.derive_access_key().to_vec()),
            unrestricted_unidentified_access: false,
            capabilities: Some(DeviceCapabilities {
                storage: true,
                transfer: false,
                attachment_backfill: false,
                spqr: true,
                profiles_v2: false,
                username_change_sync_message: true,
            }),
            discoverable_by_phone_number: true,
            recovery_password: None,
            video: false,
            voice: false,
        })
        .await?;

    trace!("done setting account attributes");
    Ok(())
}

async fn register_pre_keys<S: Store>(
    store: &S,
    account_manager: &mut AccountManager,
) -> Result<(), Error<S::Error>> {
    trace!("registering pre keys");

    register_pre_keys_kind(
        account_manager,
        &mut store.aci_protocol_store(),
        ServiceIdKind::Aci,
    )
    .await
    .map_err(Error::ServiceError)?;
    register_pre_keys_kind(
        account_manager,
        &mut store.pni_protocol_store(),
        ServiceIdKind::Pni,
    )
    .await
    .map_err(Error::ServiceError)?;

    trace!("registered pre keys");
    Ok(())
}

async fn register_pre_keys_kind<S: PreKeysStore>(
    account_manager: &mut AccountManager,
    store: &mut S,
    kind: ServiceIdKind,
) -> Result<(), libsignal_service::push_service::ServiceError> {
    // Nothing to ask when the schedule rotates them anyway.
    // let due = store.signed_pre_keys_due_for_rotation().await?;

    // TODO: The following code does not seem to work.
    // After rotation, the check pre keys still fails.
    // if !due && !account_manager.check_pre_keys(store, kind).await? {
    //     tracing::warn!(?kind, "active pre-keys do not match the server, rotating");
    //     account_manager.rotate_signed_pre_keys(store, kind).await?;

    //     if !account_manager.check_pre_keys(store, kind).await? {
    //         tracing::error!(?kind, "active pre-keys do not match the server even after rotation, which should not happen");
    //     }
    // }

    account_manager.update_pre_key_bundle(store, kind).await?;

    trace!("registered pre keys");
    Ok(())
}

#[cfg(test)]
mod transfer_archive_tests {
    use super::{TransferArchive, TransferArchiveResponse};

    fn parse(json: &str) -> TransferArchive {
        serde_json::from_str::<TransferArchiveResponse>(json)
            .unwrap()
            .into()
    }

    #[test]
    fn parses_all_server_responses() {
        assert_eq!(
            parse(r#"{"cdn":3,"key":"abc-_123"}"#),
            TransferArchive::Uploaded {
                cdn: 3,
                key: "abc-_123".into()
            }
        );
        assert_eq!(
            parse(r#"{"error":"RELINK_REQUESTED"}"#),
            TransferArchive::RelinkRequested
        );
        assert_eq!(
            parse(r#"{"error":"CONTINUE_WITHOUT_UPLOAD"}"#),
            TransferArchive::ContinueWithoutUpload
        );
    }
}

#[cfg(test)]
mod invitation_tests {
    use super::*;
    use crate::model::{
        groups::{Group, PendingMember},
        ServiceIdType,
    };

    fn pending(uuid: Uuid, service_id_type: ServiceIdType) -> PendingMember {
        PendingMember {
            uuid,
            service_id_type,
            role: libsignal_service::groups_v2::Role::Default,
            added_by_aci: Aci::from(Uuid::from_u128(9)),
            timestamp: 0,
        }
    }

    #[test]
    fn a_change_is_told_to_members_and_invitees_but_not_us() {
        let aci = Aci::from(Uuid::from_u128(1));
        let pni = libsignal_service::protocol::Pni::from(Uuid::from_u128(2));
        let member = |n| crate::model::groups::Member {
            aci: Aci::from(Uuid::from_u128(n)),
            role: libsignal_service::groups_v2::Role::Default,
            profile_key: ProfileKey::create([0; 32]),
            joined_at_revision: 0,
            label: None,
            label_emoji: None,
        };
        let group = Group {
            title: String::new(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 0,
            members: vec![member(1), member(3)],
            pending_members: vec![
                pending(Uuid::from_u128(2), ServiceIdType::PhoneNumberIdentity),
                pending(Uuid::from_u128(4), ServiceIdType::PhoneNumberIdentity),
                pending(Uuid::from_u128(3), ServiceIdType::AccountIdentity),
            ],
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
        };
        assert_eq!(
            told_of_changes(&group, aci, pni),
            vec![
                ServiceId::Aci(Aci::from(Uuid::from_u128(3))),
                ServiceId::Pni(libsignal_service::protocol::Pni::from(Uuid::from_u128(4))),
            ]
        );
    }

    #[test]
    fn finds_our_invitation_by_either_identity() {
        let aci = Aci::from(Uuid::from_u128(1));
        let pni = libsignal_service::protocol::Pni::from(Uuid::from_u128(2));
        let group = |pending_members| Group {
            title: String::new(),
            avatar: String::new(),
            disappearing_messages_timer: None,
            access_control: None,
            revision: 0,
            members: vec![],
            pending_members,
            requesting_members: vec![],
            invite_link_password: vec![],
            description: None,
        };
        assert_eq!(invited_as(&group(vec![]), aci, pni), None);
        let by_aci = group(vec![pending(
            Uuid::from_u128(1),
            ServiceIdType::AccountIdentity,
        )]);
        assert_eq!(invited_as(&by_aci, aci, pni), Some(ServiceId::Aci(aci)));
        let by_pni = group(vec![pending(
            Uuid::from_u128(2),
            ServiceIdType::PhoneNumberIdentity,
        )]);
        assert_eq!(invited_as(&by_pni, aci, pni), Some(ServiceId::Pni(pni)));
        // Our ACI's UUID as someone's PNI (or the other way round) isn't us.
        let mixed = group(vec![
            pending(Uuid::from_u128(1), ServiceIdType::PhoneNumberIdentity),
            pending(Uuid::from_u128(3), ServiceIdType::AccountIdentity),
        ]);
        assert_eq!(invited_as(&mixed, aci, pni), None);
    }
}

/// Whether a group change was refused because someone else changed the group meanwhile.
fn is_conflict(error: &libsignal_service::push_service::ServiceError) -> bool {
    matches!(
        error,
        libsignal_service::push_service::ServiceError::UnhandledResponseCode { status, .. }
            if status.as_u16() == 409
    )
}

/// Who is told of a change to `group`: its members and invitees as stored, without us. Signal's
/// apps tell the same, also when we only ask to join a group we were in.
fn told_of_changes(
    group: &crate::model::groups::Group,
    aci: Aci,
    pni: libsignal_service::protocol::Pni,
) -> Vec<ServiceId> {
    use crate::model::ServiceIdType;
    let mut told: Vec<ServiceId> = group.members.iter().map(|m| m.aci.into()).collect();
    told.extend(
        group
            .pending_members
            .iter()
            .map(|m| match m.service_id_type {
                ServiceIdType::AccountIdentity => ServiceId::Aci(m.uuid.into()),
                ServiceIdType::PhoneNumberIdentity => ServiceId::Pni(m.uuid.into()),
            }),
    );
    told.retain(|m| *m != ServiceId::Aci(aci) && *m != ServiceId::Pni(pni));
    told.sort();
    told.dedup();
    told
}

/// Which of our identities `group` has an invitation for.
fn invited_as(
    group: &crate::model::groups::Group,
    aci: Aci,
    pni: libsignal_service::protocol::Pni,
) -> Option<ServiceId> {
    use crate::model::ServiceIdType;
    group
        .pending_members
        .iter()
        .find_map(|m| match m.service_id_type {
            ServiceIdType::AccountIdentity if m.uuid == Uuid::from(aci) => {
                Some(ServiceId::Aci(aci))
            }
            ServiceIdType::PhoneNumberIdentity if m.uuid == Uuid::from(pni) => {
                Some(ServiceId::Pni(pni))
            }
            _ => None,
        })
}

/// See [`Manager::change_group`].
#[derive(Debug, Clone)]
pub enum GroupEdit {
    Title(String),
    /// Empty clears it.
    Description(String),
    /// The picture's bytes (JPEG or PNG, as Signal's clients send); empty clears it.
    Avatar(Vec<u8>),
    /// Seconds; 0 turns disappearing messages off.
    Timer(u32),
    /// Adds members we have a profile key for; invites the others, including PNIs.
    AddMembers(Vec<ServiceId>),
    RemoveMember(Aci),
    /// Makes a member an administrator, or takes that back.
    SetAdmin(Aci, bool),
    Leave,
    /// Joins a group we were invited to, by ACI or PNI.
    AcceptInvitation,
    /// Turns an invitation down.
    DeclineInvitation,
    /// Who the invite link lets in: `Unsatisfiable` turns it off, `Any` lets anyone join,
    /// `Administrator` makes them ask. Turning it on makes a password if there is none.
    InviteLinkAccess(AccessRequired),
    /// A new password: the links given out so far stop working.
    ResetInviteLink,
    /// Lets someone in who asked to join.
    ApproveRequest(Aci),
    /// Turns their request down.
    DenyRequest(Aci),
}

async fn fetch_group<S: Store>(
    store: &S,
    groups_manager: &mut GroupsManager<InMemoryCredentialsCache>,
    master_key: [u8; 32],
) -> Result<(), Error<S::Error>> {
    let encrypted_group = groups_manager
        .fetch_encrypted_group(&mut rand::rng(), &master_key)
        .await?;
    let group = decrypt_group(&master_key, encrypted_group)?;
    if let Err(error) = store.save_group(master_key, group).await {
        error!(%error, "failed to save group");
    }
    Ok(())
}

/// How [`Manager::join_group`] went.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupJoin {
    /// We are in; the members were told at this timestamp.
    Joined { timestamp: u64 },
    /// An administrator has to let us in. Meanwhile the group is stored with what the link
    /// shows of it, and us among its requesting members.
    Requested,
}
