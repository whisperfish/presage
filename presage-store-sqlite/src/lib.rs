use std::{str::FromStr, time::Duration};

use presage::{
    libsignal_service::{
        libsignal_account_keys::AccountEntropyPool, prelude::MasterKey, protocol::SenderCertificate,
    },
    model::settings::Settings,
    store::{ClearParams, StateStore, Store},
};
use protocol::{IdentityType, SqliteProtocolStore};
use sqlx::{
    SqlitePool, query, query_scalar,
    sqlite::{SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous},
};

mod content;
mod data;
mod error;
mod protocol;
mod stories;

pub use error::SqliteStoreError;
pub use presage::model::identity::OnNewIdentity;
pub use sqlx::sqlite::SqliteConnectOptions;

use crate::error::SqlxErrorExt;

#[derive(Debug, Clone)]
pub struct SqliteStore {
    pub(crate) db: SqlitePool,
    pub(crate) trust_new_identities: OnNewIdentity,
}

impl SqliteStore {
    /// Begins a transaction that writes, taking the write lock at once. A deferred transaction
    /// that reads before it writes fails with `SQLITE_BUSY`, which no busy timeout waits out,
    /// when another connection to the database writes in between.
    pub(crate) async fn begin_write(
        &self,
    ) -> Result<sqlx::Transaction<'static, sqlx::Sqlite>, sqlx::Error> {
        self.db.begin_with("BEGIN IMMEDIATE").await
    }

    pub async fn open(
        url: &str,
        trust_new_identities: OnNewIdentity,
    ) -> Result<Self, SqliteStoreError> {
        Self::open_with_passphrase(url, None, trust_new_identities).await
    }

    pub async fn open_with_passphrase(
        url: &str,
        passphrase: Option<&str>,
        trust_new_identities: OnNewIdentity,
    ) -> Result<Self, SqliteStoreError> {
        // Escape the passphrase.
        let passphrase = passphrase.map(|p| p.replace("'", "''"));

        let options: SqliteConnectOptions = url.parse()?;
        let options = options.create_if_missing(true).foreign_keys(true);
        let options = if let Some(passphrase) = &passphrase {
            options.pragma("key", format!("'{passphrase}'"))
        } else {
            options
        };
        Self::open_with_options(options.clone(), trust_new_identities.clone()).await
    }

    pub async fn open_with_options(
        options: SqliteConnectOptions,
        trust_new_identities: OnNewIdentity,
    ) -> Result<Self, SqliteStoreError> {
        // A commit syncs to disk, which can take seconds on slow storage; sqlx waits 5 s by default.
        let options = options
            .journal_mode(SqliteJournalMode::Wal)
            .synchronous(SqliteSynchronous::Full)
            .busy_timeout(Duration::from_secs(30));
        // Each connection carries its own page cache; sqlx's default of 10 is more than we need.
        let db = SqlitePoolOptions::new()
            .max_connections(3)
            .connect_with(options)
            .await?;

        sqlx::migrate!().run(&db).await?;
        Ok(Self {
            db,
            trust_new_identities,
        })
    }
}

impl Store for SqliteStore {
    type Error = SqliteStoreError;

    type AciStore = SqliteProtocolStore;

    type PniStore = SqliteProtocolStore;

    async fn clear(&mut self, params: ClearParams) -> Result<(), SqliteStoreError> {
        let mut transaction = self.begin_write().await.into_protocol_error()?;

        if params.metadata {
            query!("DELETE FROM kv").execute(&mut *transaction).await?;
        }

        if params.keys {
            query!("DELETE FROM sessions")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM identities")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM pre_keys")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM signed_pre_keys")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM kyber_pre_keys")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM sender_keys")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM pre_key_metadata")
                .execute(&mut *transaction)
                .await?;
        }

        if params.avatars || params.threads {
            query!("DELETE FROM group_avatars")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM profile_avatars")
                .execute(&mut *transaction)
                .await?;
        }

        if params.keys || params.threads {
            query!("DELETE FROM profile_keys")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM profiles")
                .execute(&mut *transaction)
                .await?;
        }

        if params.messages || params.threads {
            query!("DELETE FROM thread_messages")
                .execute(&mut *transaction)
                .await?;
        }

        if params.threads {
            query!("DELETE FROM threads")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM blocked_contacts")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM blocked_groups")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM hidden_story_contacts")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM hidden_story_groups")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM contacts_verification_state")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM contacts")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM left_groups")
                .execute(&mut *transaction)
                .await?;
            query!("DELETE FROM groups")
                .execute(&mut *transaction)
                .await?;
        }

        if params.stickers {
            query!("DELETE FROM sticker_packs")
                .execute(&mut *transaction)
                .await?;
        }

        if params.stories {
            query!("DELETE FROM stories")
                .execute(&mut *transaction)
                .await?;
        }

        transaction.commit().await.into_protocol_error()?;
        Ok(())
    }

    fn aci_protocol_store(&self) -> Self::AciStore {
        SqliteProtocolStore {
            store: self.clone(),
            identity: IdentityType::Aci,
        }
    }

    fn pni_protocol_store(&self) -> Self::PniStore {
        SqliteProtocolStore {
            store: self.clone(),
            identity: IdentityType::Pni,
        }
    }

    /// Closes the pool, waiting for all connections to close.
    /// Call before exit: SQLCipher's atexit cleanup races connections still closing.
    async fn close(&self) -> Result<(), SqliteStoreError> {
        self.db.close().await;
        Ok(())
    }
}

impl StateStore for SqliteStore {
    type StateStoreError = SqliteStoreError;

    async fn load_registration_data(
        &self,
    ) -> Result<Option<presage::manager::RegistrationData>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'registration'")
            .fetch_optional(&self.db)
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()
            .map_err(From::from)
    }

    async fn save_registration_data(
        &mut self,
        state: &presage::manager::RegistrationData,
    ) -> Result<(), Self::StateStoreError> {
        let value = serde_json::to_string(state)?;
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('registration', ?)",
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn load_settings(&self) -> Result<Option<Settings>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'settings'")
            .fetch_optional(&self.db)
            .await?
            .map(|value| serde_json::from_slice(&value))
            .transpose()
            .map_err(From::from)
    }

    async fn save_settings(&mut self, settings: &Settings) -> Result<(), Self::StateStoreError> {
        let value = serde_json::to_string(settings)?;
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('settings', ?)",
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn is_registered(&self) -> bool {
        self.load_registration_data().await.ok().flatten().is_some()
    }

    async fn set_aci_identity_key_pair(
        &self,
        key_pair: presage::libsignal_service::protocol::IdentityKeyPair,
    ) -> Result<(), Self::StateStoreError> {
        let key = IdentityType::Aci.identity_key_pair_key();
        let value = key_pair.serialize();
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            key,
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn set_pni_identity_key_pair(
        &self,
        key_pair: presage::libsignal_service::protocol::IdentityKeyPair,
    ) -> Result<(), Self::StateStoreError> {
        let key = IdentityType::Pni.identity_key_pair_key();
        let value = key_pair.serialize();
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES (?, ?)",
            key,
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn sender_certificate(&self) -> Result<Option<SenderCertificate>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'sender_certificate' LIMIT 1")
            .fetch_optional(&self.db)
            .await?
            .map(|value| SenderCertificate::deserialize(&value))
            .transpose()
            .map_err(From::from)
    }

    async fn save_sender_certificate(
        &self,
        certificate: &SenderCertificate,
    ) -> Result<(), Self::StateStoreError> {
        let value = certificate.serialized()?;
        query!(
            "INSERT OR REPLACE INTO kv (key, value) VALUES ('sender_certificate', ?)",
            value
        )
        .execute(&self.db)
        .await?;
        Ok(())
    }

    async fn fetch_master_key(&self) -> Result<Option<MasterKey>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'master_key' LIMIT 1")
            .fetch_optional(&self.db)
            .await?
            .map(|value| MasterKey::from_slice(&value))
            .transpose()
            .map_err(|_| SqliteStoreError::InvalidFormat)
    }

    async fn store_master_key(
        &self,
        master_key: Option<&MasterKey>,
    ) -> Result<(), Self::StateStoreError> {
        let value = master_key.map(|k| &k.inner[..]);
        if let Some(value) = value {
            query!(
                "INSERT OR REPLACE INTO kv (key, value) VALUES ('master_key', ?)",
                value
            )
            .execute(&self.db)
            .await?;
        } else {
            query!("DELETE FROM kv WHERE key = 'master_key'")
                .execute(&self.db)
                .await?;
        }
        Ok(())
    }

    async fn fetch_account_entropy_pool(
        &self,
    ) -> Result<Option<AccountEntropyPool>, Self::StateStoreError> {
        query_scalar!("SELECT value FROM kv WHERE key = 'account_entropy_pool' LIMIT 1")
            .fetch_optional(&self.db)
            .await?
            .map(|value| {
                AccountEntropyPool::from_str(
                    str::from_utf8(&value).map_err(|_| SqliteStoreError::InvalidFormat)?,
                )
                .map_err(|_| SqliteStoreError::InvalidFormat)
            })
            .transpose()
            .map_err(|_| SqliteStoreError::InvalidFormat)
    }

    async fn store_account_entropy_pool(
        &self,
        aep: Option<&AccountEntropyPool>,
    ) -> Result<(), Self::StateStoreError> {
        let value = aep.map(|k| k.to_string().into_bytes());
        if let Some(value) = value {
            query!(
                "INSERT OR REPLACE INTO kv (key, value) VALUES ('account_entropy_pool', ?)",
                value
            )
            .execute(&self.db)
            .await?;
        } else {
            query!("DELETE FROM kv WHERE key = 'account_entropy_pool'")
                .execute(&self.db)
                .await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use presage::libsignal_service::protocol::*;
    use presage::{
        libsignal_service::ServiceIdExt,
        model::groups::Group,
        store::{ContentsStore, StoriesStore},
    };
    use sqlx::AssertSqlSafe;
    use uuid::Uuid;

    use super::*;

    #[tokio::test]
    async fn close_closes_the_pool() -> Result<(), Box<dyn std::error::Error>> {
        let store = SqliteStore::open(":memory:", OnNewIdentity::Trust)
            .await
            .unwrap();
        let clone = store.clone();

        store.close().await?;

        assert!(clone.db.is_closed());
        Ok(())
    }

    #[derive(PartialEq, Eq)]
    enum TablesFilter {
        NonEmpty,
        Empty,
    }

    const IGNORE_TABLES: &[&str] = &["_sqlx_migrations", "sqlite_sequence"];

    async fn tables(
        store: &SqliteStore,
        filter: TablesFilter,
    ) -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let tables: Vec<String> = query_scalar("SELECT name FROM sqlite_schema WHERE type='table'")
            .fetch_all(&store.db)
            .await?;
        let mut non_empty = vec![];

        for t in tables {
            if IGNORE_TABLES.contains(&t.as_str()) {
                continue;
            }

            let count: u64 = query_scalar(AssertSqlSafe(format!("SELECT COUNT(*) FROM {t}")))
                .fetch_one(&store.db)
                .await?;
            if count > 0 && filter == TablesFilter::NonEmpty
                || count == 0 && filter == TablesFilter::Empty
            {
                non_empty.push(t);
            }
        }

        Ok(non_empty)
    }

    /// Add things to the tables here, to check clearing works.
    async fn fill_db(store: &mut SqliteStore) -> Result<(), Box<dyn std::error::Error>> {
        let uuid = Uuid::from_u128(1);
        let aci: ServiceId = presage::libsignal_service::protocol::Aci::from(uuid).into();
        let thread = presage::store::Thread::Contact(aci);
        let device_id = 1;
        let record = SessionRecord::new_fresh();
        let address = ProtocolAddress::new(aci.service_id_string(), device_id.try_into()?);
        let profile_key =
            presage::libsignal_service::zkgroup::profiles::ProfileKey { bytes: [0; 32] };
        let identity = IdentityKeyPair::generate(&mut rand::rng());

        store
            .store_master_key(Some(&MasterKey { inner: [0; 32] }))
            .await?;
        store
            .aci_protocol_store()
            .store_session(&address, &record)
            .await?;
        query("INSERT INTO sender_keys (address, device_id, identity, distribution_id, record) VALUES (1, 2, 'aci', 4, 5) ON CONFLICT DO UPDATE SET record = 5").execute(&store.db).await?; // Cannot construct SenderKeyRecord; insert directly into the DB.
        store
            .save_contact(&presage::model::contacts::Contact {
                uuid,
                phone_number: None,
                name: "".to_string(),
                verified: presage::proto::Verified {
                    destination_aci: None,
                    identity_key: Some(vec![]),
                    state: None,
                    null_message: None,
                    destination_aci_binary: None,
                },
                profile_key: vec![],
                expire_timer: 0,
                expire_timer_version: 0,
                inbox_position: 1,
                avatar: None,
            })
            .await?;
        store.upsert_profile_key(&uuid, profile_key).await?;
        store
            .save_profile(
                uuid,
                profile_key,
                presage::libsignal_service::Profile {
                    name: None,
                    about: None,
                    about_emoji: None,
                    avatar: None,
                    unrestricted_unidentified_access: false,
                },
                Utc::now(),
            )
            .await?;
        store
            .save_profile_avatar(uuid, profile_key, "", &vec![])
            .await?;
        store
            .save_group(
                [0; 32],
                Group {
                    title: "".to_string(),
                    avatar: "".to_string(),
                    disappearing_messages_timer: None,
                    access_control: None,
                    revision: 1,
                    members: vec![],
                    pending_members: vec![],
                    requesting_members: vec![],
                    invite_link_password: vec![],
                    description: None,
                },
            )
            .await?;
        store.save_group_avatar([0; 32], "", &vec![]).await?;
        store
            .save_message(
                &thread,
                presage::libsignal_service::content::Content {
                    metadata: presage::libsignal_service::content::Metadata {
                        sender: aci,
                        destination: aci,
                        sender_device: device_id.try_into().unwrap(),
                        pni_verified: None,
                        client_timestamp: Utc::now(),
                        server_timestamp: Utc::now(),
                        needs_receipt: false,
                        unidentified_sender: false,
                        was_plaintext: false,
                        server_guid: None,
                    },
                    body: presage::libsignal_service::content::ContentBody::NullMessage(
                        presage::proto::NullMessage { padding: None },
                    ),
                },
            )
            .await?;
        store
            .add_sticker_pack(&presage::store::StickerPack {
                id: vec![],
                key: vec![],
                manifest: presage::store::StickerPackManifest {
                    title: "".to_string(),
                    author: "".to_string(),
                    cover: None,
                    stickers: vec![],
                },
            })
            .await?;
        store
            .aci_protocol_store()
            .save_identity(&address, identity.identity_key())
            .await?;
        query("INSERT INTO pre_keys (id, identity, record) VALUES (1, 'aci', 3) ON CONFLICT DO UPDATE SET record = 3").execute(&store.db).await?; // Cannot construct pre keys; insert directly into the DB.
        query("INSERT INTO kyber_pre_keys (id, identity, record) VALUES (1, 'aci', 3) ON CONFLICT DO UPDATE SET record = 3").execute(&store.db).await?; // Cannot construct pre keys; insert directly into the DB.
        query("INSERT INTO signed_pre_keys (id, identity, record) VALUES (1, 'aci', 3) ON CONFLICT DO UPDATE SET record = 3").execute(&store.db).await?; // Cannot construct pre keys; insert directly into the DB.
        query("INSERT INTO base_keys_seen (kyber_pre_key_id, signed_pre_key_id, identity, base_key) VALUES (1, 1, 'aci', 4)").execute(&store.db).await?; // Cannot construct pre keys; insert directly into the DB.
        store.mark_group_left([0; 32]).await?;
        store.set_blocked(&thread, true).await?;
        store
            .set_blocked(&presage::store::Thread::Group([0; 32]), true)
            .await?;
        store
            .save_story(&presage::model::stories::Story {
                sender: aci.aci().unwrap(),
                timestamp: 0,
                message: presage::proto::StoryMessage {
                    profile_key: None,
                    group: None,
                    allows_replies: None,
                    body_ranges: vec![],
                    attachment: None,
                },
                viewed: false,
            })
            .await?;
        store.set_stories_hidden(&thread, true).await?;
        store
            .set_stories_hidden(&presage::store::Thread::Group([0; 32]), true)
            .await?;
        Ok(())
    }

    #[tokio::test]
    async fn clears_everything() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust)
            .await
            .unwrap();

        fill_db(&mut store).await?;

        let empty_tables = tables(&store, TablesFilter::Empty).await?;
        // If you got this test failure, add function calls to fill_db adding things to the mentioned tables.
        assert!(
            empty_tables.is_empty(),
            "Expected all tables being non-empty, but got empty tables: {empty_tables:#?}"
        );

        store.clear(ClearParams::everything()).await?;

        let non_empty_tables = tables(&store, TablesFilter::NonEmpty).await?;
        // If you got this test failure, you likely forgot removing a newly created table in the SqliteStore::clear function.
        assert!(
            non_empty_tables.is_empty(),
            "Expected all tables being empty, but got non-empty tables: {non_empty_tables:#?}"
        );

        Ok(())
    }

    #[tokio::test]
    async fn clears_nothing_on_default() -> Result<(), Box<dyn std::error::Error>> {
        let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust)
            .await
            .unwrap();

        fill_db(&mut store).await?;

        let empty_tables = tables(&store, TablesFilter::Empty).await?;
        // If you got this test failure, add function calls to fill_db adding things to the mentioned tables.
        assert!(
            empty_tables.is_empty(),
            "Expected all tables being non-empty, but got empty tables: {empty_tables:#?}"
        );

        store.clear(ClearParams::default()).await?;

        let empty_tables2 = tables(&store, TablesFilter::Empty).await?;
        assert!(
            empty_tables2.is_empty(),
            "Expected all tables being non-empty, but got empty tables: {empty_tables2:#?}"
        );

        Ok(())
    }
}
