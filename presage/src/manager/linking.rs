use futures::channel::{mpsc, oneshot};
use futures::{future, StreamExt};
use libsignal_service::configuration::SignalServers;
use libsignal_service::master_key::MasterKey;
use libsignal_service::prelude::PushService;
use libsignal_service::protocol::IdentityKeyPair;
use libsignal_service::provisioning::{
    link_device, NewDeviceRegistration, SecondaryDeviceProvisioning,
};
use libsignal_service::utils::phonenumber_from_signal;
use rand::{
    distr::{Alphanumeric, SampleString},
    rng, RngCore,
};
use tracing::{debug, info, warn};
use url::Url;

use crate::manager::registered::RegistrationData;
use crate::model::settings::Settings;
use crate::store::{ClearParams, Store};
use crate::{Error, Manager};

use super::Registered;

/// Manager state where it is possible to link a new secondary device
pub struct Linking;

impl<S: Store> Manager<S, Linking> {
    /// Links this client as a secondary device from the device used to register the account (usually a phone).
    /// The URL to present to the user will be sent in the channel given as the argument.
    /// Once linked, the groups listed in the account's Storage Service are saved in the store.
    ///
    /// ```no_run
    /// use futures::{channel::oneshot, future, StreamExt};
    /// use presage::libsignal_service::configuration::SignalServers;
    /// use presage::Manager;
    /// use presage::model::identity::OnNewIdentity;
    /// use presage_store_sqlite::SqliteStore;
    ///
    /// #[tokio::main]
    /// async fn main() -> Result<(), Box<dyn std::error::Error>> {
    ///     let store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
    ///
    ///     let (mut tx, mut rx) = oneshot::channel();
    ///     let (manager, err) = future::join(
    ///         Manager::link_secondary_device(
    ///             store,
    ///             SignalServers::Production,
    ///             "my-linked-client".into(),
    ///             tx,
    ///         ),
    ///         async move {
    ///             match rx.await {
    ///                 Ok(url) => println!("Show URL {} as QR code to user", url),
    ///                 Err(e) => println!("Error linking device: {}", e),
    ///             }
    ///         },
    ///     )
    ///     .await;
    ///
    ///     Ok(())
    /// }
    /// ```
    pub async fn link_secondary_device(
        mut store: S,
        signal_servers: SignalServers,
        device_name: String,
        provisioning_link_channel: oneshot::Sender<Url>,
    ) -> Result<Manager<S, Registered>, Error<S::Error>> {
        // clear the database: the moment we start the process, old API credentials are invalidated
        // and you won't be able to use this client anyways
        store.clear(ClearParams::everything()).await?;

        // generate a random alphanumeric 24 chars password
        let mut rng = rng();
        let password = Alphanumeric.sample_string(&mut rng, 24);

        // generate a 52 bytes signaling key
        let mut signaling_key = [0u8; 52];
        rng.fill_bytes(&mut signaling_key);

        let push_service = PushService::new(signal_servers, None, crate::USER_AGENT);

        let (tx, mut rx) = mpsc::channel(1);

        let (wait_for_qrcode_scan, registration_data) = future::join(
            link_device(
                &mut store.aci_protocol_store(),
                &mut store.pni_protocol_store(),
                &mut rng,
                push_service,
                &password,
                &device_name,
                tx,
            ),
            async move {
                if let Some(SecondaryDeviceProvisioning::Url(url)) = rx.next().await {
                    debug!("generating qrcode from provisioning link: {}", &url);
                    if provisioning_link_channel.send(url).is_err() {
                        return Err(Error::LinkingError);
                    }
                } else {
                    return Err(Error::LinkingError);
                }
                if let Some(SecondaryDeviceProvisioning::NewDeviceRegistration(data)) =
                    rx.next().await
                {
                    Ok(data)
                } else {
                    Err(Error::NoProvisioningMessageReceived)
                }
            },
        )
        .await;

        wait_for_qrcode_scan?;

        match registration_data {
            Ok(NewDeviceRegistration {
                phone_number,
                device_id,
                registration_id,
                pni_registration_id,
                service_ids,
                aci_private_key,
                aci_public_key,
                pni_private_key,
                pni_public_key,
                profile_key,
                account_entropy_pool,
                ephemeral_backup_key,
                read_receipts,
            }) => {
                let registration_data = RegistrationData {
                    signal_servers,
                    device_name: Some(device_name),
                    phone_number: phonenumber_from_signal(&phone_number),
                    service_ids,
                    password,
                    device_id: Some(device_id.into()),
                    registration_id,
                    pni_registration_id: Some(pni_registration_id),
                    profile_key,
                    ephemeral_backup_key,
                };

                store
                    .set_aci_identity_key_pair(IdentityKeyPair::new(
                        aci_public_key,
                        aci_private_key,
                    ))
                    .await?;
                store
                    .set_pni_identity_key_pair(IdentityKeyPair::new(
                        pni_public_key,
                        pni_private_key,
                    ))
                    .await?;
                store
                    .store_master_key(
                        account_entropy_pool
                            .as_ref()
                            .and_then(|aep| {
                                MasterKey::from_slice(aep.derive_svr_key().as_slice()).ok()
                            })
                            .as_ref(),
                    )
                    .await?;
                store
                    .store_account_entropy_pool(account_entropy_pool.as_ref())
                    .await?;

                store.save_registration_data(&registration_data).await?;
                info!(
                    "successfully registered device {}",
                    &registration_data.service_ids
                );

                let settings = Settings {
                    read_receipts: read_receipts.unwrap_or(Settings::default().read_receipts),
                    ..Default::default()
                };
                store.save_settings(&settings).await?;

                let registered = Registered::with_data(registration_data);
                *registered.settings.write().expect("settings lock poisoned") = settings;

                let manager = Manager {
                    store: store.clone(),
                    state: registered,
                };

                if let Err(error) = Box::pin(manager.sync_from_storage_service()).await {
                    warn!(%error, "failed to sync from the storage service");
                }

                Ok(manager)
            }
            Err(e) => {
                store.clear(ClearParams::everything()).await?;
                Err(e)
            }
        }
    }
}
