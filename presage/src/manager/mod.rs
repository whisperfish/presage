//! Signal manager and its states

mod account_keys;
mod confirmation;
mod keep;
mod linking;
mod registered;
mod registration;
mod settings;

use std::fmt;

pub use self::account_keys::AccountKeys;
pub use self::confirmation::Confirmation;
pub use self::keep::{keep, keep_profile_key, Kept};
pub use self::linking::Linking;
pub use self::registered::{
    Registered, RegistrationData, RegistrationType, Services, TransferArchive,
    LONG_TEXT_CONTENT_TYPE,
};
pub use self::registration::{Registration, RegistrationOptions};

/// Signal manager
///
/// The manager is parametrized over the [`crate::store::Store`] which stores the configuration, keys and
/// optionally messages; and over the type state which describes what is the current state of the
/// manager: in registration, linking, TODO
///
/// Depending on the state specific methods are available or not.
#[derive(Clone)]
pub struct Manager<Store, State> {
    /// Implementation of a metadata and messages store
    store: Store,
    /// Part of the manager which is persisted in the store.
    state: State,
}

#[cfg(test)]
#[allow(dead_code)]
fn assert_registered_manager_is_send<S: Send>() {
    fn check_send<T: Send>() {}
    check_send::<Manager<S, Registered>>();
}

impl<Store, State: fmt::Debug> fmt::Debug for Manager<Store, State> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manager")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managers_are_send_sync() {
        fn is_send_sync<T: Send + Sync>() {}

        // Store trait has Send + Sync as super-trait, test States only
        is_send_sync::<Manager<(), Confirmation>>();
        is_send_sync::<Manager<(), Linking>>();
        is_send_sync::<Manager<(), Registration>>();
        is_send_sync::<Manager<(), Registered>>();
    }
}
