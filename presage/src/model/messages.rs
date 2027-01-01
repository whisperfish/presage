use chrono::{DateTime, Utc};
use libsignal_service::{prelude::Content, protocol::ServiceId};

#[derive(Debug)]
pub enum Received {
    /// when the receive loop is empty, happens when opening the websocket for the first time
    /// once you're done synchronizing all pending messages for this registered client.
    QueueEmpty,

    // Failed to receive a message from the specified service ID.
    // A session reset with the contact may fix this.
    DecryptionError(ServiceId),

    /// Incoming decrypted message with metadata and content
    Content(Box<Content>),
}

pub struct MessageId {
    pub sender: ServiceId,
    pub timestamp: DateTime<Utc>,
}

impl From<&Content> for MessageId {
    fn from(value: &Content) -> Self {
        Self {
            sender: value.metadata.sender,
            timestamp: value.metadata.client_timestamp,
        }
    }
}
