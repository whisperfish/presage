use presage::{
    libsignal_service::prelude::phonenumber,
    model::groups::Group,
    proto::DataMessage,
    store::{ContentsStore, StateStore},
    Error, Manager,
};
use presage_store_sqlite::{OnNewIdentity, SqliteStore};

#[tokio::test]
async fn leaving_blocks_sends_to_cached_groups() -> Result<(), Box<dyn std::error::Error>> {
    let mut store = SqliteStore::open(":memory:", OnNewIdentity::Trust).await?;
    let registration = serde_json::json!({
        "signal_servers": "Staging",
        "phone_number": phonenumber::parse(None, "+12025550123")?,
        "uuid": "00000000-0000-0000-0000-000000000001",
        "password": "test",
        "registration_id": 1,
        "profile_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    });
    store
        .save_registration_data(&serde_json::from_str(&registration.to_string())?)
        .await?;
    let key = [7; 32];
    let group = |revision| Group {
        title: "group".into(),
        avatar: String::new(),
        disappearing_messages_timer: None,
        access_control: None,
        revision,
        members: vec![],
        pending_members: vec![],
        requesting_members: vec![],
        invite_link_password: vec![],
        description: None,
    };
    store.save_group(key, group(2)).await?;
    store.mark_group_left(key).await?;
    let mut manager = Manager::load_registered(store).await?;
    let result = manager
        .send_message_to_group(&key, DataMessage::default(), 10)
        .await;
    assert!(matches!(result, Err(Error::UnknownGroup)), "{result:?}");
    manager.store().save_group(key, group(4)).await?;
    assert!(!manager.store().is_group_left(key).await?);
    Ok(())
}
