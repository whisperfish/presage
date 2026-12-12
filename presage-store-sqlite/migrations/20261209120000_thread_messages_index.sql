CREATE INDEX IF NOT EXISTS thread_messages_thread_ts_sender
  ON thread_messages (thread_id, ts, sender_service_id);
