//! What [`crate::Client::dropped`] yields: the inbound messages the receive
//! loop could not read. Without it a consumer sees only silence, which is also
//! what an idle account looks like.

use serde::{Deserialize, Serialize};

/// Who sent a message that was dropped. The id itself is left out: a consumer
/// needs to know whether its own account is affected, not who else writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DropSender {
    /// Another device of this account: the phone's syncs, Note to Self included.
    OwnAccount,
    Peer,
    /// The message failed before its sender could be read.
    Unknown,
}

/// One dropped message. The server redelivers most of them on every connect,
/// so the same one can be reported many times; `sent_at_ms` stays the same.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DroppedEnvelope {
    pub sender: DropSender,
    /// The sender's clock, `0` when the envelope itself did not decode.
    pub sent_at_ms: u64,
    pub reason: String,
}
