#![deny(clippy::unwrap_used)]
#![deny(dead_code)]
#![deny(unused_variables)]

//! signal-rs - native-Rust Signal client. v0.1 ships the surface borg
//! needs to link as a secondary device, receive Signal envelopes (with
//! Note-to-Self filtering via `SyncMessage::Sent::destination`), and
//! send a 1:1 text message. Live network paths are wired in Phase 10.
//!
//! Public surface:
//! - [`Client`] - the primary entry; one per state directory.
//! - [`ClientStatus`] - identity-level snapshot returned by
//!   `Client::status` (account, device, ACI/PNI, link status, server
//!   linked-devices list).
//! - [`Envelope`] / [`SyncMessage`] / [`Recipient`] / [`ReceiptKind`] /
//!   [`ReadReceipt`] / [`AttachmentPointer`] - what `Client::receive`
//!   yields. JSON-serializable for line-delimited stdout consumption.
//! - [`DroppedEnvelope`] / [`DropSender`] - what `Client::dropped` yields:
//!   the inbound messages that could not be read.
//! - [`SqliteStore`] / [`Store`] / [`TxStore`] - storage backends.
//! - [`link`], [`finalize_link`], [`persist_provision_message`] -
//!   provisioning helpers; usable directly by consumers who drive
//!   `libsignal-net`'s `ProvisioningConnection` themselves.
//! - [`crypto`] - the ProvisioningCipher port + prekey helpers.

pub mod api;
pub mod attachment;
pub mod client;
pub mod config;
pub mod crypto;
pub mod dropped;
pub mod envelope;
pub mod link;
pub mod net;
pub mod storage;

pub use client::{Client, ClientStatus, OpenError, ReceiveError, SendError, StatusError};
pub use config::Config;
pub use dropped::{DropSender, DroppedEnvelope};
pub use envelope::{AttachmentPointer, Envelope, ReadReceipt, ReceiptKind, Recipient, SyncMessage};
pub use link::{LinkError, LinkOutcome, finalize_link, mark_linked, persist_provision_message, prepare_link_session};
pub use storage::{Identity, LinkStatus, SqliteStore, Store, StoreError, TxStore};
