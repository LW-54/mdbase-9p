//! Standalone pure-Rust client SDK for `mdbase-connect` replicas.
//!
//! Designed with a portable, zero-I/O core (`--no-default-features`) covering `mdb-cbor/1`
//! framing, `Noise_IK` sessions, multiplexed RPCs, OAuth/crypto primitives, and an in-memory
//! [`MockReplica`](mock::MockReplica), while cleanly feature-gating OS-native transports
//! (`native-ipc`, `ws-relay`, `native-oauth`).

pub mod api;
pub mod auth;
pub mod carrier;
pub mod error;
pub mod mock;
pub mod session;
pub mod transport;
pub mod types;

pub use carrier::{ClientInfo, FrameChannel, MessageCarrier, NoiseClientSession, Prologue};
pub use error::{MdbaseError, Result};
pub use session::{CollectionClient, ConnectedSession, SessionConnector};
pub use transport::ConnectMode;
