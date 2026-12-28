//! The WiFiman Wizard's Bluetooth protocol, without the Bluetooth.
//!
//! A caller subscribes to [`NOTIFY_CHARACTERISTIC`], feeds each notification to a [`Decoder`], and
//! writes what [`Request::encode`] returns to [`WRITE_CHARACTERISTIC`]. `docs/protocol.md` is the
//! protocol. Both characteristics must be looked up inside [`SERVICE`]: the Wizard has another
//! service that repeats their UUIDs.
//!
//! Only the requests a scan needs exist here. Those that could harm a Wizard do not.

/// Compiles the README's example.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod scan;
mod wire;

pub use scan::{AccessPoint, Akm, ScanResults, Width, parse_scan_results};
pub use wire::{Decoder, Error, Message, Request};

/// The service to connect to, which the Wizard also advertises.
pub const SERVICE: &str = "e0373cc2-d3bc-4eac-9c6e-423d0fe5d738";
/// The Wizard's messages, by notification.
pub const NOTIFY_CHARACTERISTIC: &str = "d587c47f-ac6e-4388-a31c-e6cd380ba043";
/// The host's messages, written with response in pieces of at most `min(MTU - 3, 512)` bytes.
pub const WRITE_CHARACTERISTIC: &str = "9280f26c-a56f-43ea-b769-d5d732e1ac67";
/// The advertisement's service data holding the 6-byte address that [`Request::encode`] takes.
pub const ADDRESS_SERVICE_DATA: &str = "0000252a-0000-1000-8000-00805f9b34fb";
