//! The WiFiman Wizard's Bluetooth protocol, without the Bluetooth.
//!
//! A caller subscribes to [`NOTIFY_CHARACTERISTIC`], gives each notification to a [`Session`], and
//! writes what it returns to [`WRITE_CHARACTERISTIC`]. Both characteristics must be looked up inside
//! [`SERVICE`]: the Wizard has another service that repeats their UUIDs. The
//! [protocol document](https://github.com/wowy/wifi-manwizard/blob/main/docs/protocol.md) covers the
//! rest.
//!
//! [`Decoder`], [`Request`] and [`parse_scan_results`] are what a [`Session`] is built from, for a
//! caller that needs something else, such as reading a recording. They leave the rules of a scan to
//! that caller.
//!
//! No `Debug` output or error text here holds a network's name or address, or the Wizard's. Public
//! fields do.
//!
//! Only the requests a scan needs exist here. Those that could harm a Wizard do not.

/// Compiles the README's example.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;

mod reply;
mod scan;
mod session;
mod wire;

pub use reply::{Stats, Version};
pub use scan::{AccessPoint, Akm, Cipher, ScanResults, Security, Width, parse_scan_results};
pub use session::{Batch, Event, Query, Session};
pub use wire::{Decoder, Error, Message, Request, write_pieces};

/// The service to connect to, which the Wizard also advertises.
pub const SERVICE: &str = "e0373cc2-d3bc-4eac-9c6e-423d0fe5d738";
/// The Wizard's messages, by notification.
pub const NOTIFY_CHARACTERISTIC: &str = "d587c47f-ac6e-4388-a31c-e6cd380ba043";
/// The host's messages, written with response in the pieces [`write_pieces`] makes.
pub const WRITE_CHARACTERISTIC: &str = "9280f26c-a56f-43ea-b769-d5d732e1ac67";
/// The advertisement's service data holding the 6-byte address that [`Session::new`] takes.
pub const ADDRESS_SERVICE_DATA: &str = "0000252a-0000-1000-8000-00805f9b34fb";
