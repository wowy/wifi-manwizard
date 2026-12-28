//! The replies that say what a Wizard is and how it is doing.

use serde::Deserialize;

use crate::Error;

/// The reply to [`crate::Request::Version`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[non_exhaustive]
pub struct Version {
    /// The API's version. Only `1.0` has been seen, and Ubiquiti's app takes no other.
    #[serde(rename = "apiVersion")]
    pub api: String,
    /// The firmware's version, such as `1.9.0`.
    #[serde(rename = "fwv")]
    pub firmware: String,
}

impl Version {
    /// Read the body of the response.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] when either version is missing.
    pub fn parse(body: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(body).map_err(|_| Error::Json("version"))
    }
}

/// The reply to [`crate::Request::Stats`]. A field is `None` when the Wizard did not send it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase")]
#[non_exhaustive]
pub struct Stats {
    /// Its battery's charge, in percent.
    pub battery: Option<u8>,
    /// Whether it calls its battery low.
    pub is_low_battery: Option<bool>,
    /// What its battery is doing. Only `charging` has been seen.
    pub charging_state: Option<String>,
    /// What it runs on. Only `pluggedIn` has been seen.
    pub power_source: Option<String>,
    /// How long it has been on, in milliseconds.
    #[serde(rename = "uptime")]
    pub uptime_ms: Option<u64>,
}

impl Stats {
    /// Read the body of the response.
    ///
    /// # Errors
    ///
    /// [`Error::Json`] when it is not an object, or a field is not the type expected.
    pub fn parse(body: &[u8]) -> Result<Self, Error> {
        serde_json::from_slice(body).map_err(|_| Error::Json("stats"))
    }
}
