//! SAP BTP Destination Service client and destination model.
//!
//! Resolves destinations from:
//! 1. Cloud Foundry / MTA `destinations` environment variable ([`sap_btp_env::BtpEnvironment::destination`])
//! 2. SAP BTP Destination Service REST API (`GET {uri}/destination-configuration/v1/destinations/{name}`)
//!
//! Features:
//! - Configurable source precedence ([`ResolutionOrder`])
//! - Multi-tenant subdomain and `jwt-bearer` user token exchange via [`sap_btp_oauth::OAuthClient`]
//! - Concurrent `moka` caching keyed by `(name, subdomain, SHA-256(user_jwt))` with per-entry TTL
//!   derived from `authTokens[0].expires_in` (capped at 5 minutes)
//! - HTTP auth header injection via [`Destination::apply_auth_headers`]

pub mod client;
pub mod error;
pub mod model;

pub use client::{DestinationClient, DestinationOptions, ResolutionOrder};
pub use error::{DestinationError, Result};
pub use model::{
    AuthenticationType, Destination, DestinationAuthHeader, DestinationAuthToken, ProxyType,
};
