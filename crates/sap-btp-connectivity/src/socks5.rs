//! SAP Cloud Connector SOCKS5 custom authentication method (`0x80`) handshake.
//!
//! Implements the exact wire protocol required by SAP BTP Connectivity Service for
//! tunneling arbitrary TCP traffic (HANA SQL, RFC, Redis, HTTP, etc.) to on-premise
//! systems exposed via SAP Cloud Connector:
//!
//! 1. **Greeting**: `[0x05, 0x01, 0x80]` -> expects `[0x05, 0x80]`
//! 2. **SAP Auth Sub-negotiation**:
//!    `[0x01]` + `u32::to_be_bytes(jwt.len())` + `jwt.as_bytes()` + `[location_id.len() as u8]` + `location_id.as_bytes()`
//!    -> expects `[0x01, 0x00]`
//! 3. **SOCKS5 CONNECT**:
//!    `[0x05, 0x01, 0x00, 0x03, host_len, ...host_bytes, port_hi, port_lo]`
//!    -> parses reply header and bind address (IPv4 `0x01`, Domain `0x03`, IPv6 `0x04`),
//!    asserting reply code `0x00`

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{ConnectivityError, Result};

/// SOCKS protocol version 5.
pub const SOCKS5_VERSION: u8 = 0x05;

/// SAP Cloud Connector custom JWT + Location ID authentication method identifier.
pub const SAP_AUTH_METHOD: u8 = 0x80;

/// SAP custom authentication sub-negotiation version byte.
pub const SAP_AUTH_SUBNEG_VERSION: u8 = 0x01;

/// SOCKS5 CONNECT command byte.
pub const SOCKS5_CMD_CONNECT: u8 = 0x01;

/// SOCKS5 address type: IPv4 (4 bytes).
pub const SOCKS5_ATYP_IPV4: u8 = 0x01;

/// SOCKS5 address type: Domain name (1-byte length prefix + bytes).
pub const SOCKS5_ATYP_DOMAIN: u8 = 0x03;

/// SOCKS5 address type: IPv6 (16 bytes).
pub const SOCKS5_ATYP_IPV6: u8 = 0x04;

/// Perform the SAP Cloud Connector SOCKS5 `0x80` authentication and CONNECT handshake
/// over an already-connected proxy [`TcpStream`].
///
/// Upon returning `Ok(())`, all SOCKS5 framing bytes have been consumed and `stream`
/// is a live transparent TCP tunnel to `target_host:target_port`.
pub async fn perform_handshake(
    stream: &mut TcpStream,
    target_host: &str,
    target_port: u16,
    jwt: &str,
    location_id: Option<&str>,
) -> Result<()> {
    if jwt.is_empty() {
        return Err(ConnectivityError::Config(
            "connectivity proxy JWT must not be empty".into(),
        ));
    }
    if target_host.is_empty() {
        return Err(ConnectivityError::Config(
            "SOCKS5 target host must not be empty".into(),
        ));
    }

    let jwt_bytes = jwt.as_bytes();
    let jwt_len = u32::try_from(jwt_bytes.len())
        .map_err(|_| ConnectivityError::Config("connectivity JWT exceeds u32::MAX bytes".into()))?;

    let loc_bytes = location_id.unwrap_or("").as_bytes();
    let loc_len = u8::try_from(loc_bytes.len()).map_err(|_| {
        ConnectivityError::Config("Cloud Connector location ID exceeds 255 bytes".into())
    })?;

    let host_bytes = target_host.as_bytes();
    let host_len = u8::try_from(host_bytes.len())
        .map_err(|_| ConnectivityError::Config("SOCKS5 target host exceeds 255 bytes".into()))?;

    // Step 1: SOCKS5 Greeting offering SAP custom authentication method 0x80.
    let greeting = [SOCKS5_VERSION, 0x01, SAP_AUTH_METHOD];
    stream.write_all(&greeting).await?;
    stream.flush().await?;

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != SOCKS5_VERSION {
        return Err(ConnectivityError::Socks5Protocol(format!(
            "unexpected SOCKS version in greeting reply: 0x{:02x}",
            method_reply[0]
        )));
    }
    if method_reply[1] != SAP_AUTH_METHOD {
        return Err(ConnectivityError::Socks5Protocol(format!(
            "proxy did not accept SAP auth method 0x80 (server replied 0x{:02x})",
            method_reply[1]
        )));
    }

    // Step 2: SAP custom authentication sub-negotiation.
    let mut auth_req = Vec::with_capacity(1 + 4 + jwt_bytes.len() + 1 + loc_bytes.len());
    auth_req.push(SAP_AUTH_SUBNEG_VERSION);
    auth_req.extend_from_slice(&jwt_len.to_be_bytes());
    auth_req.extend_from_slice(jwt_bytes);
    auth_req.push(loc_len);
    auth_req.extend_from_slice(loc_bytes);
    stream.write_all(&auth_req).await?;
    stream.flush().await?;

    let mut auth_reply = [0u8; 2];
    stream.read_exact(&mut auth_reply).await?;
    if auth_reply[0] != SAP_AUTH_SUBNEG_VERSION {
        return Err(ConnectivityError::Socks5Protocol(format!(
            "unexpected SAP auth sub-negotiation version: 0x{:02x}",
            auth_reply[0]
        )));
    }
    if auth_reply[1] != 0x00 {
        return Err(ConnectivityError::Socks5AuthFailed {
            status: auth_reply[1],
        });
    }

    // Step 3: SOCKS5 CONNECT request using ATYP = Domain (0x03).
    let mut connect_req = Vec::with_capacity(4 + 1 + host_bytes.len() + 2);
    connect_req.extend_from_slice(&[
        SOCKS5_VERSION,
        SOCKS5_CMD_CONNECT,
        0x00,
        SOCKS5_ATYP_DOMAIN,
        host_len,
    ]);
    connect_req.extend_from_slice(host_bytes);
    connect_req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&connect_req).await?;
    stream.flush().await?;

    // Parse SOCKS5 CONNECT reply header: [VER, REP, RSV, ATYP].
    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[0] != SOCKS5_VERSION {
        return Err(ConnectivityError::Socks5Protocol(format!(
            "unexpected SOCKS version in CONNECT reply: 0x{:02x}",
            reply_hdr[0]
        )));
    }
    if reply_hdr[1] != 0x00 {
        return Err(ConnectivityError::Socks5ConnectFailed {
            code: reply_hdr[1],
            message: reply_description(reply_hdr[1]),
        });
    }

    // Consume BND.ADDR and BND.PORT according to ATYP so zero framing bytes remain.
    match reply_hdr[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut bind_tail = [0u8; 4 + 2];
            stream.read_exact(&mut bind_tail).await?;
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut bind_tail = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut bind_tail).await?;
        }
        SOCKS5_ATYP_IPV6 => {
            let mut bind_tail = [0u8; 16 + 2];
            stream.read_exact(&mut bind_tail).await?;
        }
        other => {
            return Err(ConnectivityError::Socks5Protocol(format!(
                "unsupported SOCKS5 address type in CONNECT reply: 0x{other:02x}"
            )));
        }
    }

    Ok(())
}

/// Human-readable description for standard RFC 1928 SOCKS5 reply codes.
#[must_use]
pub const fn reply_description(code: u8) -> &'static str {
    match code {
        0x00 => "succeeded",
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown SOCKS5 reply code",
    }
}
