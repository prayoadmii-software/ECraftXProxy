use anyhow::{Context, Result, bail};
use md5::{Digest, Md5};
use uuid::Uuid;

use super::{Cursor, write_ascii_string, write_varint};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NegotiatedProtocol {
    pub minecraft: u16,
    pub eagler: u16,
    pub auth_username: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LoginRequest {
    pub username: String,
    pub voice_capable: bool,
}

pub fn client_offered_eagler_protocol(payload: &[u8]) -> Option<u16> {
    let mut cursor = Cursor::new(payload);
    if cursor.read_u8().ok()? != 0x01 {
        return None;
    }
    match cursor.read_u8().ok()? {
        0x01 => Some(1),
        0x02 => {
            let count = cursor.read_u16().ok()? as usize;
            if count == 0 || count > 16 {
                return None;
            }
            (0..count)
                .filter_map(|_| cursor.read_u16().ok())
                .filter(|version| (2..=5).contains(version))
                .max()
        }
        _ => None,
    }
}

pub fn parse_client_protocol(
    payload: &[u8],
    configured_protocol: i32,
) -> Result<NegotiatedProtocol> {
    let mut cursor = Cursor::new(payload);
    if cursor.read_u8()? != 0x01 {
        bail!("unexpected Eaglercraft version packet");
    }

    let handshake_packet_version = cursor.read_u8()?;
    let (eagler, minecraft_protocols, auth_username) = match handshake_packet_version {
        0x01 => {
            let protocol = cursor.read_u8()? as u16;
            let _brand = cursor.read_ascii_string()?;
            let _version = cursor.read_ascii_string()?;
            cursor.finish()?;
            (1, vec![protocol], None)
        }
        0x02 => {
            let handshake_count = cursor.read_u16()? as usize;
            if handshake_count == 0 || handshake_count > 16 {
                bail!("invalid Eagler handshake protocol list");
            }
            let mut supported_handshakes = Vec::with_capacity(handshake_count);
            for _ in 0..handshake_count {
                let version = cursor.read_u16()?;
                if (2..=5).contains(&version) {
                    supported_handshakes.push(version);
                }
            }
            let eagler = supported_handshakes
                .into_iter()
                .max()
                .context("client does not support Eagler handshake protocols 2 through 5")?;

            let minecraft_count = cursor.read_u16()? as usize;
            if minecraft_count == 0 || minecraft_count > 16 {
                bail!("invalid Minecraft protocol list");
            }
            let mut minecraft_protocols = Vec::with_capacity(minecraft_count);
            for _ in 0..minecraft_count {
                minecraft_protocols.push(cursor.read_u16()?);
            }
            let _brand = cursor.read_ascii_string()?;
            let _version = cursor.read_ascii_string()?;
            let _client_auth = cursor.read_bool()?;
            let auth_username = cursor.read_ascii_string()?;
            cursor.finish()?;
            let auth_username = (!auth_username.is_empty()).then_some(auth_username);
            (eagler, minecraft_protocols, auth_username)
        }
        _ => bail!("unsupported Eaglercraft version packet"),
    };

    let selected = if configured_protocol == -1 {
        minecraft_protocols.into_iter().max()
    } else {
        let configured = configured_protocol as u16;
        minecraft_protocols.into_iter().find(|protocol| {
            *protocol == configured && (eagler != 1 || configured_protocol <= u8::MAX as i32)
        })
    };
    Ok(NegotiatedProtocol {
        minecraft: selected.context("no supported Minecraft protocol was offered by the client")?,
        eagler,
        auth_username,
    })
}

pub fn server_version_response(minecraft_protocol: u16, eagler_protocol: u16) -> Vec<u8> {
    let mut out = vec![0x02];
    if eagler_protocol == 1 {
        out.push(1);
        write_ascii_string(&mut out, "ECraftXProxy");
        write_ascii_string(&mut out, "1.0");
    } else {
        out.extend_from_slice(&eagler_protocol.to_be_bytes());
        out.extend_from_slice(&minecraft_protocol.to_be_bytes());
        write_ascii_string(&mut out, "ECraftXProxy");
        write_ascii_string(&mut out, "1.0");
    }
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    if eagler_protocol >= 5 {
        out.push(0);
    }
    out
}

#[cfg(test)]
pub fn parse_login_request(
    payload: &[u8],
    eagler_protocol: u16,
    auth_username: Option<&str>,
) -> Result<String> {
    Ok(parse_login_request_details(payload, eagler_protocol, auth_username)?.username)
}

pub fn parse_login_request_details(
    payload: &[u8],
    eagler_protocol: u16,
    auth_username: Option<&str>,
) -> Result<LoginRequest> {
    let mut cursor = Cursor::new(payload);
    if cursor.read_u8()? != 0x04 {
        bail!("expected an Eaglercraft login request");
    }
    let requested_username = cursor.read_ascii_string()?;
    let _requested_server = cursor.read_ascii_string()?;
    let password_length = cursor.read_u8()? as usize;
    cursor.skip(password_length)?;
    let mut voice_capable = false;
    if eagler_protocol >= 4 {
        let cookies_enabled = cursor.read_bool()?;
        let cookie_length = cursor.read_u8()? as usize;
        if cookies_enabled {
            cursor.skip(cookie_length)?;
        } else if cookie_length != 0 {
            bail!("disabled Eaglercraft login cookies have nonzero length");
        }
    }
    if eagler_protocol >= 5 {
        let capabilities = cursor.read_varint()?;
        let mut remaining = capabilities as u32;
        while remaining != 0 {
            let capability_id = remaining.trailing_zeros();
            let versions = cursor.read_varint()?;
            if capability_id == 1 && versions & 1 != 0 {
                voice_capable = true;
            }
            remaining &= remaining - 1;
        }
        let extended_count = cursor.read_u8()?;
        if extended_count > 32 {
            bail!("too many extended Eaglercraft capabilities");
        }
        for _ in 0..extended_count {
            cursor.skip(16)?;
            cursor.read_varint()?;
        }
    }
    cursor.finish()?;

    let username = auth_username.unwrap_or(&requested_username);
    if username.is_empty()
        || username.len() > 16
        || !username
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        bail!(
            "invalid Minecraft username {username:?} (must contain 1-16 ASCII letters, digits, or underscores)"
        );
    }
    Ok(LoginRequest {
        username: username.to_owned(),
        voice_capable,
    })
}

pub fn offline_uuid(username: &str) -> Uuid {
    let mut digest = Md5::digest(format!("OfflinePlayer:{username}").as_bytes());
    digest[6] = (digest[6] & 0x0f) | 0x30;
    digest[8] = (digest[8] & 0x3f) | 0x80;
    Uuid::from_bytes(digest.into())
}

pub fn server_allow_login(
    username: &str,
    uuid: Uuid,
    eagler_protocol: u16,
    voice_capable: bool,
) -> Vec<u8> {
    let mut out = vec![0x05, username.len() as u8];
    out.extend_from_slice(username.as_bytes());
    out.extend_from_slice(uuid.as_bytes());
    if eagler_protocol >= 5 {
        if voice_capable {
            write_varint(&mut out, 1 << 1);
            out.push(1);
            out.push(0);
        } else {
            out.extend_from_slice(&[0, 0]);
        }
    }
    out
}

pub fn server_finish_login() -> Vec<u8> {
    vec![0x09]
}

pub fn server_error(message: &str, eagler_protocol: Option<u16>) -> Vec<u8> {
    let bytes = message.as_bytes();
    let extended_length = eagler_protocol.is_some_and(|version| version >= 3);
    let length = bytes.len().min(if extended_length {
        u16::MAX as usize
    } else {
        u8::MAX as usize
    });
    let mut out = vec![0xff, 0x08];
    if extended_length {
        out.extend_from_slice(&(length as u16).to_be_bytes());
    } else {
        out.push(length as u8);
    }
    out.extend_from_slice(&bytes[..length]);
    out
}
