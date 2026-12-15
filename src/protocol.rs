use anyhow::{Context, Result, bail};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use md5::{Digest, Md5};
use serde_json::Value;
use std::io::{Read, Write};
use uuid::Uuid;

const MAX_PACKET_SIZE: usize = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct BackendPacket {
    pub id: i32,
    pub body: Vec<u8>,
    pub data: Vec<u8>,
}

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

pub fn minecraft_handshake(protocol: u16, host: &str, port: u16) -> Vec<u8> {
    minecraft_handshake_state(protocol, host, port, 2)
}

pub fn minecraft_status_handshake(protocol: u16, host: &str, port: u16) -> Vec<u8> {
    minecraft_handshake_state(protocol, host, port, 1)
}

fn minecraft_handshake_state(protocol: u16, host: &str, port: u16, next_state: i32) -> Vec<u8> {
    let mut packet = vec![0x00];
    write_varint(&mut packet, i32::from(protocol));
    write_mc_string(&mut packet, host);
    packet.extend_from_slice(&port.to_be_bytes());
    write_varint(&mut packet, next_state);
    frame_packet(packet)
}

pub fn minecraft_status_request() -> Vec<u8> {
    frame_packet(vec![0x00])
}

pub fn parse_status_response(body: &[u8]) -> Result<Value> {
    let mut cursor = Cursor::new(body);
    let status_json = cursor.read_mc_string(MAX_PACKET_SIZE)?;
    cursor.finish()?;
    Ok(serde_json::from_str(&status_json)?)
}

pub fn parse_login_disconnect(body: &[u8]) -> Result<String> {
    let mut cursor = Cursor::new(body);
    let reason = cursor.read_mc_string(MAX_PACKET_SIZE)?;
    cursor.finish()?;
    Ok(reason)
}

pub fn minecraft_login_start(protocol: u16, username: &str) -> Vec<u8> {
    let mut packet = vec![0x00];
    write_mc_string(&mut packet, username);
    if protocol >= 761 {
        packet.extend_from_slice(offline_uuid(username).as_bytes());
    }
    frame_packet(packet)
}

pub fn minecraft_login_acknowledged(compression_threshold: Option<usize>) -> Vec<u8> {
    frame_client_packet(vec![0x03], compression_threshold)
}

pub fn minecraft_cookie_response(key: &str, compression_threshold: Option<usize>) -> Vec<u8> {
    let mut packet = vec![0x04];
    write_mc_string(&mut packet, key);
    packet.push(0);
    frame_client_packet(packet, compression_threshold)
}

pub fn frame_client_packet(packet: Vec<u8>, compression_threshold: Option<usize>) -> Vec<u8> {
    match compression_threshold {
        None => frame_packet(packet),
        Some(threshold) if packet.len() >= threshold => {
            let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
            encoder
                .write_all(&packet)
                .expect("writing to a Vec cannot fail");
            let compressed = encoder.finish().expect("writing to a Vec cannot fail");
            let mut body = Vec::new();
            write_varint(&mut body, packet.len() as i32);
            body.extend_from_slice(&compressed);
            frame_packet(body)
        }
        Some(_) => {
            let mut body = vec![0];
            body.extend_from_slice(&packet);
            frame_packet(body)
        }
    }
}

pub fn frame_packet(packet: Vec<u8>) -> Vec<u8> {
    let mut framed = Vec::with_capacity(packet.len() + 5);
    write_varint(&mut framed, packet.len() as i32);
    framed.extend(packet);
    framed
}

pub fn next_backend_packet(
    buffer: &mut Vec<u8>,
    compression_threshold: Option<usize>,
) -> Result<Option<BackendPacket>> {
    let Some((frame_length, prefix_length)) = peek_varint(buffer)? else {
        return Ok(None);
    };
    if frame_length < 0 || frame_length as usize > MAX_PACKET_SIZE {
        bail!("backend sent an invalid Minecraft packet length");
    }
    let frame_length = frame_length as usize;
    if buffer.len() < prefix_length + frame_length {
        return Ok(None);
    }
    let framed = buffer
        .drain(..prefix_length + frame_length)
        .collect::<Vec<_>>();
    let framed_data = &framed[prefix_length..];
    let data = match compression_threshold {
        Some(threshold) => {
            let (uncompressed_length, data_start) = read_varint(framed_data)?;
            if uncompressed_length < 0 || uncompressed_length as usize > MAX_PACKET_SIZE {
                bail!("backend sent an invalid compressed packet length");
            }
            if uncompressed_length == 0 {
                framed_data[data_start..].to_vec()
            } else {
                if (uncompressed_length as usize) < threshold {
                    bail!("backend compressed a packet below its configured threshold");
                }
                let decoder = ZlibDecoder::new(&framed_data[data_start..]);
                let mut decoded = Vec::with_capacity(uncompressed_length as usize);
                decoder
                    .take(MAX_PACKET_SIZE as u64 + 1)
                    .read_to_end(&mut decoded)?;
                if decoded.len() != uncompressed_length as usize {
                    bail!("backend sent an invalid compressed packet");
                }
                decoded
            }
        }
        None => framed_data.to_vec(),
    };
    let (id, id_length) = read_varint(&data)?;
    Ok(Some(BackendPacket {
        id,
        body: data[id_length..].to_vec(),
        data,
    }))
}

pub fn parse_login_cookie_request(body: &[u8]) -> Result<String> {
    let (length, prefix_length) = read_varint(body)?;
    if length < 0 || length as usize > 32767 {
        bail!("backend sent an invalid cookie key length");
    }
    let end = prefix_length
        .checked_add(length as usize)
        .context("cookie key length overflow")?;
    let key = std::str::from_utf8(
        body.get(prefix_length..end)
            .context("truncated cookie key from backend")?,
    )
    .context("cookie key from backend is not UTF-8")?;
    if end != body.len() {
        bail!("backend sent trailing data in cookie request");
    }
    Ok(key.to_owned())
}

pub fn parse_compression_threshold(body: &[u8]) -> Result<usize> {
    let (threshold, length) = read_varint(body)?;
    if threshold < 0 || length != body.len() {
        bail!("backend sent an invalid compression threshold");
    }
    Ok(threshold as usize)
}

pub fn write_varint(out: &mut Vec<u8>, mut value: i32) {
    loop {
        if value & !0x7f == 0 {
            out.push(value as u8);
            return;
        }
        out.push(((value & 0x7f) | 0x80) as u8);
        value = ((value as u32) >> 7) as i32;
    }
}

fn write_mc_string(out: &mut Vec<u8>, value: &str) {
    write_varint(out, value.len() as i32);
    out.extend_from_slice(value.as_bytes());
}

fn write_ascii_string(out: &mut Vec<u8>, value: &str) {
    let bytes = value.as_bytes();
    let length = bytes.len().min(u8::MAX as usize);
    out.push(length as u8);
    out.extend_from_slice(&bytes[..length]);
}

struct Cursor<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, offset: 0 }
    }

    fn read_u8(&mut self) -> Result<u8> {
        let value = *self
            .data
            .get(self.offset)
            .context("truncated Eaglercraft version packet")?;
        self.offset += 1;
        Ok(value)
    }

    fn read_u16(&mut self) -> Result<u16> {
        let first = self.read_u8()?;
        let second = self.read_u8()?;
        Ok(u16::from_be_bytes([first, second]))
    }

    fn read_bool(&mut self) -> Result<bool> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => bail!("invalid boolean in Eaglercraft version packet"),
        }
    }

    fn read_ascii_string(&mut self) -> Result<String> {
        let length = self.read_u8()? as usize;
        let end = self
            .offset
            .checked_add(length)
            .context("Eaglercraft string length overflow")?;
        let bytes = self
            .data
            .get(self.offset..end)
            .context("truncated Eaglercraft string")?;
        if !bytes.is_ascii() {
            bail!("expected an ASCII string in Eaglercraft version packet");
        }
        self.offset = end;
        Ok(std::str::from_utf8(bytes)?.to_owned())
    }

    fn read_mc_string(&mut self, max_length: usize) -> Result<String> {
        let length = self.read_varint()?;
        if length < 0 || length as usize > max_length {
            bail!("invalid Minecraft string length");
        }
        let end = self
            .offset
            .checked_add(length as usize)
            .context("Minecraft string length overflow")?;
        let bytes = self
            .data
            .get(self.offset..end)
            .context("truncated Minecraft string")?;
        self.offset = end;
        Ok(std::str::from_utf8(bytes)?.to_owned())
    }

    fn read_varint(&mut self) -> Result<i32> {
        let mut result = 0u32;
        for index in 0..5 {
            let byte = self.read_u8()?;
            result |= ((byte & 0x7f) as u32) << (index * 7);
            if byte & 0x80 == 0 {
                return Ok(result as i32);
            }
        }
        bail!("VarInt is longer than five bytes")
    }

    fn skip(&mut self, length: usize) -> Result<()> {
        let end = self
            .offset
            .checked_add(length)
            .context("packet length overflow")?;
        if end > self.data.len() {
            bail!("truncated Eaglercraft packet");
        }
        self.offset = end;
        Ok(())
    }

    fn finish(&self) -> Result<()> {
        if self.offset != self.data.len() {
            bail!("unexpected trailing bytes in Eaglercraft version packet");
        }
        Ok(())
    }
}

pub(crate) fn read_varint(data: &[u8]) -> Result<(i32, usize)> {
    let mut result = 0u32;
    for index in 0..5 {
        let byte = *data.get(index).context("truncated VarInt")?;
        result |= ((byte & 0x7f) as u32) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok((result as i32, index + 1));
        }
    }
    bail!("VarInt is longer than five bytes")
}

fn peek_varint(data: &[u8]) -> Result<Option<(i32, usize)>> {
    let mut result = 0u32;
    for index in 0..5 {
        let Some(byte) = data.get(index).copied() else {
            return Ok(None);
        };
        result |= ((byte & 0x7f) as u32) << (index * 7);
        if byte & 0x80 == 0 {
            return Ok(Some((result as i32, index + 1)));
        }
    }
    bail!("VarInt is longer than five bytes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_negotiates_the_configured_protocol() {
        assert_eq!(&server_version_response(777, 5)[..5], &[0x02, 0, 5, 3, 9]);
        for eagler_protocol in [2, 3, 4] {
            let response = server_version_response(776, eagler_protocol);
            assert_eq!(&response[..5], &[0x02, 0, eagler_protocol as u8, 3, 8]);
            assert_eq!(response.len(), server_version_response(776, 3).len());
        }
        assert_eq!(&server_version_response(776, 3)[..5], &[0x02, 0, 3, 3, 8]);
        assert_eq!(server_version_response(777, 5).last(), Some(&0));
        assert_eq!(server_version_response(47, 1)[..2], [0x02, 1]);
        for eagler_protocol in [3, 4, 5] {
            assert_eq!(
                server_error("bad", Some(eagler_protocol)),
                [0xff, 0x08, 0, 3, b'b', b'a', b'd']
            );
        }
        for eagler_protocol in [1, 2] {
            assert_eq!(
                server_error("bad", Some(eagler_protocol)),
                [0xff, 0x08, 3, b'b', b'a', b'd']
            );
        }
    }

    #[test]
    fn auto_protocol_uses_highest_client_protocol_and_config_can_pin_one() {
        let mut hello = vec![0x01, 0x02];
        hello.extend_from_slice(&5u16.to_be_bytes());
        for version in [1u16, 2, 3, 4, 5] {
            hello.extend_from_slice(&version.to_be_bytes());
        }
        hello.extend_from_slice(&2u16.to_be_bytes());
        for version in [776u16, 777] {
            hello.extend_from_slice(&version.to_be_bytes());
        }
        write_ascii_string(&mut hello, "Eaglercraft");
        write_ascii_string(&mut hello, "26.3");
        hello.extend_from_slice(&[0, 0]);

        assert_eq!(
            parse_client_protocol(&hello, -1).unwrap(),
            NegotiatedProtocol {
                minecraft: 777,
                eagler: 5,
                auth_username: None
            }
        );
        assert_eq!(client_offered_eagler_protocol(&hello), Some(5));
        assert_eq!(parse_client_protocol(&hello, 776).unwrap().minecraft, 776);
        assert!(parse_client_protocol(&hello, 47).is_err());
    }

    #[test]
    fn supports_legacy_handshake_version_one() {
        let mut hello = vec![0x01, 0x01, 47];
        write_ascii_string(&mut hello, "Eaglercraft");
        write_ascii_string(&mut hello, "1.8");
        assert_eq!(
            parse_client_protocol(&hello, -1).unwrap(),
            NegotiatedProtocol {
                minecraft: 47,
                eagler: 1,
                auth_username: None
            }
        );
    }

    #[test]
    fn reads_authenticated_username_from_initial_handshake() {
        let mut hello = vec![0x01, 0x02];
        hello.extend_from_slice(&1u16.to_be_bytes());
        hello.extend_from_slice(&5u16.to_be_bytes());
        hello.extend_from_slice(&1u16.to_be_bytes());
        hello.extend_from_slice(&777u16.to_be_bytes());
        write_ascii_string(&mut hello, "Incari");
        write_ascii_string(&mut hello, "1.0");
        hello.push(0);
        write_ascii_string(&mut hello, "PrayoadMii");

        let protocol = parse_client_protocol(&hello, -1).unwrap();
        assert_eq!(protocol.eagler, 5);
        assert_eq!(protocol.auth_username.as_deref(), Some("PrayoadMii"));
    }

    #[test]
    fn parses_login_requests_for_all_handshake_versions() {
        for eagler_protocol in 1..=5 {
            let mut request = vec![0x04];
            write_ascii_string(&mut request, "Player");
            write_ascii_string(&mut request, "default");
            request.push(0);
            if eagler_protocol >= 4 {
                request.extend_from_slice(&[0, 0]);
            }
            if eagler_protocol >= 5 {
                request.extend_from_slice(&[0, 0]);
            }
            assert_eq!(
                parse_login_request(&request, eagler_protocol, None).unwrap(),
                "Player"
            );
        }

        let mut invalid_username = vec![0x04];
        write_ascii_string(&mut invalid_username, "!");
        write_ascii_string(&mut invalid_username, "default");
        invalid_username.push(0);
        assert!(parse_login_request(&invalid_username, 1, None).is_err());
    }

    #[test]
    fn uses_handshake_username_when_login_request_name_is_empty() {
        let mut request = vec![0x04];
        write_ascii_string(&mut request, "");
        write_ascii_string(&mut request, "default");
        request.push(0);
        assert_eq!(
            parse_login_request(&request, 3, Some("IncariPlayer")).unwrap(),
            "IncariPlayer"
        );
    }

    #[test]
    fn parses_vanilla_server_status_json() {
        let json = br#"{"description":"Hello","players":{"online":2,"max":10}}"#;
        let mut packet = Vec::new();
        write_varint(&mut packet, json.len() as i32);
        packet.extend_from_slice(json);
        let parsed = parse_status_response(&packet).unwrap();
        assert_eq!(parsed["description"], "Hello");
        assert_eq!(parsed["players"]["online"], 2);
    }

    #[test]
    fn reads_backend_login_disconnect_reason() {
        let reason = r#"{"text":"This server is full"}"#;
        let mut body = Vec::new();
        write_mc_string(&mut body, reason);
        assert_eq!(parse_login_disconnect(&body).unwrap(), reason);
        assert!(parse_login_disconnect(&[1]).is_err());
    }

    #[test]
    fn builds_protocol_777_handshake_and_uuid_login_start() {
        let handshake = minecraft_handshake(777, "play.example", 25565);
        let (frame_len, prefix_len) = read_varint(&handshake).unwrap();
        let (packet_id, id_len) = read_varint(&handshake[prefix_len..]).unwrap();
        assert_eq!(frame_len as usize, handshake.len() - prefix_len);
        assert_eq!(packet_id, 0);
        assert_eq!(id_len, 1);
        let login = minecraft_login_start(777, "Player");
        let (frame_len, prefix_len) = read_varint(&login).unwrap();
        assert_eq!(frame_len as usize, login.len() - prefix_len);
        assert_eq!(login.len(), prefix_len + 1 + 1 + 6 + 16);
    }

    #[test]
    fn packet_decoder_handles_tcp_fragmentation_and_compression() {
        let original = vec![0x02, 1, 2, 3, 4];
        let framed = frame_client_packet(original.clone(), Some(1));
        let mut input = framed[..2].to_vec();
        assert!(next_backend_packet(&mut input, Some(1)).unwrap().is_none());
        input.extend_from_slice(&framed[2..]);
        let decoded = next_backend_packet(&mut input, Some(1)).unwrap().unwrap();
        assert_eq!(decoded.id, 2);
        assert_eq!(decoded.data, original);
        assert!(input.is_empty());
    }

    #[test]
    fn reads_extended_client_packet_ids_for_diagnostics() {
        assert_eq!(read_varint(&[0xee, 0x03]).unwrap(), (494, 2));
    }

    #[test]
    fn derives_minecraft_offline_uuid() {
        assert_eq!(
            offline_uuid("Notch").to_string(),
            "b50ad385-829d-3141-a216-7e7d7539ba7f"
        );
    }
}

#[test]
fn negotiates_eagler_v5_voice_capability() {
    let mut request = vec![0x04];
    write_ascii_string(&mut request, "Player");
    write_ascii_string(&mut request, "default");
    request.extend_from_slice(&[0, 0, 0]);
    write_varint(&mut request, 1 << 1);
    write_varint(&mut request, 1);
    request.push(0);

    let login = parse_login_request_details(&request, 5, None).unwrap();
    assert_eq!(login.username, "Player");
    assert!(login.voice_capable);
    assert!(
        server_allow_login("Player", Uuid::nil(), 5, login.voice_capable).ends_with(&[2, 1, 0])
    );
}
