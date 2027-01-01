use anyhow::{Context, Result, bail};
#[cfg(test)]
use uuid::Uuid;

mod eagler;
mod minecraft;

pub use eagler::*;
pub use minecraft::*;

const MAX_PACKET_SIZE: usize = 2 * 1024 * 1024;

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