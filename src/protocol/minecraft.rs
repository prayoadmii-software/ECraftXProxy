use anyhow::{Context, Result, bail};
use flate2::{Compression, read::ZlibDecoder, write::ZlibEncoder};
use serde_json::Value;
use std::io::{Read, Write};

use super::{
    Cursor, MAX_PACKET_SIZE, offline_uuid, peek_varint, read_varint, write_mc_string, write_varint,
};

#[derive(Debug)]
pub struct BackendPacket {
    pub id: i32,
    pub body: Vec<u8>,
    pub data: Vec<u8>,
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
