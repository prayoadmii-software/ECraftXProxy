use anyhow::{Context, Result, bail};
use std::collections::HashSet;
use uuid::Uuid;

use super::{EAGLER_INJECTED_MESSAGE_MARKER, protocol};

pub(super) const EAGLER_PROFILE_DATA_PACKET: u8 = 0x07;
pub(super) const MAX_EAGLER_PROFILE_DATA_ENTRIES: usize = 8;
pub(super) const EAGLER_CUSTOM_SKIN_SIZE: usize = 12_288;
pub(super) const EAGLER_CUSTOM_CAPE_SIZE: usize = 1_173;

#[derive(Clone)]
pub(super) struct EaglerPlayerTextures {
    pub(super) skin: EaglerSkin,
    pub(super) cape: EaglerCape,
}

#[derive(Clone)]
pub(super) enum EaglerSkin {
    Preset(i32),
    Custom { model_id: u8, pixels: Vec<u8> },
}

#[derive(Clone)]
pub(super) enum EaglerCape {
    Preset(i32),
    Custom(Vec<u8>),
}

impl EaglerPlayerTextures {
    pub(super) fn default_for(uuid: &Uuid) -> Self {
        Self {
            skin: EaglerSkin::Preset(default_eagler_skin_id(uuid.as_bytes())),
            cape: EaglerCape::Preset(0),
        }
    }

    pub(super) fn skin_response(&self, request_id: i32) -> Vec<u8> {
        match &self.skin {
            EaglerSkin::Preset(skin_id) => {
                let mut response = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x01];
                protocol::write_varint(&mut response, request_id);
                protocol::write_varint(&mut response, *skin_id);
                response
            }
            EaglerSkin::Custom { model_id, pixels } => {
                let mut response = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x02];
                protocol::write_varint(&mut response, request_id);
                response.push(*model_id);
                response.extend_from_slice(pixels);
                response
            }
        }
    }

    pub(super) fn cape_response(&self, request_id: i32) -> Vec<u8> {
        match &self.cape {
            EaglerCape::Preset(cape_id) => {
                let mut response = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x03];
                protocol::write_varint(&mut response, request_id);
                protocol::write_varint(&mut response, *cape_id);
                response
            }
            EaglerCape::Custom(pixels) => {
                let mut response = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x04];
                protocol::write_varint(&mut response, request_id);
                response.extend_from_slice(pixels);
                response
            }
        }
    }

    pub(super) fn texture_response(&self, request_id: i32) -> Vec<u8> {
        let mut response = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x05];
        protocol::write_varint(&mut response, request_id);
        let skin_id = match &self.skin {
            EaglerSkin::Preset(skin_id) => *skin_id,
            EaglerSkin::Custom { model_id, .. } => -i32::from(*model_id) - 1,
        };
        let cape_id = match &self.cape {
            EaglerCape::Preset(cape_id) => *cape_id,
            EaglerCape::Custom(_) => -1,
        };
        protocol::write_varint(&mut response, skin_id);
        protocol::write_varint(&mut response, cape_id);
        if let EaglerSkin::Custom { pixels, .. } = &self.skin {
            response.extend_from_slice(pixels);
        }
        if let EaglerCape::Custom(pixels) = &self.cape {
            response.extend_from_slice(pixels);
        }
        response
    }
}

pub(super) fn parse_eagler_v5_profile_data(
    payload: &[u8],
    uuid: Uuid,
    textures: &mut EaglerPlayerTextures,
    seen_keys: &mut HashSet<Vec<u8>>,
) -> Result<()> {
    if payload.first() != Some(&EAGLER_PROFILE_DATA_PACKET) {
        bail!("expected an Eagler profile-data packet");
    }
    let count = *payload
        .get(1)
        .context("missing Eagler profile-data entry count")? as usize;
    let bundled_error = if count <= MAX_EAGLER_PROFILE_DATA_ENTRIES {
        let mut bundled_textures = textures.clone();
        let mut bundled_keys = seen_keys.clone();
        match parse_eagler_profile_data_entries(
            payload,
            2,
            count,
            &uuid,
            &mut bundled_textures,
            &mut bundled_keys,
        ) {
            Ok(()) => {
                *textures = bundled_textures;
                *seen_keys = bundled_keys;
                return Ok(());
            }
            Err(error) => error,
        }
    } else {
        anyhow::Error::msg(format!(
            "Eagler profile-data entry count exceeds {MAX_EAGLER_PROFILE_DATA_ENTRIES}"
        ))
    };

    let mut legacy_textures = textures.clone();
    let mut legacy_keys = seen_keys.clone();
    if parse_eagler_profile_data_entries(
        payload,
        1,
        1,
        &uuid,
        &mut legacy_textures,
        &mut legacy_keys,
    )
    .is_ok()
    {
        *textures = legacy_textures;
        *seen_keys = legacy_keys;
        return Ok(());
    }
    Err(bundled_error)
}

fn parse_eagler_profile_data_entries(
    payload: &[u8],
    mut offset: usize,
    count: usize,
    uuid: &Uuid,
    textures: &mut EaglerPlayerTextures,
    seen_keys: &mut HashSet<Vec<u8>>,
) -> Result<()> {
    for _ in 0..count {
        let key_length = *payload
            .get(offset)
            .context("truncated Eagler profile-data key length")? as usize;
        offset += 1;
        if key_length == 0 {
            bail!("Eagler profile-data key cannot be empty");
        }
        let key_end = offset
            .checked_add(key_length)
            .context("Eagler profile-data key length overflow")?;
        let key = payload
            .get(offset..key_end)
            .context("truncated Eagler profile-data key")?;
        if !key.is_ascii() {
            bail!("Eagler profile-data key must be ASCII");
        }
        offset = key_end;
        if !seen_keys.insert(key.to_vec()) {
            bail!("duplicate Eagler profile-data key");
        }
        let length_end = offset
            .checked_add(2)
            .context("Eagler profile-data value length overflow")?;
        let length_bytes = payload
            .get(offset..length_end)
            .context("truncated Eagler profile-data value length")?;
        let value_length = u16::from_be_bytes([length_bytes[0], length_bytes[1]]) as usize;
        offset = length_end;
        let value_end = offset
            .checked_add(value_length)
            .context("Eagler profile-data value length overflow")?;
        let value = payload
            .get(offset..value_end)
            .context("truncated Eagler profile-data value")?;
        offset = value_end;
        match key {
            b"skin_v2" => textures.skin = parse_eagler_skin_v2(uuid, value),
            b"cape_v1" => textures.cape = parse_eagler_cape_v1(value),
            _ => {}
        }
    }
    if offset != payload.len() {
        bail!("unexpected trailing bytes in Eagler profile-data packet");
    }
    Ok(())
}

fn parse_eagler_skin_v2(uuid: &Uuid, data: &[u8]) -> EaglerSkin {
    match (data.first(), data.len()) {
        (Some(0x01), 5) => EaglerSkin::Preset(i32::from_be_bytes([
            data[1] & 0x7f,
            data[2],
            data[3],
            data[4],
        ])),
        (Some(0x02), length) if length == 2 + EAGLER_CUSTOM_SKIN_SIZE => {
            let model_id = (data[1] & 0x7f).min(0x7e) | 0x80;
            EaglerSkin::Custom {
                model_id,
                pixels: data[2..].to_vec(),
            }
        }
        _ => EaglerSkin::Preset(default_eagler_skin_id(uuid.as_bytes())),
    }
}

fn parse_eagler_cape_v1(data: &[u8]) -> EaglerCape {
    match (data.first(), data.len()) {
        (Some(0x01), 5) => EaglerCape::Preset(i32::from_be_bytes([
            data[1] & 0x7f,
            data[2],
            data[3],
            data[4],
        ])),
        (Some(0x02), length) if length == 1 + EAGLER_CUSTOM_CAPE_SIZE => {
            EaglerCape::Custom(data[1..].to_vec())
        }
        _ => EaglerCape::Preset(0),
    }
}

fn default_eagler_skin_id(uuid: &[u8]) -> i32 {
    let hash = uuid.chunks_exact(4).fold(0u32, |hash, chunk| {
        hash ^ u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
    });
    (hash & 1) as i32
}
