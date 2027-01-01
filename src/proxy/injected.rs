use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use uuid::Uuid;

use super::{
    ActiveEaglerPlayer, EAGLER_INJECTED_MESSAGE_MARKER, EAGLER_V5_MULTI_PACKET_MARKER,
    MAX_EAGLER_INJECTED_MESSAGE_SIZE, MAX_EAGLER_INJECTED_PACKETS, skin::EaglerPlayerTextures,
    voice::handle_eagler_v5_voice_packet,
};
use crate::protocol;

#[derive(Default)]
pub(super) struct EaglerInjectedMessageOutcome {
    pub(super) responses: Vec<Vec<u8>>,
    pub(super) unsupported_packet_ids: Vec<u8>,
    pub(super) voice_forwards: Vec<(Uuid, Vec<u8>)>,
}

pub(super) fn handle_eagler_v5_injected_message(
    payload: &[u8],
    players: &mut HashMap<Uuid, ActiveEaglerPlayer>,
    sender_uuid: Option<Uuid>,
    session_id: Uuid,
) -> Result<Option<EaglerInjectedMessageOutcome>> {
    if payload.first() != Some(&EAGLER_INJECTED_MESSAGE_MARKER) {
        return Ok(None);
    }

    let body = &payload[1..];
    let mut outcome = EaglerInjectedMessageOutcome::default();
    if body.first() == Some(&EAGLER_V5_MULTI_PACKET_MARKER) {
        if body.len() > MAX_EAGLER_INJECTED_MESSAGE_SIZE {
            bail!("Eagler multi-packet message exceeds 32 KiB");
        }
        let (packet_count, count_length) = protocol::read_varint(
            body.get(1..)
                .context("truncated Eagler multi-packet count")?,
        )?;
        let packet_count = usize::try_from(packet_count)
            .context("Eagler multi-packet count cannot be negative")?;
        if packet_count > MAX_EAGLER_INJECTED_PACKETS {
            bail!("Eagler multi-packet count exceeds {MAX_EAGLER_INJECTED_PACKETS}");
        }

        let mut offset = 1 + count_length;
        for _ in 0..packet_count {
            let (packet_length, length_size) = protocol::read_varint(
                body.get(offset..)
                    .context("truncated Eagler multi-packet length")?,
            )?;
            let packet_length = usize::try_from(packet_length)
                .context("Eagler packet length cannot be negative")?;
            if packet_length == 0 {
                bail!("Eagler multi-packet contains an empty packet");
            }
            offset = offset
                .checked_add(length_size)
                .context("Eagler multi-packet offset overflow")?;
            let end = offset
                .checked_add(packet_length)
                .context("Eagler packet length overflow")?;
            let packet = body
                .get(offset..end)
                .context("truncated Eagler multi-packet body")?;
            handle_eagler_v5_packet(packet, &mut outcome, players, sender_uuid, session_id)?;
            offset = end;
        }
        if offset != body.len() {
            bail!("unexpected trailing bytes in Eagler multi-packet");
        }
    } else {
        handle_eagler_v5_packet(body, &mut outcome, players, sender_uuid, session_id)?;
    }

    Ok(Some(outcome))
}

fn handle_eagler_v5_packet(
    packet: &[u8],
    outcome: &mut EaglerInjectedMessageOutcome,
    players: &mut HashMap<Uuid, ActiveEaglerPlayer>,
    sender_uuid: Option<Uuid>,
    session_id: Uuid,
) -> Result<()> {
    let packet_id = *packet.first().context("missing Eagler V5 packet ID")?;
    if (6..=11).contains(&packet_id) {
        let sender_uuid = sender_uuid.context("voice packet from unregistered Eagler session")?;
        return handle_eagler_v5_voice_packet(
            packet,
            packet_id,
            sender_uuid,
            session_id,
            players,
            outcome,
        );
    }
    if !(1..=3).contains(&packet_id) {
        if !outcome.unsupported_packet_ids.contains(&packet_id) {
            outcome.unsupported_packet_ids.push(packet_id);
        }
        return Ok(());
    }

    let request_data = packet.get(1..).context("truncated Eagler V5 packet")?;
    let (request_id, request_id_length) = protocol::read_varint(request_data)?;
    if request_id < 0 {
        bail!("Eagler skin request ID cannot be negative");
    }
    let uuid = request_data
        .get(request_id_length..)
        .context("missing UUID in Eagler skin request")?;
    if uuid.len() != 16 {
        bail!("Eagler skin request must contain exactly 16 UUID bytes");
    }

    let target_uuid = Uuid::from_slice(uuid).context("invalid UUID in Eagler skin request")?;
    let fallback = EaglerPlayerTextures::default_for(&target_uuid);
    let textures = players
        .get(&target_uuid)
        .map(|player| &player.textures)
        .unwrap_or(&fallback);
    let response = match packet_id {
        1 => textures.skin_response(request_id),
        2 => textures.cape_response(request_id),
        3 => textures.texture_response(request_id),
        _ => unreachable!("only Eagler skin request IDs are handled"),
    };
    outcome.responses.push(response);
    Ok(())
}
