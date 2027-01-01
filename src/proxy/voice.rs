use anyhow::{Context, Result, bail};
use std::{
    collections::HashMap,
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use tracing::debug;
use uuid::Uuid;

use super::{
    ActiveEaglerPlayer, EAGLER_INJECTED_MESSAGE_MARKER, EaglerInjectedMessageOutcome, protocol,
};

const VOICE_CONNECTS_PER_MINUTE: usize = 20;
const VOICE_REQUESTS_PER_MINUTE: usize = 120;
const VOICE_SIGNALS_PER_MINUTE: usize = 600;
const VOICE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const VOICE_RATE_WINDOW: Duration = Duration::from_secs(60);
pub(super) const MAX_QUEUED_VOICE_PACKETS: usize = 32;

#[derive(Clone, Copy)]
pub(super) enum VoicePeerState {
    Pending(Instant),
    Established,
}

#[derive(Default)]
pub(super) struct VoiceRateLimit {
    events: std::collections::VecDeque<Instant>,
}

impl VoiceRateLimit {
    fn allow(&mut self, maximum: usize) -> bool {
        let now = Instant::now();
        while self
            .events
            .front()
            .is_some_and(|event| now.duration_since(*event) >= VOICE_RATE_WINDOW)
        {
            self.events.pop_front();
        }
        if self.events.len() >= maximum {
            return false;
        }
        self.events.push_back(now);
        true
    }
}

const MAX_VOICE_SIGNAL_SIZE: usize = 32_750;

pub(super) fn handle_eagler_v5_voice_packet(
    packet: &[u8],
    packet_id: u8,
    sender_uuid: Uuid,
    session_id: Uuid,
    players: &mut HashMap<Uuid, ActiveEaglerPlayer>,
    outcome: &mut EaglerInjectedMessageOutcome,
) -> Result<()> {
    let data = packet.get(1..).context("truncated Eagler voice packet")?;
    let Some(sender) = players.get(&sender_uuid) else {
        return Ok(());
    };
    if sender.session_id != session_id || sender.voice_sender.is_none() {
        return Ok(());
    }

    match packet_id {
        0x06 => {
            let target_uuid = read_voice_uuid(data)?;
            if target_uuid == sender_uuid {
                return Ok(());
            }
            let allowed = players.get_mut(&sender_uuid).is_some_and(|player| {
                player.voice_active && player.voice_request_rate.allow(VOICE_REQUESTS_PER_MINUTE)
            });
            if !allowed {
                return Ok(());
            }
            let reciprocal = players.get(&target_uuid).is_some_and(|target| {
                target.voice_active
                    && target.voice_sender.is_some()
                    && matches!(
                        target.voice_peers.get(&sender_uuid),
                        Some(VoicePeerState::Pending(created))
                            if created.elapsed() <= VOICE_REQUEST_TIMEOUT
                    )
            });
            if reciprocal {
                if let Some(sender) = players.get_mut(&sender_uuid) {
                    sender
                        .voice_peers
                        .insert(target_uuid, VoicePeerState::Established);
                }
                if let Some(target) = players.get_mut(&target_uuid) {
                    target
                        .voice_peers
                        .insert(sender_uuid, VoicePeerState::Established);
                }
                outcome
                    .voice_forwards
                    .push((target_uuid, voice_peer_packet(0x07, sender_uuid, false)));
                outcome
                    .responses
                    .push(voice_peer_packet(0x07, target_uuid, true));
            } else if players
                .get(&target_uuid)
                .is_some_and(|target| target.voice_active && target.voice_sender.is_some())
            {
                let state = players
                    .get(&sender_uuid)
                    .and_then(|sender| sender.voice_peers.get(&target_uuid));
                if !matches!(state, Some(VoicePeerState::Established)) {
                    let expired = players.get(&target_uuid).is_some_and(|target| {
                        matches!(
                            target.voice_peers.get(&sender_uuid),
                            Some(VoicePeerState::Pending(created))
                                if created.elapsed() > VOICE_REQUEST_TIMEOUT
                        )
                    });
                    if expired && let Some(target) = players.get_mut(&target_uuid) {
                        target.voice_peers.remove(&sender_uuid);
                    }
                    if let Some(sender) = players.get_mut(&sender_uuid) {
                        sender
                            .voice_peers
                            .entry(target_uuid)
                            .or_insert(VoicePeerState::Pending(Instant::now()));
                    }
                }
            }
        }
        0x07 => {
            require_empty_voice_payload(data)?;
            let connected = players.get_mut(&sender_uuid).is_some_and(|player| {
                !player.voice_active && player.voice_connect_rate.allow(VOICE_CONNECTS_PER_MINUTE)
            });
            if !connected {
                return Ok(());
            }
            if let Some(sender) = players.get_mut(&sender_uuid) {
                sender.voice_active = true;
            }
            let active = active_voice_players(players);
            let user_list = voice_user_list_packet(&active);
            for (uuid, _) in &active {
                if *uuid == sender_uuid {
                    outcome.responses.push(user_list.clone());
                } else {
                    outcome.voice_forwards.push((*uuid, user_list.clone()));
                    outcome
                        .voice_forwards
                        .push((*uuid, voice_peer_announce_packet(sender_uuid)));
                    outcome.responses.push(voice_peer_announce_packet(*uuid));
                }
            }
        }
        0x08 => {
            require_empty_voice_payload(data)?;
            disconnect_voice_player(sender_uuid, players, outcome);
        }
        0x09 => {
            let target_uuid = read_voice_uuid(data)?;
            disconnect_voice_peer(sender_uuid, target_uuid, players, outcome);
        }
        0x0a | 0x0b => {
            let target_uuid = read_voice_uuid_prefix(data)?;
            let payload_data = &data[16..];
            let (length, length_size) = protocol::read_varint(payload_data)?;
            let length = usize::try_from(length).context("negative Eagler voice signal length")?;
            if length > MAX_VOICE_SIGNAL_SIZE {
                bail!("Eagler voice signal exceeds {MAX_VOICE_SIGNAL_SIZE} bytes");
            }
            let value_start = 16usize
                .checked_add(length_size)
                .context("Eagler voice signal offset overflow")?;
            let value_end = value_start
                .checked_add(length)
                .context("Eagler voice signal length overflow")?;
            let signal = data
                .get(value_start..value_end)
                .context("truncated Eagler voice signal")?;
            if value_end != data.len() {
                bail!("unexpected trailing bytes in Eagler voice signal");
            }
            let allowed = players.get_mut(&sender_uuid).is_some_and(|player| {
                player.voice_active
                    && player.voice_signal_rate.allow(VOICE_SIGNALS_PER_MINUTE)
                    && matches!(
                        player.voice_peers.get(&target_uuid),
                        Some(VoicePeerState::Established)
                    )
            });
            let target_allowed = players.get(&target_uuid).is_some_and(|target| {
                target.voice_active
                    && target.voice_sender.is_some()
                    && matches!(
                        target.voice_peers.get(&sender_uuid),
                        Some(VoicePeerState::Established)
                    )
            });
            if allowed && target_allowed {
                outcome.voice_forwards.push((
                    target_uuid,
                    voice_signal_packet(packet_id, sender_uuid, signal),
                ));
            }
        }
        _ => unreachable!("only supported Eagler voice packet IDs are dispatched"),
    }
    Ok(())
}

fn read_voice_uuid(data: &[u8]) -> Result<Uuid> {
    if data.len() != 16 {
        bail!("Eagler voice packet must contain exactly 16 UUID bytes");
    }
    read_voice_uuid_prefix(data)
}

fn read_voice_uuid_prefix(data: &[u8]) -> Result<Uuid> {
    let bytes = data
        .get(..16)
        .context("missing UUID in Eagler voice packet")?;
    Uuid::from_slice(bytes).context("invalid UUID in Eagler voice packet")
}

fn require_empty_voice_payload(data: &[u8]) -> Result<()> {
    if !data.is_empty() {
        bail!("unexpected data in Eagler voice control packet");
    }
    Ok(())
}

fn disconnect_voice_player(
    player_uuid: Uuid,
    players: &mut HashMap<Uuid, ActiveEaglerPlayer>,
    outcome: &mut EaglerInjectedMessageOutcome,
) {
    let peers = {
        let Some(player) = players.get_mut(&player_uuid) else {
            return;
        };
        if !player.voice_active {
            return;
        }
        player.voice_active = false;
        std::mem::take(&mut player.voice_peers)
    };
    for (peer_uuid, state) in peers {
        if matches!(state, VoicePeerState::Established) {
            if let Some(peer) = players.get_mut(&peer_uuid) {
                peer.voice_peers.remove(&player_uuid);
            }
            outcome
                .voice_forwards
                .push((peer_uuid, voice_uuid_packet(0x09, player_uuid)));
            outcome.responses.push(voice_uuid_packet(0x09, peer_uuid));
        } else if let Some(peer) = players.get_mut(&peer_uuid) {
            peer.voice_peers.remove(&player_uuid);
        }
    }
    let user_list = voice_user_list_packet(&active_voice_players(players));
    for (uuid, _) in active_voice_players(players) {
        outcome.voice_forwards.push((uuid, user_list.clone()));
    }
}

fn disconnect_voice_peer(
    player_uuid: Uuid,
    peer_uuid: Uuid,
    players: &mut HashMap<Uuid, ActiveEaglerPlayer>,
    outcome: &mut EaglerInjectedMessageOutcome,
) {
    let state = players
        .get_mut(&player_uuid)
        .and_then(|player| player.voice_peers.remove(&peer_uuid));
    let peer_state = players
        .get_mut(&peer_uuid)
        .and_then(|peer| peer.voice_peers.remove(&player_uuid));
    if matches!(state, Some(VoicePeerState::Established))
        || matches!(peer_state, Some(VoicePeerState::Established))
    {
        outcome
            .voice_forwards
            .push((peer_uuid, voice_uuid_packet(0x09, player_uuid)));
        outcome.responses.push(voice_uuid_packet(0x09, peer_uuid));
    }
}

fn active_voice_players(players: &HashMap<Uuid, ActiveEaglerPlayer>) -> Vec<(Uuid, String)> {
    players
        .iter()
        .filter(|(_, player)| player.voice_active && player.voice_sender.is_some())
        .map(|(uuid, player)| (*uuid, player.username.clone()))
        .collect()
}

fn voice_user_list_packet(players: &[(Uuid, String)]) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x0c];
    protocol::write_varint(&mut packet, players.len() as i32);
    for (uuid, _) in players {
        packet.extend_from_slice(uuid.as_bytes());
    }
    for (_, username) in players {
        write_voice_string(&mut packet, username);
    }
    packet
}

fn voice_peer_announce_packet(uuid: Uuid) -> Vec<u8> {
    voice_uuid_packet(0x08, uuid)
}

pub(super) fn voice_uuid_packet(packet_id: u8, uuid: Uuid) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, packet_id];
    packet.extend_from_slice(uuid.as_bytes());
    packet
}

pub(super) fn voice_peer_packet(packet_id: u8, uuid: Uuid, offer: bool) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, packet_id];
    packet.extend_from_slice(uuid.as_bytes());
    packet.push(u8::from(offer));
    packet
}

pub(super) fn voice_signal_packet(packet_id: u8, sender_uuid: Uuid, signal: &[u8]) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, packet_id];
    packet.extend_from_slice(sender_uuid.as_bytes());
    protocol::write_varint(&mut packet, signal.len() as i32);
    packet.extend_from_slice(signal);
    packet
}

pub(super) fn server_voice_allowed(ice_servers: &[String]) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x06, 1];
    protocol::write_varint(&mut packet, ice_servers.len() as i32);
    for server in ice_servers {
        write_voice_string(&mut packet, server);
    }
    packet
}

fn write_voice_string(packet: &mut Vec<u8>, value: &str) {
    protocol::write_varint(packet, value.len() as i32);
    packet.extend_from_slice(value.as_bytes());
}

pub(super) fn send_voice_forwards(
    players: &HashMap<Uuid, ActiveEaglerPlayer>,
    forwards: Vec<(Uuid, Vec<u8>)>,
) {
    for (recipient, payload) in forwards {
        if let Some(sender) = players
            .get(&recipient)
            .and_then(|player| player.voice_sender.as_ref())
        {
            try_send_voice(sender, recipient, payload);
        }
    }
}

fn try_send_voice(sender: &mpsc::Sender<Vec<u8>>, recipient: Uuid, payload: Vec<u8>) {
    match sender.try_send(payload) {
        Ok(()) => {}
        Err(mpsc::error::TrySendError::Full(_)) => {
            debug!(%recipient, "voice outbound queue full; dropping signaling packet");
        }
        Err(mpsc::error::TrySendError::Closed(_)) => {
            debug!(%recipient, "voice recipient disconnected");
        }
    }
}

pub(super) fn remove_active_eagler_player(
    players: &mut HashMap<Uuid, ActiveEaglerPlayer>,
    uuid: Uuid,
    session_id: Uuid,
) {
    if !players
        .get(&uuid)
        .is_some_and(|player| player.session_id == session_id)
    {
        return;
    }
    let Some(player) = players.remove(&uuid) else {
        return;
    };
    for (peer_uuid, state) in player.voice_peers {
        if matches!(state, VoicePeerState::Established) {
            if let Some(peer) = players.get_mut(&peer_uuid) {
                peer.voice_peers.remove(&uuid);
            }
            if let Some(peer) = players.get(&peer_uuid)
                && let Some(sender) = peer.voice_sender.as_ref()
            {
                try_send_voice(sender, peer_uuid, voice_uuid_packet(0x09, uuid));
            }
        } else if let Some(peer) = players.get_mut(&peer_uuid) {
            peer.voice_peers.remove(&uuid);
        }
    }
    if player.voice_active {
        let active = active_voice_players(players);
        let packet = voice_user_list_packet(&active);
        send_voice_forwards(
            players,
            active
                .into_iter()
                .map(|(recipient, _)| (recipient, packet.clone()))
                .collect(),
        );
    }
}
