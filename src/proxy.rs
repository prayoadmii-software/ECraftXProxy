#[cfg(test)]
use crate::config::ProxyProtocolVersion;
use crate::{
    config::Config,
    motd,
    protocol::{
        self, frame_client_packet, next_backend_packet, offline_uuid, server_allow_login,
        server_error,
    },
};
use anyhow::Result;
use axum::{
    Router,
    extract::{
        ConnectInfo, OriginalUri, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use futures_util::SinkExt;
use sha1::{Digest, Sha1};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
    sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc},
};
use tracing::{debug, info, warn};
use uuid::Uuid;

mod backend;
mod client;
mod haproxy;
mod injected;
mod page;
mod skin;
#[cfg(test)]
mod tests;
mod voice;

use backend::{
    BackendLoginEvent, backend_disconnect_message, connect_backend, handle_backend_login_packet,
    parse_play_disconnect, send_binary,
};
#[cfg(test)]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use client::resolve_client;
pub(crate) use haproxy::proxy_protocol_header;
use injected::{EaglerInjectedMessageOutcome, handle_eagler_v5_injected_message};
use page::{advertised_server_address, serve_default_page};
#[cfg(test)]
use page::{render_default_page, server_icon_data_url};
#[cfg(test)]
use skin::{EAGLER_CUSTOM_CAPE_SIZE, EAGLER_CUSTOM_SKIN_SIZE, EaglerSkin};
use skin::{EAGLER_PROFILE_DATA_PACKET, EaglerPlayerTextures, parse_eagler_v5_profile_data};
#[cfg(test)]
use std::io::Cursor;
use voice::{
    MAX_QUEUED_VOICE_PACKETS, VoicePeerState, VoiceRateLimit, remove_active_eagler_player,
    send_voice_forwards, server_voice_allowed,
};
#[cfg(test)]
use voice::{voice_peer_packet, voice_signal_packet, voice_uuid_packet};

const MAX_WEBSOCKET_MESSAGE: usize = 2 * 1024 * 1024;
const MAX_BUFFERED_BACKEND_DATA: usize = 4 * 1024 * 1024;
const EAGLER_INJECTED_MESSAGE_MARKER: u8 = 0xee;
const EAGLER_V5_MULTI_PACKET_MARKER: u8 = 0xff;
const MAX_EAGLER_INJECTED_MESSAGE_SIZE: usize = 32 * 1024;
const MAX_EAGLER_INJECTED_PACKETS: usize = 1024;

#[derive(Clone)]
struct AppState {
    config: Arc<Config>,
    listening_addr: SocketAddr,
    connections: Arc<Semaphore>,
    eagler_players: Arc<RwLock<HashMap<Uuid, ActiveEaglerPlayer>>>,
    server_verify_code_hash: Option<String>,
    server_verify_code_used: Arc<AtomicBool>,
}

struct ActiveEaglerPlayer {
    session_id: Uuid,
    username: String,
    textures: EaglerPlayerTextures,
    voice_sender: Option<mpsc::Sender<Vec<u8>>>,
    voice_active: bool,
    voice_peers: HashMap<Uuid, VoicePeerState>,
    voice_connect_rate: VoiceRateLimit,
    voice_request_rate: VoiceRateLimit,
    voice_signal_rate: VoiceRateLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    ClientHandshake,
    ClientLogin,
    BackendLogin,
    Play,
}

pub fn router(config: Arc<Config>, listening_addr: SocketAddr) -> Router {
    let server_verify_code_hash = (!config.server_verify_code.is_empty())
        .then(|| hash_server_verify_code(&config.server_verify_code));
    let state = AppState {
        connections: Arc::new(Semaphore::new(config.max_connections)),
        config,
        listening_addr,
        eagler_players: Arc::new(RwLock::new(HashMap::new())),
        server_verify_code_hash,
        server_verify_code_used: Arc::new(AtomicBool::new(false)),
    };
    Router::new()
        .route("/", any(websocket_handler))
        .route("/{*path}", any(websocket_handler))
        .with_state(state)
}

async fn websocket_handler(
    State(state): State<AppState>,
    ConnectInfo(remote): ConnectInfo<SocketAddr>,
    OriginalUri(uri): OriginalUri,
    headers: HeaderMap,
    websocket: Result<WebSocketUpgrade, axum::extract::ws::rejection::WebSocketUpgradeRejection>,
) -> Response {
    let client = match resolve_client(remote, &headers, &state.config) {
        Ok(client) => client,
        Err(error) => {
            warn!(%remote, %error, "rejecting invalid real-IP header");
            return StatusCode::BAD_REQUEST.into_response();
        }
    };
    let configured_protocol = state
        .config
        .protocol_routes
        .get(uri.path())
        .copied()
        .unwrap_or(state.config.minecraft_protocol);
    let proxy_destination = state
        .config
        .proxy_destination
        .unwrap_or(state.listening_addr);

    let websocket = match websocket {
        Ok(websocket) => websocket,
        Err(_) => {
            let server_address =
                advertised_server_address(&state.config, &headers, &uri, remote, proxy_destination);
            return serve_default_page(
                &state,
                client,
                proxy_destination,
                configured_protocol,
                server_address,
            )
            .await;
        }
    };
    let permit = match state.connections.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };

    websocket
        .max_message_size(MAX_WEBSOCKET_MESSAGE)
        .max_frame_size(MAX_WEBSOCKET_MESSAGE)
        .on_upgrade(move |socket| {
            handle_connection(
                socket,
                state,
                client,
                proxy_destination,
                configured_protocol,
                permit,
            )
        })
}

async fn handle_connection(
    mut websocket: WebSocket,
    state: AppState,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    configured_protocol: i32,
    _permit: OwnedSemaphorePermit,
) {
    info!("Player ({}) Connected To Proxy", client);
    let mut phase = Phase::ClientHandshake;
    let mut selected_protocol = None;
    let mut selected_eagler_protocol = None;
    let mut selected_auth_username = None;
    let mut backend_connected = false;
    let mut backend_disconnect_reason = None::<String>;
    let mut backend_disconnect_logged = false;
    let mut proxy_disconnect_reason = None::<String>;
    let mut backend_reader: Option<OwnedReadHalf> = None;
    let mut backend_writer: Option<OwnedWriteHalf> = None;
    let mut backend_buffer = Vec::new();
    let mut compression_threshold = None;
    let session_id = Uuid::new_v4();
    let mut active_eagler_uuid = None;
    let mut player_textures = None;
    let mut profile_data_keys = HashSet::new();
    let (voice_sender, mut voice_receiver) = mpsc::channel(MAX_QUEUED_VOICE_PACKETS);
    let mut voice_allowed = false;
    let mut eagler_login_finished = false;

    'session: loop {
        let mut read_buffer = [0u8; 16 * 1024];
        tokio::select! {
            client_message = websocket.recv() => {
                let Some(message) = client_message else {
                    proxy_disconnect_reason.get_or_insert_with(|| "Disconnect".to_owned());
                    break;
                };
                let message = match message {
                    Ok(message) => message,
                    Err(error) => {
                        debug!(%client, %error, "WebSocket read failed");
                        proxy_disconnect_reason = Some(error.to_string());
                        break;
                    }
                };
                match message {
                    Message::Binary(payload) => {
                        let payload = payload.as_ref();
                        if matches!(phase, Phase::BackendLogin | Phase::Play)
                            && !eagler_login_finished
                            && selected_eagler_protocol.is_some()
                        {
                            if payload == [0x08] {
                                eagler_login_finished = true;
                                continue;
                            }
                            if selected_eagler_protocol == Some(5)
                                && payload.first() == Some(&EAGLER_PROFILE_DATA_PACKET)
                            {
                                let Some(uuid) = active_eagler_uuid else {
                                    break 'session;
                                };
                                let Some(textures) = player_textures.as_mut() else {
                                    break 'session;
                                };
                                if let Err(error) = parse_eagler_v5_profile_data(
                                    payload,
                                    uuid,
                                    textures,
                                    &mut profile_data_keys,
                                ) {
                                    warn!(%client, %error, "dropping invalid Eagler profile data");
                                    continue;
                                }
                                let mut players = state.eagler_players.write().await;
                                if let Some(player) = players.get_mut(&uuid)
                                    && player.session_id == session_id
                                {
                                    player.textures = textures.clone();
                                }
                                continue;
                            }
                        }
                        match phase {
                            Phase::ClientHandshake => {
                                let protocol = match protocol::parse_client_protocol(
                                    payload,
                                    configured_protocol,
                                ) {
                                    Ok(protocol) => protocol,
                                    Err(error) => {
                                        warn!(%client, %error, "unsupported client protocol");
                                        let _ = send_binary(
                                            &mut websocket,
                                            server_error(
                                                "No compatible Minecraft protocol",
                                                protocol::client_offered_eagler_protocol(payload),
                                            ),
                                        )
                                        .await;
                                        break;
                                    }
                                };
                                let minecraft_protocol = protocol.minecraft;
                                let eagler_protocol = protocol.eagler;
                                selected_protocol = Some(minecraft_protocol);
                                selected_eagler_protocol = Some(eagler_protocol);
                                selected_auth_username = protocol.auth_username;
                                if send_binary(
                                    &mut websocket,
                                    protocol::server_version_response(
                                        minecraft_protocol,
                                        eagler_protocol,
                                    ),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                phase = Phase::ClientLogin;
                            }
                            Phase::ClientLogin => {
                                let Some(minecraft_protocol) = selected_protocol else {
                                    break;
                                };
                                let Some(eagler_protocol) = selected_eagler_protocol else {
                                    break;
                                };
                                let login = match protocol::parse_login_request_details(
                                    payload,
                                    eagler_protocol,
                                    selected_auth_username.as_deref(),
                                ) {
                                    Ok(login) => login,
                                    Err(error) => {
                                        warn!(%client, %error, "invalid Eaglercraft login request");
                                        let _ = send_binary(
                                            &mut websocket,
                                            server_error(
                                                "Invalid login request",
                                                Some(eagler_protocol),
                                            ),
                                        )
                                        .await;
                                        break;
                                    }
                                };
                                let username = login.username;
                                voice_allowed = eagler_protocol == 5
                                    && state.config.voice_chat_enabled
                                    && login.voice_capable;
                                if send_binary(
                                    &mut websocket,
                                    server_allow_login(
                                        &username,
                                        offline_uuid(&username),
                                        eagler_protocol,
                                        voice_allowed,
                                    ),
                                )
                                .await
                                .is_err()
                                {
                                    break;
                                }
                                if eagler_protocol == 5 {
                                    let uuid = offline_uuid(&username);
                                    let textures = EaglerPlayerTextures::default_for(&uuid);
                                    state.eagler_players.write().await.insert(
                                        uuid,
                                        ActiveEaglerPlayer {
                                            session_id,
                                            username: username.clone(),
                                            textures: textures.clone(),
                                            voice_sender: voice_allowed
                                                .then(|| voice_sender.clone()),
                                            voice_active: false,
                                            voice_peers: HashMap::new(),
                                            voice_connect_rate: VoiceRateLimit::default(),
                                            voice_request_rate: VoiceRateLimit::default(),
                                            voice_signal_rate: VoiceRateLimit::default(),
                                        },
                                    );
                                    active_eagler_uuid = Some(uuid);
                                    player_textures = Some(textures);
                                }
                                match connect_backend(
                                    &state,
                                    client,
                                    proxy_destination,
                                    minecraft_protocol,
                                    &username,
                                )
                                .await
                                {
                                    Ok((reader, writer)) => {
                                        backend_reader = Some(reader);
                                        backend_writer = Some(writer);
                                        backend_connected = true;
                                        phase = Phase::BackendLogin;
                                        info!("Player ({}) Connected To Backend", client);
                                    }
                                    Err(error) => {
                                        warn!(%client, %error, "failed to connect to Minecraft backend");
                                        let _ = send_binary(
                                            &mut websocket,
                                            server_error(
                                                "Backend unavailable",
                                                Some(eagler_protocol),
                                            ),
                                        )
                                        .await;
                                        break;
                                    }
                                }
                            }
                            Phase::BackendLogin => {}
                            Phase::Play => {
                                if selected_eagler_protocol == Some(5)
                                    && payload.first() == Some(&EAGLER_INJECTED_MESSAGE_MARKER)
                                {
                                    let outcome = {
                                        let mut players = state.eagler_players.write().await;
                                        handle_eagler_v5_injected_message(
                                            payload,
                                            &mut players,
                                            active_eagler_uuid,
                                            session_id,
                                        )
                                    };
                                    let outcome = match outcome {
                                        Ok(Some(outcome)) => outcome,
                                        Ok(None) => continue,
                                        Err(error) => {
                                            warn!(%client, %error, "invalid Eagler injected message");
                                            break 'session;
                                        }
                                    };
                                    for packet_id in outcome.unsupported_packet_ids {
                                        debug!(
                                            %client,
                                            packet_id,
                                            "unsupported Eagler V5 injected message"
                                        );
                                    }
                                    for response in outcome.responses {
                                        if send_binary(&mut websocket, response).await.is_err() {
                                            break 'session;
                                        }
                                    }
                                    if !outcome.voice_forwards.is_empty() {
                                        let players = state.eagler_players.read().await;
                                        send_voice_forwards(&players, outcome.voice_forwards);
                                    }
                                    continue;
                                }
                                let Some(writer) = backend_writer.as_mut() else { break };
                                if let Some(minecraft_protocol) = selected_protocol
                                    && let Ok((packet_id, _)) = protocol::read_varint(payload)
                                    && packet_id > 127
                                {
                                    debug!(
                                        %client,
                                        minecraft_protocol,
                                        packet_id,
                                        packet_bytes = payload.len(),
                                        "forwarding extended Minecraft client packet"
                                    );
                                }
                                let packet = frame_client_packet(
                                    payload.to_vec(),
                                    compression_threshold,
                                );
                                if let Err(error) = writer.write_all(&packet).await {
                                    debug!(%client, %error, "Minecraft backend write failed");
                                    break;
                                }
                            }
                        }
                    }
                    Message::Ping(data) => {
                        if websocket.send(Message::Pong(data)).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(frame) => {
                        proxy_disconnect_reason = frame
                            .map(|close| close.reason.to_string())
                            .filter(|reason| !reason.is_empty())
                            .or_else(|| Some("Disconnect".to_owned()));
                        break;
                    }
                    Message::Pong(_) => {}
                    Message::Text(text) => {
                        if phase != Phase::ClientHandshake {
                            debug!(%client, "ignoring text WebSocket message during gameplay");
                            continue;
                        }
                        if let Some(expected_hash) = state.server_verify_code_hash.as_deref()
                            && parse_server_verify_accept(text.as_str())
                                .is_some_and(|code_hash| code_hash.eq_ignore_ascii_case(expected_hash))
                            && state
                                .server_verify_code_used
                                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                                .is_ok()
                        {
                            if let Err(error) = websocket.send(Message::Text("OK".into())).await {
                                debug!(%client, %error, "failed to send server verification response");
                            }
                            break 'session;
                        }
                        let Some(accept) = parse_motd_accept(text.as_str()) else {
                            debug!(%client, "ignoring unknown text WebSocket query");
                            break;
                        };
                        let motd_protocol = if configured_protocol == -1 {
                            777
                        } else {
                            configured_protocol as u16
                        };
                        match motd::query_backend(
                            &state.config,
                            client,
                            proxy_destination,
                            motd_protocol,
                            accept,
                        )
                        .await
                        {
                            Ok((response, icon)) => {
                                if websocket
                                    .send(Message::Text(response.into()))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                                if let Some(icon) = icon
                                    && websocket.send(Message::Binary(icon.into())).await.is_err()
                                {
                                    break;
                                }
                            }
                            Err(error) => {
                                warn!(%client, error = ?error, "failed to query Minecraft backend MOTD");
                            }
                        }
                        break 'session;
                    }
                }
            }
            voice_packet = voice_receiver.recv() => {
                if let Some(payload) = voice_packet
                    && send_binary(&mut websocket, payload).await.is_err()
                {
                    break 'session;
                }
            }
            backend_read = async {
                match backend_reader.as_mut() {
                    Some(reader) => reader.read(&mut read_buffer).await,
                    None => std::future::pending().await,
                }
            } => {
                let count = match backend_read {
                    Ok(0) => {
                        backend_disconnect_reason
                            .get_or_insert_with(|| "Disconnect".to_owned());
                        break;
                    }
                    Ok(count) => count,
                    Err(error) => {
                        debug!(%client, %error, "Minecraft backend read failed");
                        backend_disconnect_reason = Some(error.to_string());
                        break;
                    }
                };
                backend_buffer.extend_from_slice(&read_buffer[..count]);
                if backend_buffer.len() > MAX_BUFFERED_BACKEND_DATA {
                    warn!(%client, "backend sent too much buffered data");
                    break;
                }
                loop {
                    let packet = match next_backend_packet(&mut backend_buffer, compression_threshold) {
                        Ok(Some(packet)) => packet,
                        Ok(None) => break,
                        Err(error) => {
                            warn!(%client, %error, "invalid Minecraft backend packet");
                            break 'session;
                        }
                    };
                    match phase {
                        Phase::BackendLogin => {
                            let Some(minecraft_protocol) = selected_protocol else {
                                break 'session;
                            };
                            match handle_backend_login_packet(
                                packet,
                                &mut compression_threshold,
                                minecraft_protocol,
                                backend_writer.as_mut(),
                            )
                            .await
                            {
                                Ok(BackendLoginEvent::Continue) => {}
                                Ok(BackendLoginEvent::Rejected(reason)) => {
                                    warn!(
                                        %client,
                                        %reason,
                                        "Minecraft backend rejected login"
                                    );
                                    let eagler_protocol = selected_eagler_protocol;
                                    let reason = backend_disconnect_message(&reason);
                                    backend_disconnect_reason = Some(reason.clone());
                                    info!(
                                        "Player ({}) Disconnected From Backend With Reason: {}",
                                        client,
                                        reason
                                    );
                                    backend_disconnect_logged = true;
                                    let _ = send_binary(
                                        &mut websocket,
                                        server_error(&reason, eagler_protocol),
                                    )
                                    .await;
                                    break 'session;
                                }
                                Ok(BackendLoginEvent::Success) => {
                                    if send_binary(
                                        &mut websocket,
                                        protocol::server_finish_login(),
                                    )
                                    .await
                                    .is_err()
                                    {
                                        break 'session;
                                    }
                                    phase = Phase::Play;
                                    info!(%client, "Minecraft login completed");
                                    if voice_allowed
                                        && send_binary(
                                            &mut websocket,
                                            server_voice_allowed(&state.config.voice_ice_servers),
                                        )
                                        .await
                                        .is_err()
                                    {
                                        break 'session;
                                    }
                                }
                                Err(error) => {
                                    warn!(%client, %error, "Minecraft backend login failed");
                                    let eagler_protocol = selected_eagler_protocol;
                                    let _ = send_binary(
                                        &mut websocket,
                                        server_error("Backend login failed", eagler_protocol),
                                    )
                                    .await;
                                    break 'session;
                                }
                            }
                        }
                        Phase::Play => {
                            if let Some(reason) = selected_protocol
                                .and_then(|protocol| parse_play_disconnect(&packet, protocol))
                            {
                                backend_disconnect_reason = Some(reason.clone());
                                if !backend_disconnect_logged {
                                    info!(
                                        "Player ({}) Disconnected From Backend With Reason: {}",
                                        client,
                                        reason
                                    );
                                    backend_disconnect_logged = true;
                                }
                            }
                            if send_binary(&mut websocket, packet.data).await.is_err() {
                                break 'session;
                            }
                        }
                        Phase::ClientHandshake | Phase::ClientLogin => {
                            warn!(%client, "received backend data before Minecraft login");
                            break 'session;
                        }
                    }
                }
            }
        }
    }
    if let Some(uuid) = active_eagler_uuid {
        let mut players = state.eagler_players.write().await;
        remove_active_eagler_player(&mut players, uuid, session_id);
    }
    if backend_connected && !backend_disconnect_logged {
        let reason = backend_disconnect_reason.as_deref().unwrap_or("Disconnect");
        info!(
            "Player ({}) Disconnected From Backend With Reason: {}",
            client, reason
        );
    }
    let reason = proxy_disconnect_reason.as_deref().unwrap_or("Disconnect");
    info!(
        "Player ({}) Disconnected From Proxy With Reason: {}",
        client, reason
    );
    let _ = websocket.close().await;
}

fn parse_motd_accept(text: &str) -> Option<&str> {
    let accept = parse_accept_query(text)?;
    let lower = accept.to_ascii_lowercase();
    if lower == "motd" || lower.starts_with("motd.") {
        Some(accept)
    } else {
        None
    }
}

fn parse_server_verify_accept(text: &str) -> Option<&str> {
    if text.len() >= 128 {
        return None;
    }
    parse_accept_query(text)
}

fn parse_accept_query(text: &str) -> Option<&str> {
    let text = text.trim();
    let prefix = text.get(..7)?;
    if !prefix.eq_ignore_ascii_case("Accept:") {
        return None;
    }
    let query = text.get(7..)?.trim();
    (!query.is_empty()).then_some(query)
}

fn hash_server_verify_code(code: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha1::digest(code.as_bytes());
    let mut hash = String::with_capacity(digest.len() * 2);
    for byte in digest {
        hash.push(HEX[(byte >> 4) as usize] as char);
        hash.push(HEX[(byte & 0x0f) as usize] as char);
    }
    hash
}
