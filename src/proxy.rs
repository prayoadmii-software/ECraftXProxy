use crate::{
    config::{Config, ProxyProtocolVersion},
    motd,
    protocol::{
        self, BackendPacket, frame_client_packet, minecraft_cookie_response, minecraft_handshake,
        minecraft_login_acknowledged, minecraft_login_start, next_backend_packet, offline_uuid,
        parse_compression_threshold, parse_login_cookie_request, server_allow_login, server_error,
    },
};
use anyhow::{Context, Result, bail};
use axum::{
    Router,
    extract::{
        ConnectInfo, OriginalUri, State, WebSocketUpgrade,
        ws::{Message, WebSocket},
    },
    http::{HeaderMap, StatusCode},
    response::{Html, IntoResponse, Response},
    routing::any,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::SinkExt;
use ipnet::IpNet;
use sha1::{Digest, Sha1};
use std::{
    collections::{HashMap, HashSet},
    io::Cursor,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
    sync::{OwnedSemaphorePermit, RwLock, Semaphore, mpsc},
};
use tracing::{debug, info, warn};
use uuid::Uuid;

const MAX_WEBSOCKET_MESSAGE: usize = 2 * 1024 * 1024;
const MAX_BUFFERED_BACKEND_DATA: usize = 4 * 1024 * 1024;
const EAGLER_INJECTED_MESSAGE_MARKER: u8 = 0xee;
const EAGLER_V5_MULTI_PACKET_MARKER: u8 = 0xff;
const EAGLER_PROFILE_DATA_PACKET: u8 = 0x07;
const MAX_EAGLER_INJECTED_MESSAGE_SIZE: usize = 32 * 1024;
const MAX_EAGLER_INJECTED_PACKETS: usize = 1024;
const MAX_EAGLER_PROFILE_DATA_ENTRIES: usize = 8;
const EAGLER_CUSTOM_SKIN_SIZE: usize = 12_288;
const EAGLER_CUSTOM_CAPE_SIZE: usize = 1_173;
const MAX_VOICE_SIGNAL_SIZE: usize = 32_750;
const VOICE_CONNECTS_PER_MINUTE: usize = 20;
const VOICE_REQUESTS_PER_MINUTE: usize = 120;
const VOICE_SIGNALS_PER_MINUTE: usize = 600;
const VOICE_REQUEST_TIMEOUT: Duration = Duration::from_secs(2);
const VOICE_RATE_WINDOW: Duration = Duration::from_secs(60);
const MAX_QUEUED_VOICE_PACKETS: usize = 32;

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

#[derive(Clone, Copy)]
enum VoicePeerState {
    Pending(Instant),
    Established,
}

#[derive(Default)]
struct VoiceRateLimit {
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

#[derive(Clone)]
struct EaglerPlayerTextures {
    skin: EaglerSkin,
    cape: EaglerCape,
}

#[derive(Clone)]
enum EaglerSkin {
    Preset(i32),
    Custom { model_id: u8, pixels: Vec<u8> },
}

#[derive(Clone)]
enum EaglerCape {
    Preset(i32),
    Custom(Vec<u8>),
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

async fn serve_default_page(
    state: &AppState,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    configured_protocol: i32,
    server_address: String,
) -> Response {
    let motd_protocol = if configured_protocol == -1 {
        777
    } else {
        configured_protocol as u16
    };
    let icon_url = match motd::query_backend(
        &state.config,
        client,
        proxy_destination,
        motd_protocol,
        "MOTD",
    )
    .await
    {
        Ok((_, Some(icon))) => match server_icon_data_url(&icon) {
            Ok(icon_url) => Some(icon_url),
            Err(error) => {
                warn!(%client, error = ?error, "could not prepare backend icon for default page");
                None
            }
        },
        Ok((_, None)) => None,
        Err(error) => {
            warn!(%client, error = ?error, "could not query backend icon for default page");
            None
        }
    };
    let page = render_default_page(
        if state.config.advertised_name.trim().is_empty() {
            "ECraftXProxy"
        } else {
            state.config.advertised_name.trim()
        },
        &server_address,
        icon_url.as_deref(),
    );
    Html(page).into_response()
}

fn advertised_server_address(
    config: &Config,
    headers: &HeaderMap,
    uri: &axum::http::Uri,
    remote: SocketAddr,
    fallback_address: SocketAddr,
) -> String {
    if !config.advertised_ip.trim().is_empty() {
        return config.advertised_ip.trim().to_owned();
    }

    let host = headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or_else(|| uri.authority().map(|authority| authority.as_str()));
    let forwarded_proto =
        if trusted_address(normalize_socket_addr(remote).ip(), &config.trusted_proxies) {
            headers
                .get("x-forwarded-proto")
                .and_then(|value| value.to_str().ok())
                .map(str::trim)
                .filter(|value| {
                    value.eq_ignore_ascii_case("https") || value.eq_ignore_ascii_case("http")
                })
        } else {
            None
        };
    let is_secure = forwarded_proto
        .or_else(|| uri.scheme_str())
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https"));
    let scheme = if is_secure { "wss" } else { "ws" };

    match host {
        Some(host) => format!("{scheme}://{host}"),
        None => format!("{scheme}://{fallback_address}"),
    }
}

fn render_default_page(server_name: &str, server_address: &str, icon_url: Option<&str>) -> String {
    let favicon = icon_url.map_or_else(String::new, |url| {
        format!(
            r#"<link rel="icon" type="image/png" href="{}">"#,
            escape_html(url)
        )
    });
    let server_icon = icon_url.map_or_else(String::new, |url| {
        format!(
            r#"<img class="server-icon" src="{}" alt="Server icon">"#,
            escape_html(url)
        )
    });
    include_str!("../default.html")
        .replace("{{SERVER_NAME}}", &escape_html(server_name))
        .replace("{{SERVER_ADDRESS}}", &escape_html(server_address))
        .replace("{{SERVER_ICON_FAVICON}}", &favicon)
        .replace("{{SERVER_ICON_IMAGE}}", &server_icon)
}

fn server_icon_data_url(pixels: &[u8]) -> Result<String> {
    let image = image::RgbaImage::from_raw(64, 64, pixels.to_vec())
        .context("backend icon is not 64x64 RGBA data")?;
    let mut png = Cursor::new(Vec::new());
    image::DynamicImage::ImageRgba8(image)
        .write_to(&mut png, image::ImageFormat::Png)
        .context("failed to encode backend icon as PNG")?;
    Ok(format!(
        "data:image/png;base64,{}",
        STANDARD.encode(png.into_inner())
    ))
}

fn escape_html(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn resolve_client(remote: SocketAddr, headers: &HeaderMap, config: &Config) -> Result<SocketAddr> {
    let remote = normalize_socket_addr(remote);
    if !config.cloudflare_real_ip_header || !trusted_address(remote.ip(), &config.trusted_proxies) {
        return Ok(remote);
    }
    let Some(value) = headers.get("cf-connecting-ip") else {
        return Ok(remote);
    };
    let ip = value
        .to_str()
        .context("CF-Connecting-IP is not valid ASCII")?
        .parse::<IpAddr>()
        .context("CF-Connecting-IP must contain one IP address")?;
    Ok(SocketAddr::new(ip, remote.port()))
}

fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => address
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), address.port()))
            .unwrap_or(SocketAddr::V6(address)),
        SocketAddr::V4(_) => address,
    }
}

fn trusted_address(address: IpAddr, trusted_proxies: &[IpNet]) -> bool {
    let address = match address {
        IpAddr::V6(address) => address
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(address)),
        IpAddr::V4(address) => IpAddr::V4(address),
    };
    trusted_proxies
        .iter()
        .any(|network| network.contains(&address))
}

pub(crate) fn proxy_protocol_header(
    source: SocketAddr,
    destination: SocketAddr,
    version: ProxyProtocolVersion,
) -> Vec<u8> {
    let source = normalize_socket_addr(source);
    let mut destination = normalize_socket_addr(destination);
    if source.is_ipv4() != destination.is_ipv4() {
        destination = match source.ip() {
            IpAddr::V4(_) => SocketAddr::new(
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                destination.port(),
            ),
            IpAddr::V6(_) => SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
                destination.port(),
            ),
        };
    }
    match (version, source.ip(), destination.ip()) {
        (ProxyProtocolVersion::V1, IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => format!(
            "PROXY TCP4 {source_ip} {destination_ip} {} {}\r\n",
            source.port(),
            destination.port()
        )
        .into_bytes(),
        (ProxyProtocolVersion::V1, IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => format!(
            "PROXY TCP6 {source_ip} {destination_ip} {} {}\r\n",
            source.port(),
            destination.port()
        )
        .into_bytes(),
        (_, IpAddr::V4(source_ip), IpAddr::V4(destination_ip)) => {
            let mut header = vec![
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11,
                0x00, 0x0c,
            ];
            header.extend_from_slice(&source_ip.octets());
            header.extend_from_slice(&destination_ip.octets());
            header.extend_from_slice(&source.port().to_be_bytes());
            header.extend_from_slice(&destination.port().to_be_bytes());
            header
        }
        (_, IpAddr::V6(source_ip), IpAddr::V6(destination_ip)) => {
            let mut header = vec![
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x21,
                0x00, 0x24,
            ];
            header.extend_from_slice(&source_ip.octets());
            header.extend_from_slice(&destination_ip.octets());
            header.extend_from_slice(&source.port().to_be_bytes());
            header.extend_from_slice(&destination.port().to_be_bytes());
            header
        }
        _ => unreachable!("PROXY protocol address families were normalized"),
    }
}

async fn handle_connection(
    mut websocket: WebSocket,
    state: AppState,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    configured_protocol: i32,
    _permit: OwnedSemaphorePermit,
) {
    let mut phase = Phase::ClientHandshake;
    let mut selected_protocol = None;
    let mut selected_eagler_protocol = None;
    let mut selected_auth_username = None;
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
                let Some(message) = client_message else { break };
                let message = match message {
                    Ok(message) => message,
                    Err(error) => {
                        debug!(%client, %error, "WebSocket read failed");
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
                                        phase = Phase::BackendLogin;
                                        info!(%client, %username, minecraft_protocol, "connected to Minecraft backend");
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
                    Message::Close(_) => break,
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
                    Ok(0) => break,
                    Ok(count) => count,
                    Err(error) => {
                        debug!(%client, %error, "Minecraft backend read failed");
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

enum BackendLoginEvent {
    Continue,
    Rejected(String),
    Success,
}

async fn handle_backend_login_packet(
    packet: BackendPacket,
    compression_threshold: &mut Option<usize>,
    minecraft_protocol: u16,
    backend_writer: Option<&mut OwnedWriteHalf>,
) -> Result<BackendLoginEvent> {
    match packet.id {
        0x00 => {
            let reason = protocol::parse_login_disconnect(&packet.body)
                .context("backend rejected the login with an invalid disconnect reason")?;
            Ok(BackendLoginEvent::Rejected(reason))
        }
        0x01 => bail!("online-mode encryption is not supported"),
        0x02 => {
            if minecraft_protocol >= 764 {
                let ack = minecraft_login_acknowledged(*compression_threshold);
                backend_writer
                    .context("backend connection is not writable")?
                    .write_all(&ack)
                    .await
                    .context("failed to acknowledge Minecraft login")?;
            }
            Ok(BackendLoginEvent::Success)
        }
        0x03 => {
            *compression_threshold = Some(parse_compression_threshold(&packet.body)?);
            Ok(BackendLoginEvent::Continue)
        }
        0x05 if minecraft_protocol >= 766 => {
            let key = parse_login_cookie_request(&packet.body)?;
            let response = minecraft_cookie_response(&key, *compression_threshold);
            backend_writer
                .context("backend connection is not writable")?
                .write_all(&response)
                .await
                .context("failed to answer Minecraft cookie request")?;
            Ok(BackendLoginEvent::Continue)
        }
        _ => Ok(BackendLoginEvent::Continue),
    }
}

fn backend_disconnect_message(reason: &str) -> String {
    serde_json::from_str::<serde_json::Value>(reason)
        .ok()
        .map(|component| motd::component_to_legacy(&component))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| reason.to_owned())
}

async fn connect_backend(
    state: &AppState,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    minecraft_protocol: u16,
    username: &str,
) -> Result<(OwnedReadHalf, OwnedWriteHalf)> {
    let backend_addr = state
        .config
        .backend_addr
        .parse::<SocketAddr>()
        .context("invalid backend_addr")?;
    let stream = tokio::net::TcpStream::connect(backend_addr)
        .await
        .with_context(|| format!("cannot connect to backend {backend_addr}"))?;
    stream
        .set_nodelay(true)
        .context("cannot enable TCP_NODELAY")?;
    let (reader, mut writer) = stream.into_split();

    if state.config.proxy_protocol {
        writer
            .write_all(&proxy_protocol_header(
                client,
                proxy_destination,
                state.config.proxy_protocol_version,
            ))
            .await
            .context("failed to write HAProxy PROXY header")?;
    }
    writer
        .write_all(&minecraft_handshake(
            minecraft_protocol,
            &state.config.virtual_host,
            backend_addr.port(),
        ))
        .await
        .context("failed to send Minecraft handshake")?;
    writer
        .write_all(&minecraft_login_start(minecraft_protocol, username))
        .await
        .context("failed to send Minecraft login start")?;

    Ok((reader, writer))
}

async fn send_binary(websocket: &mut WebSocket, payload: Vec<u8>) -> Result<()> {
    websocket
        .send(Message::Binary(payload.into()))
        .await
        .context("failed to write WebSocket binary message")
}

#[derive(Default)]
struct EaglerInjectedMessageOutcome {
    responses: Vec<Vec<u8>>,
    unsupported_packet_ids: Vec<u8>,
    voice_forwards: Vec<(Uuid, Vec<u8>)>,
}

fn handle_eagler_v5_injected_message(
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

fn handle_eagler_v5_voice_packet(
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

fn voice_uuid_packet(packet_id: u8, uuid: Uuid) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, packet_id];
    packet.extend_from_slice(uuid.as_bytes());
    packet
}

fn voice_peer_packet(packet_id: u8, uuid: Uuid, offer: bool) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, packet_id];
    packet.extend_from_slice(uuid.as_bytes());
    packet.push(u8::from(offer));
    packet
}

fn voice_signal_packet(packet_id: u8, sender_uuid: Uuid, signal: &[u8]) -> Vec<u8> {
    let mut packet = vec![EAGLER_INJECTED_MESSAGE_MARKER, packet_id];
    packet.extend_from_slice(sender_uuid.as_bytes());
    protocol::write_varint(&mut packet, signal.len() as i32);
    packet.extend_from_slice(signal);
    packet
}

fn server_voice_allowed(ice_servers: &[String]) -> Vec<u8> {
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

fn send_voice_forwards(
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

fn remove_active_eagler_player(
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

impl EaglerPlayerTextures {
    fn default_for(uuid: &Uuid) -> Self {
        Self {
            skin: EaglerSkin::Preset(default_eagler_skin_id(uuid.as_bytes())),
            cape: EaglerCape::Preset(0),
        }
    }

    fn skin_response(&self, request_id: i32) -> Vec<u8> {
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

    fn cape_response(&self, request_id: i32) -> Vec<u8> {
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

    fn texture_response(&self, request_id: i32) -> Vec<u8> {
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

fn parse_eagler_v5_profile_data(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{frame_packet, next_backend_packet};
    use futures_util::{SinkExt, StreamExt};
    use tokio::{
        io::{AsyncRead, AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, TcpStream},
        time::{Duration, timeout},
    };
    use tokio_tungstenite::{connect_async, tungstenite::Message as ClientMessage};

    fn active_voice_player(
        uuid: Uuid,
        session_id: Uuid,
        username: &str,
    ) -> (ActiveEaglerPlayer, mpsc::Receiver<Vec<u8>>) {
        let (voice_sender, voice_receiver) = mpsc::channel(MAX_QUEUED_VOICE_PACKETS);
        (
            ActiveEaglerPlayer {
                session_id,
                username: username.to_owned(),
                textures: EaglerPlayerTextures::default_for(&uuid),
                voice_sender: Some(voice_sender),
                voice_active: true,
                voice_peers: HashMap::new(),
                voice_connect_rate: VoiceRateLimit::default(),
                voice_request_rate: VoiceRateLimit::default(),
                voice_signal_rate: VoiceRateLimit::default(),
            },
            voice_receiver,
        )
    }

    #[test]
    fn proxy_protocol_formats_both_address_families() {
        let source = "192.0.2.1:43210".parse().unwrap();
        let destination = "198.51.100.4:8081".parse().unwrap();
        assert_eq!(
            proxy_protocol_header(source, destination, ProxyProtocolVersion::V1),
            b"PROXY TCP4 192.0.2.1 198.51.100.4 43210 8081\r\n"
        );

        let header = proxy_protocol_header(source, destination, ProxyProtocolVersion::V2);
        assert_eq!(
            &header[..16],
            &[
                0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11,
                0, 12
            ]
        );
        assert_eq!(header.len(), 28);
        assert_eq!(&header[24..], &[0xa8, 0xca, 0x1f, 0x91]);

        let source = "[2001:db8::1]:43210".parse().unwrap();
        let destination = "0.0.0.0:8081".parse().unwrap();
        assert_eq!(
            proxy_protocol_header(source, destination, ProxyProtocolVersion::V1),
            b"PROXY TCP6 2001:db8::1 :: 43210 8081\r\n"
        );

        let source = "192.0.2.1:43210".parse().unwrap();
        let destination = "[::]:8081".parse().unwrap();
        assert_eq!(
            proxy_protocol_header(source, destination, ProxyProtocolVersion::V1),
            b"PROXY TCP4 192.0.2.1 0.0.0.0 43210 8081\r\n"
        );

        let source = "[2001:db8::1]:43210".parse().unwrap();
        let destination = "[2001:db8::2]:8081".parse().unwrap();
        assert_eq!(
            proxy_protocol_header(source, destination, ProxyProtocolVersion::V1),
            b"PROXY TCP6 2001:db8::1 2001:db8::2 43210 8081\r\n"
        );

        let source = "[::ffff:192.0.2.1]:43210".parse().unwrap();
        let destination = "198.51.100.4:8081".parse().unwrap();
        assert_eq!(
            proxy_protocol_header(source, destination, ProxyProtocolVersion::V1),
            b"PROXY TCP4 192.0.2.1 198.51.100.4 43210 8081\r\n"
        );
    }

    #[test]
    fn formats_backend_login_disconnect_for_eagler() {
        let reason = r#"{"text":"Invalid Version, please use 26.4","color":"red"}"#;
        let message = backend_disconnect_message(reason);
        assert_eq!(message, "§r§cInvalid Version, please use 26.4");

        let packet = server_error(&message, Some(5));
        assert_eq!(&packet[..4], &[0xff, 0x08, 0, message.len() as u8]);
        assert_eq!(&packet[4..], message.as_bytes());
        assert_eq!(
            backend_disconnect_message("Backend denied login"),
            "Backend denied login"
        );
    }

    #[test]
    fn cloudflare_header_is_only_trusted_from_configured_proxy() {
        let config = Config {
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            ..Config::default()
        };
        let mut headers = HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.7".parse().unwrap());
        assert_eq!(
            resolve_client("127.0.0.1:1234".parse().unwrap(), &headers, &config).unwrap(),
            "203.0.113.7:1234".parse().unwrap()
        );
        assert_eq!(
            resolve_client("192.0.2.8:1234".parse().unwrap(), &headers, &config).unwrap(),
            "192.0.2.8:1234".parse().unwrap()
        );
    }

    #[test]
    fn refuses_malformed_cloudflare_ip() {
        let config = Config::default();
        let mut headers = HeaderMap::new();
        headers.insert(
            "cf-connecting-ip",
            "203.0.113.7, 192.0.2.8".parse().unwrap(),
        );
        assert!(resolve_client("127.0.0.1:1".parse().unwrap(), &headers, &config).is_err());
    }

    #[test]
    fn recognizes_motd_accept_queries_case_insensitively() {
        assert_eq!(parse_motd_accept("Accept: MOTD"), Some("MOTD"));
        assert_eq!(
            parse_motd_accept("accept: motd.noicon"),
            Some("motd.noicon")
        );
        assert_eq!(parse_motd_accept("Accept: other"), None);
    }

    #[test]
    fn hashes_server_verify_code_as_lowercase_sha1() {
        assert_eq!(
            hash_server_verify_code("abc"),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        assert_eq!(
            parse_server_verify_accept("Accept: A9993E364706816ABA3E25717850C26C9CD0D89D"),
            Some("A9993E364706816ABA3E25717850C26C9CD0D89D")
        );
        assert_eq!(parse_server_verify_accept(&"x".repeat(128)), None);
    }

    #[test]
    fn renders_default_page_with_configured_values_and_optional_icon() {
        let icon_url = "data:image/png;base64,aGVsbG8=";
        let page = render_default_page("<VIP & Crew>", "play.example.com:29954", Some(icon_url));
        assert!(page.contains("&lt;VIP &amp; Crew&gt;"));
        assert!(page.contains("play.example.com:29954"));
        assert!(page.contains(&format!(
            r#"<link rel="icon" type="image/png" href="{icon_url}">"#
        )));
        assert!(page.contains(&format!(
            r#"<img class="server-icon" src="{icon_url}" alt="Server icon">"#
        )));
        assert!(!page.contains("{{SERVER_"));

        let page_without_icon = render_default_page("Server", "localhost:29954", None);
        assert!(!page_without_icon.contains("SERVER_ICON"));
    }

    #[test]
    fn advertises_configured_or_request_websocket_address() {
        let config = Config::default();
        let uri = axum::http::Uri::from_static("/");
        let fallback_address = "127.0.0.1:29954".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("host", "play.example.com:29954".parse().unwrap());
        headers.insert("x-forwarded-proto", "https".parse().unwrap());

        assert_eq!(
            advertised_server_address(
                &config,
                &headers,
                &uri,
                "203.0.113.10:50000".parse().unwrap(),
                fallback_address
            ),
            "ws://play.example.com:29954"
        );
        assert_eq!(
            advertised_server_address(
                &config,
                &headers,
                &uri,
                "127.0.0.1:50000".parse().unwrap(),
                fallback_address
            ),
            "wss://play.example.com:29954"
        );
    }

    #[test]
    fn answers_v5_texture_requests_with_default_skin_and_cape() {
        let mut request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x03, 0x07];
        request.extend_from_slice(&[0; 16]);

        let outcome =
            handle_eagler_v5_injected_message(&request, &mut HashMap::new(), None, Uuid::nil())
                .unwrap()
                .unwrap();
        assert_eq!(outcome.responses, vec![vec![0xee, 0x05, 0x07, 0, 0]]);
        assert!(outcome.unsupported_packet_ids.is_empty());
    }

    #[test]
    fn handles_v5_multi_packet_skin_requests() {
        let mut request = vec![
            EAGLER_INJECTED_MESSAGE_MARKER,
            EAGLER_V5_MULTI_PACKET_MARKER,
        ];
        protocol::write_varint(&mut request, 1);
        protocol::write_varint(&mut request, 18);
        request.push(0x03);
        request.push(0x07);
        request.extend_from_slice(&[0; 16]);

        let outcome =
            handle_eagler_v5_injected_message(&request, &mut HashMap::new(), None, Uuid::nil())
                .unwrap()
                .unwrap();
        assert_eq!(outcome.responses, vec![vec![0xee, 0x05, 0x07, 0, 0]]);
    }

    #[test]
    fn rejects_truncated_v5_multi_packet_messages() {
        let request = [
            EAGLER_INJECTED_MESSAGE_MARKER,
            EAGLER_V5_MULTI_PACKET_MARKER,
            1,
            4,
            3,
        ];
        assert!(
            handle_eagler_v5_injected_message(&request, &mut HashMap::new(), None, Uuid::nil())
                .is_err()
        );
    }

    #[test]
    fn keeps_unsupported_v5_messages_off_the_minecraft_stream() {
        let outcome = handle_eagler_v5_injected_message(
            &[EAGLER_INJECTED_MESSAGE_MARKER, 0x15],
            &mut HashMap::new(),
            None,
            Uuid::nil(),
        )
        .unwrap()
        .unwrap();
        assert!(outcome.responses.is_empty());
        assert_eq!(outcome.unsupported_packet_ids, vec![0x15]);
    }

    #[test]
    fn relays_voice_signaling_only_after_reciprocal_peer_requests() {
        let first_uuid = Uuid::from_bytes([1; 16]);
        let second_uuid = Uuid::from_bytes([2; 16]);
        let first_session = Uuid::new_v4();
        let second_session = Uuid::new_v4();
        let (first, mut first_receiver) = active_voice_player(first_uuid, first_session, "First");
        let (second, mut second_receiver) =
            active_voice_player(second_uuid, second_session, "Second");
        let mut players = HashMap::from([(first_uuid, first), (second_uuid, second)]);

        let mut request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x06];
        request.extend_from_slice(second_uuid.as_bytes());
        let outcome = handle_eagler_v5_injected_message(
            &request,
            &mut players,
            Some(first_uuid),
            first_session,
        )
        .unwrap()
        .unwrap();
        assert!(outcome.voice_forwards.is_empty());

        let mut ice = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x0a];
        ice.extend_from_slice(second_uuid.as_bytes());
        protocol::write_varint(&mut ice, 1);
        ice.push(0x55);
        let outcome =
            handle_eagler_v5_injected_message(&ice, &mut players, Some(first_uuid), first_session)
                .unwrap()
                .unwrap();
        assert!(outcome.voice_forwards.is_empty());

        let mut reciprocal = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x06];
        reciprocal.extend_from_slice(first_uuid.as_bytes());
        let outcome = handle_eagler_v5_injected_message(
            &reciprocal,
            &mut players,
            Some(second_uuid),
            second_session,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            outcome.responses,
            vec![voice_peer_packet(0x07, first_uuid, true)]
        );
        send_voice_forwards(&players, outcome.voice_forwards);
        assert_eq!(
            first_receiver.try_recv().unwrap(),
            voice_peer_packet(0x07, second_uuid, false)
        );

        let outcome =
            handle_eagler_v5_injected_message(&ice, &mut players, Some(first_uuid), first_session)
                .unwrap()
                .unwrap();
        send_voice_forwards(&players, outcome.voice_forwards);
        assert_eq!(
            second_receiver.try_recv().unwrap(),
            voice_signal_packet(0x0a, first_uuid, &[0x55])
        );

        let mut disconnect = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x09];
        disconnect.extend_from_slice(second_uuid.as_bytes());
        let outcome = handle_eagler_v5_injected_message(
            &disconnect,
            &mut players,
            Some(first_uuid),
            first_session,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            outcome.responses,
            vec![voice_uuid_packet(0x09, second_uuid)]
        );
        send_voice_forwards(&players, outcome.voice_forwards);
        assert_eq!(
            second_receiver.try_recv().unwrap(),
            voice_uuid_packet(0x09, first_uuid)
        );
    }

    #[test]
    fn accepts_legacy_single_entry_v5_profile_data() {
        let uuid = Uuid::from_bytes([1; 16]);
        let mut profile = vec![EAGLER_PROFILE_DATA_PACKET, b"skin_v2".len() as u8];
        profile.extend_from_slice(b"skin_v2");
        profile.extend_from_slice(&5u16.to_be_bytes());
        profile.extend_from_slice(&[0x01, 0, 0, 0, 1]);

        let mut textures = EaglerPlayerTextures::default_for(&uuid);
        let mut seen_keys = HashSet::new();
        parse_eagler_v5_profile_data(&profile, uuid, &mut textures, &mut seen_keys).unwrap();

        assert!(matches!(textures.skin, EaglerSkin::Preset(1)));
        assert!(seen_keys.contains(b"skin_v2".as_slice()));
    }

    #[test]
    fn serves_uploaded_v5_skin_and_cape_to_uuid_lookups() {
        let uuid = Uuid::from_bytes([1; 16]);
        let skin_pixels = vec![0x5a; EAGLER_CUSTOM_SKIN_SIZE];
        let cape_pixels = vec![0x7b; EAGLER_CUSTOM_CAPE_SIZE];
        let mut profile = vec![EAGLER_PROFILE_DATA_PACKET, 2];
        profile.push(b"skin_v2".len() as u8);
        profile.extend_from_slice(b"skin_v2");
        profile.extend_from_slice(&((skin_pixels.len() + 2) as u16).to_be_bytes());
        profile.extend_from_slice(&[0x02, 0x01]);
        profile.extend_from_slice(&skin_pixels);
        profile.push(b"cape_v1".len() as u8);
        profile.extend_from_slice(b"cape_v1");
        profile.extend_from_slice(&((cape_pixels.len() + 1) as u16).to_be_bytes());
        profile.push(0x02);
        profile.extend_from_slice(&cape_pixels);

        let session_id = Uuid::new_v4();
        let mut textures = EaglerPlayerTextures::default_for(&uuid);
        parse_eagler_v5_profile_data(&profile, uuid, &mut textures, &mut HashSet::new()).unwrap();
        let players = HashMap::from([(
            uuid,
            ActiveEaglerPlayer {
                session_id,
                username: "Player".to_owned(),
                textures,
                voice_sender: None,
                voice_active: false,
                voice_peers: HashMap::new(),
                voice_connect_rate: VoiceRateLimit::default(),
                voice_request_rate: VoiceRateLimit::default(),
                voice_signal_rate: VoiceRateLimit::default(),
            },
        )]);

        let mut skin_request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x01, 0x07];
        skin_request.extend_from_slice(uuid.as_bytes());
        let mut players = players;
        let skin_response =
            handle_eagler_v5_injected_message(&skin_request, &mut players, Some(uuid), session_id)
                .unwrap()
                .unwrap()
                .responses
                .remove(0);
        let mut expected_skin = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x02, 0x07, 0x81];
        expected_skin.extend_from_slice(&skin_pixels);
        assert_eq!(skin_response, expected_skin);

        let mut cape_request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x02, 0x07];
        cape_request.extend_from_slice(uuid.as_bytes());
        let cape_response =
            handle_eagler_v5_injected_message(&cape_request, &mut players, Some(uuid), session_id)
                .unwrap()
                .unwrap()
                .responses
                .remove(0);
        let mut expected_cape = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x04, 0x07];
        expected_cape.extend_from_slice(&cape_pixels);
        assert_eq!(cape_response, expected_cape);

        let mut textures_request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x03, 0x07];
        textures_request.extend_from_slice(uuid.as_bytes());
        let textures_response = handle_eagler_v5_injected_message(
            &textures_request,
            &mut players,
            Some(uuid),
            session_id,
        )
        .unwrap()
        .unwrap()
        .responses
        .remove(0);
        let mut expected_textures = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x05, 0x07];
        protocol::write_varint(&mut expected_textures, -130);
        protocol::write_varint(&mut expected_textures, -1);
        expected_textures.extend_from_slice(&skin_pixels);
        expected_textures.extend_from_slice(&cape_pixels);
        assert_eq!(textures_response, expected_textures);
    }

    #[tokio::test]
    async fn bridges_eagler_login_and_minecraft_play_packets() {
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            let (mut backend, _) = backend_listener.accept().await.unwrap();
            let mut proxy_header = Vec::new();
            loop {
                let mut byte = [0];
                backend.read_exact(&mut byte).await.unwrap();
                proxy_header.push(byte[0]);
                if proxy_header.ends_with(b"\r\n") {
                    break;
                }
            }
            assert!(proxy_header.starts_with(b"PROXY TCP4 127.0.0.1 127.0.0.1 "));

            let handshake = read_frame(&mut backend).await;
            assert_eq!(handshake[0], 0);
            assert_eq!(read_varint_from(&handshake[1..]).0, 776);
            let login_start = read_frame(&mut backend).await;
            assert_eq!(login_start[0], 0);

            backend
                .write_all(&frame_packet(vec![0x03, 0x80, 0x02]))
                .await
                .unwrap();
            backend
                .write_all(&frame_packet(vec![0, 0x02]))
                .await
                .unwrap();
            let login_ack = read_frame(&mut backend).await;
            let mut ack_buffer = frame_packet(login_ack);
            let ack = next_backend_packet(&mut ack_buffer, Some(256))
                .unwrap()
                .unwrap();
            assert_eq!(ack.id, 0x03);

            backend
                .write_all(&frame_packet(vec![0, 0x26, 0x01]))
                .await
                .unwrap();
            let client_packet = read_frame(&mut backend).await;
            let mut packet_buffer = frame_packet(client_packet);
            let packet = next_backend_packet(&mut packet_buffer, Some(256))
                .unwrap()
                .unwrap();
            assert_eq!(packet.data, vec![0x13, 0x07]);
            let client_packet = read_frame(&mut backend).await;
            let mut packet_buffer = frame_packet(client_packet);
            let packet = next_backend_packet(&mut packet_buffer, Some(256))
                .unwrap()
                .unwrap();
            assert_eq!(packet.data, vec![0x07, 0x00]);
            let mut unexpected_data = [0];
            assert!(
                timeout(
                    Duration::from_millis(250),
                    backend.read(&mut unexpected_data)
                )
                .await
                .is_err(),
                "Eagler injected messages must not reach the Minecraft backend"
            );
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let config = Arc::new(Config {
            listen_addr: proxy_addr.to_string(),
            backend_addr: backend_addr.to_string(),
            proxy_protocol: true,
            proxy_destination: Some(proxy_addr),
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            ..Config::default()
        });
        let app = router(config, proxy_addr);
        let proxy_task = tokio::spawn(async move {
            axum::serve(
                proxy_listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let (mut websocket, _) = connect_async(format!("ws://{proxy_addr}/26.2"))
            .await
            .unwrap();
        websocket
            .send(ClientMessage::Binary(client_version_packet(776).into()))
            .await
            .unwrap();
        let version = websocket.next().await.unwrap().unwrap().into_data();
        assert_eq!(&version[..5], &[0x02, 0, 5, 3, 8]);

        websocket
            .send(ClientMessage::Binary(client_login_packet("Player").into()))
            .await
            .unwrap();
        let allow = websocket.next().await.unwrap().unwrap().into_data();
        assert_eq!(&allow[..2], &[0x05, 6]);
        let finish = websocket.next().await.unwrap().unwrap().into_data();
        assert_eq!(finish.as_ref(), &[0x09]);
        let play = websocket.next().await.unwrap().unwrap().into_data();
        assert_eq!(play.as_ref(), &[0x26, 0x01]);

        let mut profile_data = vec![EAGLER_PROFILE_DATA_PACKET, 1, 4];
        profile_data.extend_from_slice(b"test");
        profile_data.extend_from_slice(&0u16.to_be_bytes());
        websocket
            .send(ClientMessage::Binary(
                vec![0x07, 1, 1, b'x', 0, 2, 0xaa].into(),
            ))
            .await
            .unwrap();
        websocket
            .send(ClientMessage::Binary(profile_data.into()))
            .await
            .unwrap();
        websocket
            .send(ClientMessage::Binary(vec![0x08].into()))
            .await
            .unwrap();
        websocket
            .send(ClientMessage::Binary(vec![0x13, 0x07].into()))
            .await
            .unwrap();
        websocket
            .send(ClientMessage::Binary(vec![0x07, 0x00].into()))
            .await
            .unwrap();
        let mut texture_request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x03, 0x07];
        texture_request.extend_from_slice(&[0; 16]);
        websocket
            .send(ClientMessage::Binary(texture_request.into()))
            .await
            .unwrap();
        let texture_response = timeout(Duration::from_secs(2), websocket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap()
            .into_data();
        assert_eq!(texture_response.as_ref(), &[0xee, 0x05, 0x07, 0, 0]);
        backend_task.await.unwrap();
        proxy_task.abort();
    }

    async fn read_frame(reader: &mut (impl AsyncRead + Unpin)) -> Vec<u8> {
        let mut length_bytes = Vec::new();
        let length = loop {
            let mut byte = [0];
            reader.read_exact(&mut byte).await.unwrap();
            length_bytes.push(byte[0]);
            if byte[0] & 0x80 == 0 {
                break read_varint_from(&length_bytes).0 as usize;
            }
        };
        let mut data = vec![0; length];
        reader.read_exact(&mut data).await.unwrap();
        data
    }

    fn read_varint_from(data: &[u8]) -> (i32, usize) {
        let mut result = 0u32;
        for (index, byte) in data.iter().copied().enumerate() {
            result |= ((byte & 0x7f) as u32) << (index * 7);
            if byte & 0x80 == 0 {
                return (result as i32, index + 1);
            }
        }
        panic!("incomplete test VarInt");
    }

    fn client_version_packet(protocol: u16) -> Vec<u8> {
        let mut packet = vec![0x01, 0x02];
        packet.extend_from_slice(&3u16.to_be_bytes());
        for version in [3u16, 4, 5] {
            packet.extend_from_slice(&version.to_be_bytes());
        }
        packet.extend_from_slice(&1u16.to_be_bytes());
        packet.extend_from_slice(&protocol.to_be_bytes());
        for value in ["Eaglercraft 26.2", "26.2"] {
            packet.push(value.len() as u8);
            packet.extend_from_slice(value.as_bytes());
        }
        packet.extend_from_slice(&[0, 0]);
        packet
    }

    fn client_login_packet(username: &str) -> Vec<u8> {
        let mut packet = vec![0x04];
        for value in [username, "default"] {
            packet.push(value.len() as u8);
            packet.extend_from_slice(value.as_bytes());
        }
        packet.extend_from_slice(&[0, 0, 0, 0, 0]);
        packet
    }

    #[tokio::test]
    async fn answers_eagler_motd_from_minecraft_backend() {
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let backend_task = tokio::spawn(async move {
            for expected_protocol in [777, 47] {
                let (mut backend, _) = backend_listener.accept().await.unwrap();
                let mut proxy_header = Vec::new();
                loop {
                    let mut byte = [0];
                    backend.read_exact(&mut byte).await.unwrap();
                    proxy_header.push(byte[0]);
                    if proxy_header.ends_with(b"\r\n") {
                        break;
                    }
                }
                let status_handshake = read_frame(&mut backend).await;
                assert_eq!(status_handshake[0], 0);
                assert_eq!(
                    read_varint_from(&status_handshake[1..]).0,
                    expected_protocol
                );
                assert_eq!(
                    status_handshake[status_handshake.len() - 1],
                    1,
                    "Minecraft handshake must enter status state"
                );
                assert_eq!(read_frame(&mut backend).await, [0]);

                if expected_protocol == 777 {
                    continue;
                }

                let status = serde_json::json!({
                    "description": {
                        "text": "Welcome ",
                        "extra": [{"text": "players"}, {"text": "\nHave fun"}]
                    },
                    "players": {
                        "online": 2,
                        "max": 30,
                        "sample": [{"name": "Alex"}]
                    }
                })
                .to_string();
                let mut packet = vec![0];
                crate::protocol::write_varint(&mut packet, status.len() as i32);
                packet.extend_from_slice(status.as_bytes());
                backend.write_all(&frame_packet(packet)).await.unwrap();
            }
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let config = Arc::new(Config {
            listen_addr: proxy_addr.to_string(),
            backend_addr: backend_addr.to_string(),
            proxy_protocol: true,
            proxy_destination: Some(proxy_addr),
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap()],
            ..Config::default()
        });
        let app = router(config, proxy_addr);
        let proxy_task = tokio::spawn(async move {
            axum::serve(
                proxy_listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let (mut websocket, _) = connect_async(format!("ws://{proxy_addr}/")).await.unwrap();
        websocket
            .send(ClientMessage::Text("Accept: MOTD".into()))
            .await
            .unwrap();
        let response = websocket
            .next()
            .await
            .unwrap()
            .unwrap()
            .into_text()
            .unwrap();
        let response: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(response["type"], "motd");
        assert_eq!(
            response["data"]["motd"],
            serde_json::json!(["Welcome players", "Have fun"])
        );
        assert_eq!(response["data"]["online"], 2);
        assert_eq!(response["data"]["max"], 30);
        assert_eq!(response["data"]["players"], serde_json::json!(["Alex"]));

        backend_task.await.unwrap();
        proxy_task.abort();
    }

    #[tokio::test]
    async fn verifies_server_list_code_once() {
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let config = Arc::new(Config {
            server_verify_code: "verification-code".to_owned(),
            ..Config::default()
        });
        let app = router(config, proxy_addr);
        let proxy_task = tokio::spawn(async move {
            axum::serve(
                proxy_listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let query = |code: &str| format!("Accept: {code}");
        let incorrect = query("incorrect");
        let (mut websocket, _) = connect_async(format!("ws://{proxy_addr}/")).await.unwrap();
        websocket
            .send(ClientMessage::Text(incorrect.into()))
            .await
            .unwrap();
        let response = timeout(Duration::from_secs(2), websocket.next())
            .await
            .unwrap();
        assert!(!matches!(
            response,
            Some(Ok(ClientMessage::Text(text))) if text == "OK"
        ));

        let code_hash = hash_server_verify_code("verification-code");
        for expected_ok in [true, false] {
            let (mut websocket, _) = connect_async(format!("ws://{proxy_addr}/")).await.unwrap();
            websocket
                .send(ClientMessage::Text(query(&code_hash).into()))
                .await
                .unwrap();
            let response = timeout(Duration::from_secs(2), websocket.next())
                .await
                .unwrap();
            assert_eq!(
                matches!(
                    response,
                    Some(Ok(ClientMessage::Text(text))) if text == "OK"
                ),
                expected_ok
            );
        }

        proxy_task.abort();
    }

    #[tokio::test]
    async fn serves_default_page_for_http_requests_with_backend_icon() {
        let backend_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let backend_addr = backend_listener.local_addr().unwrap();
        let icon_pixels = [20, 40, 60, 255].repeat(64 * 64);
        let favicon = {
            let icon = image::RgbaImage::from_raw(64, 64, icon_pixels.clone()).unwrap();
            let mut png = Cursor::new(Vec::new());
            image::DynamicImage::ImageRgba8(icon)
                .write_to(&mut png, image::ImageFormat::Png)
                .unwrap();
            format!(
                "data:image/png;base64,{}",
                STANDARD.encode(png.into_inner())
            )
        };
        let expected_icon_url = server_icon_data_url(&icon_pixels).unwrap();
        let expected_favicon = favicon.clone();
        let backend_task = tokio::spawn(async move {
            let (mut backend, _) = backend_listener.accept().await.unwrap();
            let handshake = read_frame(&mut backend).await;
            assert_eq!(handshake[0], 0);
            assert_eq!(read_frame(&mut backend).await, [0]);

            let status = serde_json::json!({
                "description": "Test server",
                "favicon": expected_favicon
            })
            .to_string();
            let mut packet = vec![0];
            protocol::write_varint(&mut packet, status.len() as i32);
            packet.extend_from_slice(status.as_bytes());
            backend.write_all(&frame_packet(packet)).await.unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let public_addr = "198.51.100.10:29954".parse().unwrap();
        let config = Arc::new(Config {
            backend_addr: backend_addr.to_string(),
            advertised_ip: "wss://play.example.com".to_owned(),
            advertised_name: "<VIP & Crew>".to_owned(),
            proxy_protocol: false,
            proxy_destination: Some(public_addr),
            ..Config::default()
        });
        let app = router(config, proxy_addr);
        let proxy_task = tokio::spawn(async move {
            axum::serve(
                proxy_listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        client
            .write_all(
                format!("GET / HTTP/1.1\r\nHost: {proxy_addr}\r\nConnection: close\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8(response).unwrap();
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();

        assert!(headers.starts_with("HTTP/1.1 200"));
        assert!(
            headers
                .to_ascii_lowercase()
                .contains("content-type: text/html")
        );
        assert!(body.contains("&lt;VIP &amp; Crew&gt;"));
        assert!(body.contains("wss://play.example.com"));
        assert_eq!(body.matches(&expected_icon_url).count(), 2);

        backend_task.await.unwrap();
        proxy_task.abort();
    }
}
