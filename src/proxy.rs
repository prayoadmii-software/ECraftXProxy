use crate::{
    config::{Config, ProxyProtocolVersion},
    motd,
    protocol::{
        self, BackendPacket, frame_client_packet, minecraft_cookie_response, minecraft_handshake,
        minecraft_login_acknowledged, minecraft_login_start, next_backend_packet, offline_uuid,
        parse_compression_threshold, parse_login_cookie_request, parse_login_request,
        server_allow_login, server_error,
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
    response::{IntoResponse, Response},
    routing::any,
};
use futures_util::SinkExt;
use ipnet::IpNet;
use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
    sync::{OwnedSemaphorePermit, Semaphore},
};
use tracing::{debug, info, warn};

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
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    ClientHandshake,
    ClientLogin,
    BackendLogin,
    Play,
}

pub fn router(config: Arc<Config>, listening_addr: SocketAddr) -> Router {
    let state = AppState {
        connections: Arc::new(Semaphore::new(config.max_connections)),
        config,
        listening_addr,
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
    websocket: WebSocketUpgrade,
) -> Response {
    let permit = match state.connections.clone().try_acquire_owned() {
        Ok(permit) => permit,
        Err(_) => return StatusCode::SERVICE_UNAVAILABLE.into_response(),
    };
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
                                let username = match parse_login_request(
                                    payload,
                                    eagler_protocol,
                                    selected_auth_username.as_deref(),
                                ) {
                                    Ok(username) => username,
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
                                if send_binary(
                                    &mut websocket,
                                    server_allow_login(
                                        &username,
                                        offline_uuid(&username),
                                        eagler_protocol,
                                    ),
                                )
                                .await
                                .is_err()
                                {
                                    break;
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
                            Phase::BackendLogin => {
                                // The Eagler login flow may send profile data while the
                                // corresponding Java login is still in progress.
                                if payload.first() == Some(&0x07) {
                                    continue;
                                }
                            }
                            Phase::Play => {
                                if selected_eagler_protocol == Some(5)
                                    && payload.first() == Some(&EAGLER_INJECTED_MESSAGE_MARKER)
                                {
                                    let outcome = match handle_eagler_v5_injected_message(payload) {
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
    let _ = websocket.close().await;
}

fn parse_motd_accept(text: &str) -> Option<&str> {
    let text = text.trim();
    let prefix = text.get(..7)?;
    if !prefix.eq_ignore_ascii_case("Accept:") {
        return None;
    }
    let accept = text.get(7..)?.trim();
    let lower = accept.to_ascii_lowercase();
    if lower == "motd" || lower.starts_with("motd.") {
        Some(accept)
    } else {
        None
    }
}

enum BackendLoginEvent {
    Continue,
    Success,
}

async fn handle_backend_login_packet(
    packet: BackendPacket,
    compression_threshold: &mut Option<usize>,
    minecraft_protocol: u16,
    backend_writer: Option<&mut OwnedWriteHalf>,
) -> Result<BackendLoginEvent> {
    match packet.id {
        0x00 => bail!("backend rejected the login"),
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
}

fn handle_eagler_v5_injected_message(
    payload: &[u8],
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
            handle_eagler_v5_packet(packet, &mut outcome)?;
            offset = end;
        }
        if offset != body.len() {
            bail!("unexpected trailing bytes in Eagler multi-packet");
        }
    } else {
        handle_eagler_v5_packet(body, &mut outcome)?;
    }

    Ok(Some(outcome))
}

fn handle_eagler_v5_packet(
    packet: &[u8],
    outcome: &mut EaglerInjectedMessageOutcome,
) -> Result<()> {
    let packet_id = *packet.first().context("missing Eagler V5 packet ID")?;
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

    let skin_id = default_eagler_skin_id(uuid);
    let (response_id, response_fields) = match packet_id {
        1 => (1, vec![skin_id]),
        2 => (3, vec![0]),
        3 => (5, vec![skin_id, 0]),
        _ => unreachable!("only Eagler skin request IDs are handled"),
    };
    let mut response = vec![EAGLER_INJECTED_MESSAGE_MARKER, response_id];
    protocol::write_varint(&mut response, request_id);
    for field in response_fields {
        protocol::write_varint(&mut response, field);
    }
    outcome.responses.push(response);
    Ok(())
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
        net::TcpListener,
        time::{Duration, timeout},
    };
    use tokio_tungstenite::{connect_async, tungstenite::Message as ClientMessage};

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
    fn answers_v5_texture_requests_with_default_skin_and_cape() {
        let mut request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x03, 0x07];
        request.extend_from_slice(&[0; 16]);

        let outcome = handle_eagler_v5_injected_message(&request)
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

        let outcome = handle_eagler_v5_injected_message(&request)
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
        assert!(handle_eagler_v5_injected_message(&request).is_err());
    }

    #[test]
    fn keeps_unsupported_v5_messages_off_the_minecraft_stream() {
        let outcome = handle_eagler_v5_injected_message(&[EAGLER_INJECTED_MESSAGE_MARKER, 0x06])
            .unwrap()
            .unwrap();
        assert!(outcome.responses.is_empty());
        assert_eq!(outcome.unsupported_packet_ids, vec![0x06]);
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

        websocket
            .send(ClientMessage::Binary(vec![0x13, 0x07].into()))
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
}
