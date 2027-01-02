use anyhow::{Context, Result, bail};
use axum::extract::ws::{Message, WebSocket};
use std::net::SocketAddr;
use tokio::{
    io::AsyncWriteExt,
    net::tcp::{OwnedReadHalf, OwnedWriteHalf},
};

use super::{AppState, proxy_protocol_header};
use crate::{
    motd,
    protocol::{
        self, BackendPacket, minecraft_cookie_response, minecraft_handshake,
        minecraft_login_acknowledged, minecraft_login_start, parse_compression_threshold,
        parse_login_cookie_request,
    },
};

pub(super) enum BackendLoginEvent {
    Continue,
    Rejected(String),
    Success,
}

fn play_disconnect_packet_id(minecraft_protocol: u16) -> i32 {
    match minecraft_protocol {
        47 => 0x40,
        107 | 210 | 315 | 340 | 393 | 401 | 477 | 575 | 578 | 735 | 736 | 751 | 753 | 754 | 755
        | 756 | 757 | 758 | 759 => 0x1a,
        760 | 761 | 762 | 763 => 0x17,
        764 | 765 => 0x1b,
        766 => 0x72,
        _ => -1,
    }
}

pub(super) fn parse_play_disconnect(
    packet: &crate::protocol::BackendPacket,
    minecraft_protocol: u16,
) -> Option<String> {
    if packet.id != play_disconnect_packet_id(minecraft_protocol) {
        return None;
    }
    let reason = protocol::parse_login_disconnect(&packet.body).ok()?;
    Some(backend_disconnect_message(&reason))
}

pub(super) async fn handle_backend_login_packet(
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

pub(super) fn backend_disconnect_message(reason: &str) -> String {
    serde_json::from_str::<serde_json::Value>(reason)
        .ok()
        .map(|component| motd::component_to_legacy(&component))
        .filter(|message| !message.is_empty())
        .unwrap_or_else(|| reason.to_owned())
}

pub(super) async fn connect_backend(
    state: &AppState,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    minecraft_protocol: u16,
    username: &str,
) -> Result<(OwnedReadHalf, OwnedWriteHalf)> {
    let backend_port = state.config.backend_port()?;
    let stream = tokio::net::TcpStream::connect(state.config.backend_addr.as_str())
        .await
        .with_context(|| format!("cannot connect to backend {}", state.config.backend_addr))?;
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
            backend_port,
        ))
        .await
        .context("failed to send Minecraft handshake")?;
    writer
        .write_all(&minecraft_login_start(minecraft_protocol, username))
        .await
        .context("failed to send Minecraft login start")?;

    Ok((reader, writer))
}

pub(super) async fn send_binary(websocket: &mut WebSocket, payload: Vec<u8>) -> Result<()> {
    websocket
        .send(Message::Binary(payload.into()))
        .await
        .context("failed to write WebSocket binary message")
}
