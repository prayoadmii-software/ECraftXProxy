use crate::{
    config::Config,
    protocol::{self, next_backend_packet},
    proxy::proxy_protocol_header,
};
use anyhow::{Context, Result, bail};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use image::{ImageFormat, imageops::FilterType};
use serde_json::{Value, json};
use std::{
    net::SocketAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};
use uuid::Uuid;

const MAX_STATUS_PACKET_SIZE: usize = 2 * 1024 * 1024;
const MAX_PLAYER_SAMPLES: usize = 10;

pub async fn query_backend(
    config: &Config,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    minecraft_protocol: u16,
    accept: &str,
) -> Result<(String, Option<Vec<u8>>)> {
    let response = timeout(
        Duration::from_secs(5),
        async {
            if let Some(response) = query_backend_inner(
                config,
                client,
                proxy_destination,
                minecraft_protocol,
                accept,
            )
            .await?
            {
                return Ok(response);
            }

            if minecraft_protocol == 47 {
                bail!("Minecraft backend closed before returning status for protocol 47");
            }

            tracing::debug!(
                minecraft_protocol,
                "backend closed status connection; retrying with Minecraft protocol 47"
            );
            query_backend_inner(config, client, proxy_destination, 47, accept)
                .await?
                .context("Minecraft backend closed before returning status for both requested and fallback protocols")
        },
    )
    .await
    .context("Minecraft backend status query timed out")?;
    response.with_context(|| {
        format!(
            "status query to backend {} failed (Minecraft protocol {}, HAProxy PROXY protocol enabled={}, version={:?})",
            config.backend_addr,
            minecraft_protocol,
            config.proxy_protocol,
            config.proxy_protocol_version
        )
    })
}

async fn query_backend_inner(
    config: &Config,
    client: SocketAddr,
    proxy_destination: SocketAddr,
    minecraft_protocol: u16,
    accept: &str,
) -> Result<Option<(String, Option<Vec<u8>>)>> {
    let backend_addr = config
        .backend_addr
        .parse::<SocketAddr>()
        .context("invalid backend_addr")?;
    let mut stream = TcpStream::connect(backend_addr)
        .await
        .with_context(|| format!("cannot connect to Minecraft backend {backend_addr}"))?;

    if config.proxy_protocol {
        stream
            .write_all(&proxy_protocol_header(
                client,
                proxy_destination,
                config.proxy_protocol_version,
            ))
            .await
            .context("failed to write HAProxy PROXY header for status query")?;
    }
    stream
        .write_all(&protocol::minecraft_status_handshake(
            minecraft_protocol,
            &config.virtual_host,
            backend_addr.port(),
        ))
        .await
        .context("failed to send Minecraft status handshake")?;
    stream
        .write_all(&protocol::minecraft_status_request())
        .await
        .context("failed to request Minecraft server status")?;

    let mut buffer = Vec::new();
    let mut read_buffer = [0u8; 8192];
    let status = loop {
        let count = stream
            .read(&mut read_buffer)
            .await
            .context("failed to read Minecraft server status")?;
        if count == 0 {
            break None;
        }
        buffer.extend_from_slice(&read_buffer[..count]);
        if buffer.len() > MAX_STATUS_PACKET_SIZE {
            bail!("Minecraft backend status response is too large");
        }
        if let Some(packet) = next_backend_packet(&mut buffer, None)? {
            if packet.id != 0 {
                bail!("backend sent unexpected status packet {}", packet.id);
            }
            break Some(protocol::parse_status_response(&packet.body)?);
        }
    };

    let Some(status) = status else {
        return Ok(None);
    };
    let icon = if accept.to_ascii_lowercase().contains("noicon") {
        None
    } else {
        match decode_favicon(status.get("favicon")) {
            Ok(icon) => icon,
            Err(error) => {
                tracing::warn!(%error, "could not decode Minecraft server icon");
                None
            }
        }
    };
    Ok(Some((
        create_eagler_response(&status, &config.virtual_host, icon.is_some()),
        icon,
    )))
}

fn create_eagler_response(status: &Value, server_name: &str, has_icon: bool) -> String {
    let mut description = String::new();
    if let Some(value) = status.get("description") {
        append_component_text(value, &mut description);
    }
    let mut motd: Vec<String> = description.split('\n').take(2).map(str::to_owned).collect();
    if motd.is_empty() {
        motd.push(server_name.to_owned());
    }

    let online = status
        .pointer("/players/online")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let max = status
        .pointer("/players/max")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let players = status
        .pointer("/players/sample")
        .and_then(Value::as_array)
        .map(|sample| {
            sample
                .iter()
                .take(MAX_PLAYER_SAMPLES)
                .filter_map(|player| player.get("name").and_then(Value::as_str))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;

    json!({
        "name": server_name,
        "brand": "ECraftXProxy",
        "vers": env!("CARGO_PKG_VERSION"),
        "plaf": "rust",
        "cracked": true,
        "time": time,
        "uuid": Uuid::new_v4().to_string(),
        "type": "motd",
        "data": {
            "cache": false,
            "motd": motd,
            "icon": has_icon,
            "online": online,
            "max": max,
            "players": players,
        }
    })
    .to_string()
}

fn append_component_text(component: &Value, out: &mut String) {
    match component {
        Value::String(text) => out.push_str(text),
        Value::Array(children) => {
            for child in children {
                append_component_text(child, out);
            }
        }
        Value::Object(object) => {
            if let Some(text) = object.get("text").and_then(Value::as_str) {
                out.push_str(text);
            } else if let Some(translation) = object.get("translate").and_then(Value::as_str) {
                out.push_str(translation);
            }
            if let Some(children) = object.get("extra") {
                append_component_text(children, out);
            }
        }
        _ => {}
    }
}

fn decode_favicon(value: Option<&Value>) -> Result<Option<Vec<u8>>> {
    let Some(value) = value.and_then(Value::as_str) else {
        return Ok(None);
    };
    let encoded = value
        .strip_prefix("data:image/png;base64,")
        .context("server favicon is not a PNG data URL")?;
    let bytes = STANDARD
        .decode(encoded)
        .context("server favicon is not valid base64")?;
    let image = image::load_from_memory_with_format(&bytes, ImageFormat::Png)
        .context("server favicon is not a valid PNG")?
        .to_rgba8();
    let image = if image.dimensions() == (64, 64) {
        image
    } else {
        image::imageops::resize(&image, 64, 64, FilterType::Lanczos3)
    };
    Ok(Some(image.into_raw()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{DynamicImage, ImageBuffer, Rgba};
    use std::io::Cursor;

    #[test]
    fn converts_minecraft_status_json_to_eagler_motd() {
        let status = json!({
            "description": {
                "text": "Welcome ",
                "extra": [{"text": "to the server"}, {"text": "\nHave fun!"}]
            },
            "players": {
                "online": 3,
                "max": 20,
                "sample": [{"name": "Alex"}, {"name": "Steve"}]
            }
        });
        let response: Value =
            serde_json::from_str(&create_eagler_response(&status, "play.example", false)).unwrap();
        assert_eq!(response["type"], "motd");
        assert_eq!(
            response["data"]["motd"],
            json!(["Welcome to the server", "Have fun!"])
        );
        assert_eq!(response["data"]["online"], 3);
        assert_eq!(response["data"]["max"], 20);
        assert_eq!(response["data"]["players"], json!(["Alex", "Steve"]));
        assert_eq!(response["data"]["icon"], false);
    }

    #[test]
    fn decodes_backend_favicon_as_eagler_rgba_pixels() {
        let pixels = ImageBuffer::from_pixel(64, 64, Rgba([10, 20, 30, 255]));
        let mut png = Cursor::new(Vec::new());
        DynamicImage::ImageRgba8(pixels)
            .write_to(&mut png, ImageFormat::Png)
            .unwrap();
        let favicon = format!(
            "data:image/png;base64,{}",
            STANDARD.encode(png.into_inner())
        );
        let status = json!({ "favicon": favicon });

        let icon = decode_favicon(status.get("favicon")).unwrap().unwrap();
        assert_eq!(icon.len(), 64 * 64 * 4);
        assert_eq!(&icon[..4], &[10, 20, 30, 255]);
    }
}
