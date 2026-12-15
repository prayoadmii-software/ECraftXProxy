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
    let mut current_style = Some(LegacyStyle::default());
    append_component(component, LegacyStyle::default(), out, &mut current_style);
}

pub(crate) fn component_to_legacy(component: &Value) -> String {
    let mut text = String::new();
    append_component_text(component, &mut text);
    text
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct LegacyStyle {
    color: Option<char>,
    obfuscated: bool,
    bold: bool,
    strikethrough: bool,
    underlined: bool,
    italic: bool,
}

fn append_component(
    component: &Value,
    inherited_style: LegacyStyle,
    out: &mut String,
    current_style: &mut Option<LegacyStyle>,
) {
    match component {
        Value::String(text) => append_styled_text(text, inherited_style, out, current_style),
        Value::Array(children) => {
            for child in children {
                append_component(child, inherited_style, out, current_style);
            }
        }
        Value::Object(object) => {
            let style = component_style(object, inherited_style);
            if let Some(text) = object.get("text").and_then(Value::as_str) {
                append_styled_text(text, style, out, current_style);
            } else if let Some(translation) = object.get("translate").and_then(Value::as_str) {
                append_styled_text(translation, style, out, current_style);
            }
            if let Some(children) = object.get("extra") {
                append_component(children, style, out, current_style);
            }
        }
        _ => {}
    }
}

fn component_style(object: &serde_json::Map<String, Value>, mut style: LegacyStyle) -> LegacyStyle {
    if let Some(color) = object.get("color").and_then(Value::as_str) {
        if color.eq_ignore_ascii_case("reset") {
            style.color = None;
        } else if let Some(color) = legacy_color(color) {
            style.color = Some(color);
        }
    }
    if let Some(value) = object.get("obfuscated").and_then(Value::as_bool) {
        style.obfuscated = value;
    }
    if let Some(value) = object.get("bold").and_then(Value::as_bool) {
        style.bold = value;
    }
    if let Some(value) = object.get("strikethrough").and_then(Value::as_bool) {
        style.strikethrough = value;
    }
    if let Some(value) = object.get("underlined").and_then(Value::as_bool) {
        style.underlined = value;
    }
    if let Some(value) = object.get("italic").and_then(Value::as_bool) {
        style.italic = value;
    }
    style
}

fn append_styled_text(
    text: &str,
    style: LegacyStyle,
    out: &mut String,
    current_style: &mut Option<LegacyStyle>,
) {
    if *current_style != Some(style) {
        write_legacy_style(style, out);
        *current_style = Some(style);
    }
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        out.push(character);
        match character {
            '§' => {
                if let Some(code) = characters.next() {
                    out.push(code);
                    *current_style = apply_legacy_code(*current_style, code);
                } else {
                    *current_style = None;
                }
            }
            '\n' => {
                let line_style = current_style.unwrap_or(style);
                if line_style != LegacyStyle::default() {
                    write_legacy_style(line_style, out);
                }
                *current_style = Some(line_style);
            }
            _ => {}
        }
    }
}

fn write_legacy_style(style: LegacyStyle, out: &mut String) {
    out.push_str("§r");
    if let Some(color) = style.color {
        out.push('§');
        out.push(color);
    }
    for (enabled, code) in [
        (style.obfuscated, 'k'),
        (style.bold, 'l'),
        (style.strikethrough, 'm'),
        (style.underlined, 'n'),
        (style.italic, 'o'),
    ] {
        if enabled {
            out.push('§');
            out.push(code);
        }
    }
}

fn apply_legacy_code(style: Option<LegacyStyle>, code: char) -> Option<LegacyStyle> {
    let mut style = style.unwrap_or_default();
    match code.to_ascii_lowercase() {
        color @ ('0'..='9' | 'a'..='f') => {
            style = LegacyStyle {
                color: Some(color),
                ..LegacyStyle::default()
            };
        }
        'k' => style.obfuscated = true,
        'l' => style.bold = true,
        'm' => style.strikethrough = true,
        'n' => style.underlined = true,
        'o' => style.italic = true,
        'r' => style = LegacyStyle::default(),
        _ => return None,
    }
    Some(style)
}

fn legacy_color(color: &str) -> Option<char> {
    let color = color.to_ascii_lowercase();
    let code = match color.as_str() {
        "black" => Some('0'),
        "dark_blue" => Some('1'),
        "dark_green" => Some('2'),
        "dark_aqua" => Some('3'),
        "dark_red" => Some('4'),
        "dark_purple" => Some('5'),
        "gold" => Some('6'),
        "gray" => Some('7'),
        "dark_gray" => Some('8'),
        "blue" => Some('9'),
        "green" => Some('a'),
        "aqua" => Some('b'),
        "red" => Some('c'),
        "light_purple" => Some('d'),
        "yellow" => Some('e'),
        "white" => Some('f'),
        _ => None,
    };
    if code.is_some() {
        return code;
    }

    let hex = color.strip_prefix('#')?;
    if hex.len() != 6 {
        return None;
    }
    let rgb = (
        u8::from_str_radix(&hex[0..2], 16).ok()?,
        u8::from_str_radix(&hex[2..4], 16).ok()?,
        u8::from_str_radix(&hex[4..6], 16).ok()?,
    );
    const LEGACY_PALETTE: [(char, (u8, u8, u8)); 16] = [
        ('0', (0, 0, 0)),
        ('1', (0, 0, 170)),
        ('2', (0, 170, 0)),
        ('3', (0, 170, 170)),
        ('4', (170, 0, 0)),
        ('5', (170, 0, 170)),
        ('6', (255, 170, 0)),
        ('7', (170, 170, 170)),
        ('8', (85, 85, 85)),
        ('9', (85, 85, 255)),
        ('a', (85, 255, 85)),
        ('b', (85, 255, 255)),
        ('c', (255, 85, 85)),
        ('d', (255, 85, 255)),
        ('e', (255, 255, 85)),
        ('f', (255, 255, 255)),
    ];
    LEGACY_PALETTE
        .iter()
        .min_by_key(|(_, (red, green, blue))| {
            let dr = i32::from(rgb.0) - i32::from(*red);
            let dg = i32::from(rgb.1) - i32::from(*green);
            let db = i32::from(rgb.2) - i32::from(*blue);
            dr * dr + dg * dg + db * db
        })
        .map(|(code, _)| *code)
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
    fn preserves_json_motd_colors_and_styles_as_legacy_codes() {
        let description = json!({
            "text": "Welcome ",
            "color": "green",
            "bold": true,
            "extra": [
                {"text": "players", "color": "#ff5555", "bold": false},
                {"text": "!"}
            ]
        });
        let mut motd = String::new();
        append_component_text(&description, &mut motd);

        assert_eq!(motd, "§r§a§lWelcome §r§cplayers§r§a§l!");
    }

    #[test]
    fn preserves_legacy_motd_formatting_codes_in_text() {
        let description = json!({
            "text": "§cRed",
            "extra": [{"text": " plain"}]
        });
        let mut motd = String::new();
        append_component_text(&description, &mut motd);

        assert_eq!(motd, "§cRed§r plain");
    }

    #[test]
    fn carries_motd_styles_to_the_next_line() {
        let description = json!({
            "text": "First line\n",
            "color": "green",
            "bold": true,
            "extra": [{"text": "Second line"}]
        });
        let mut motd = String::new();
        append_component_text(&description, &mut motd);

        assert_eq!(
            motd.split('\n').collect::<Vec<_>>(),
            ["§r§a§lFirst line", "§r§a§lSecond line"]
        );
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
