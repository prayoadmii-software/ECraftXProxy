use anyhow::{Context, Result};
use axum::{
    http::HeaderMap,
    response::{Html, IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use std::{io::Cursor, net::SocketAddr};

use super::{
    AppState,
    client::{normalize_socket_addr, trusted_address},
};
use crate::{config::Config, motd};
use tracing::warn;

pub(super) async fn serve_default_page(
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

pub(super) fn advertised_server_address(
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

pub(super) fn render_default_page(
    server_name: &str,
    server_address: &str,
    icon_url: Option<&str>,
) -> String {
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
    include_str!("../../default.html")
        .replace("{{SERVER_NAME}}", &escape_html(server_name))
        .replace("{{SERVER_ADDRESS}}", &escape_html(server_address))
        .replace("{{SERVER_ICON_FAVICON}}", &favicon)
        .replace("{{SERVER_ICON_IMAGE}}", &server_icon)
}

pub(super) fn server_icon_data_url(pixels: &[u8]) -> Result<String> {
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
