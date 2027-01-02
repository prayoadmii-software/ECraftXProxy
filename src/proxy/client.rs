use anyhow::{Context, Result};
use axum::http::{HeaderMap, HeaderName};
use ipnet::IpNet;
use std::net::{IpAddr, SocketAddr};

use crate::config::Config;

pub(super) fn resolve_client(
    remote: SocketAddr,
    headers: &HeaderMap,
    config: &Config,
) -> Result<SocketAddr> {
    let remote = normalize_socket_addr(remote);
    if !config.enable_real_ip_header || !trusted_address(remote.ip(), &config.trusted_proxies) {
        return Ok(remote);
    }
    let header_name = HeaderName::from_bytes(config.real_ip_header.as_bytes())
        .context("real_ip_header must be a valid HTTP header name")?;
    let Some(value) = headers.get(header_name) else {
        return Ok(remote);
    };
    let ip = value
        .to_str()
        .with_context(|| format!("{} is not valid ASCII", config.real_ip_header))?
        .parse::<IpAddr>()
        .with_context(|| format!("{} must contain one IP address", config.real_ip_header))?;
    Ok(SocketAddr::new(ip, remote.port()))
}

pub(super) fn normalize_socket_addr(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => address
            .ip()
            .to_ipv4_mapped()
            .map(|ip| SocketAddr::new(IpAddr::V4(ip), address.port()))
            .unwrap_or(SocketAddr::V6(address)),
        SocketAddr::V4(_) => address,
    }
}

pub(super) fn trusted_address(address: IpAddr, trusted_proxies: &[IpNet]) -> bool {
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
