use crate::config::ProxyProtocolVersion;
use std::net::{IpAddr, SocketAddr};

use super::client::normalize_socket_addr;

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
