use anyhow::{Context, Result, bail};
use axum::http::{HeaderName, uri::Authority};
use ipnet::IpNet;
use serde::Deserialize;
use std::{collections::HashMap, fs, net::SocketAddr, path::Path};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocolVersion {
    #[default]
    V1,
    V2,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub listen_addr: String,
    pub advertised_ip: String,
    pub advertised_name: String,
    pub backend_addr: String,
    pub virtual_host: String,
    pub server_verify_code: String,
    pub minecraft_protocol: i32,
    pub protocol_routes: HashMap<String, i32>,
    pub proxy_protocol: bool,
    pub proxy_protocol_version: ProxyProtocolVersion,
    pub proxy_destination: Option<SocketAddr>,
    pub enable_real_ip_header: bool,
    pub real_ip_header: String,
    pub trusted_proxies: Vec<IpNet>,
    pub max_connections: usize,
    pub voice_chat_enabled: bool,
    pub voice_ice_servers: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            listen_addr: "0.0.0.0:8081".to_owned(),
            advertised_ip: String::new(),
            advertised_name: String::new(),
            backend_addr: "127.0.0.1:25565".to_owned(),
            virtual_host: "localhost".to_owned(),
            server_verify_code: String::new(),
            minecraft_protocol: -1,
            protocol_routes: HashMap::from([("/26.4".to_owned(), 778), ("/26.4.1".to_owned(), 779)]),
            proxy_protocol: false,
            proxy_protocol_version: ProxyProtocolVersion::default(),
            proxy_destination: None,
            enable_real_ip_header: true,
            real_ip_header: "CF-Connecting-IP".to_owned(),
            trusted_proxies: vec!["127.0.0.1/32".parse().unwrap(), "::1/128".parse().unwrap()],
            max_connections: 1024,
            voice_chat_enabled: false,
            voice_ice_servers: Vec::new(),
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path).with_context(|| format!("unable to read configuration file {}", path.display()))?;
        let config: Self = toml::from_str(&contents).with_context(|| format!("invalid TOML in {}", path.display()))?;

        config.validate()?;

        Ok(config)
    }

    pub fn validate(&self) -> Result<()> {
        self.listen_addr.parse::<SocketAddr>().context("listen_addr must be a socket address such as 0.0.0.0:8081")?;
        self.backend_port()?;

        if self.advertised_ip.len() > 2048 || self.advertised_ip.chars().any(char::is_control) {
            bail!("advertised_ip must be no more than 2048 characters without control characters");
        }

        if self.advertised_name.len() > 255 || self.advertised_name.chars().any(char::is_control) {
            bail!("advertised_name must be no more than 255 characters without control characters");
        }

        if self.virtual_host.is_empty() || self.virtual_host.len() > 255 || self.virtual_host.chars().any(char::is_control)
        {
            bail!("virtual_host must be 1-255 characters without control characters");
        }

        if !self.server_verify_code.is_ascii()
            || self.server_verify_code.chars().any(char::is_control)
        {
            bail!("server_verify_code must contain ASCII characters without control characters");
        }

        HeaderName::from_bytes(self.real_ip_header.as_bytes())
            .context("real_ip_header must be a valid HTTP header name")?;

        if self.minecraft_protocol != -1
            && !(1..=u16::MAX as i32).contains(&self.minecraft_protocol)
        {
            bail!("minecraft_protocol must be -1 (auto) or an integer from 1 to 65535");
        }

        for (path, protocol) in &self.protocol_routes {
            if !path.starts_with('/') || path.contains('?') || path.contains('#') {
                bail!("protocol route {path:?} must be a URL path such as /26.2");
            }

            if *protocol != -1 && !(1..=u16::MAX as i32).contains(protocol) {
                bail!("protocol route {path:?} must be -1 (auto) or an integer from 1 to 65535");
            }
        }

        if self.max_connections == 0 {
            bail!("max_connections must be greater than zero");
        }

        if self.voice_ice_servers.len() > 64 {
            bail!("voice_ice_servers must contain no more than 64 entries");
        }

        for server in &self.voice_ice_servers {
            if server.is_empty() || server.len() > 1024 || server.chars().any(char::is_control) {
                bail!("each voice_ice_servers entry must be 1-1024 characters without control characters");
            }
        }

        Ok(())
    }

    pub fn backend_port(&self) -> Result<u16> {
        let authority = self
            .backend_addr
            .parse::<Authority>()
            .context("backend_addr must be a hostname or IP address with a port, such as example.com:25565")?;
        if authority.host().is_empty() || authority.as_str().contains('@') {
            bail!("backend_addr must be a hostname or IP address with a port, such as example.com:25565");
        }
        authority
            .port_u16()
            .context("backend_addr must include a valid port from 0 to 65535")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_are_valid() {
        Config::default().validate().unwrap();
    }

    #[test]
    fn validates_backend_hostnames_and_ip_addresses() {
        for backend_addr in [
            "example.com:25565",
            "127.0.0.1:25565",
            "[::1]:25565",
        ] {
            Config {
                backend_addr: backend_addr.to_owned(),
                ..Config::default()
            }
            .validate()
            .unwrap();
        }

        for backend_addr in ["example.com", "example.com:not-a-port", "user@example.com:25565"] {
            Config {
                backend_addr: backend_addr.to_owned(),
                ..Config::default()
            }
            .validate()
            .unwrap_err();
        }
    }

    #[test]
    fn auto_and_custom_minecraft_protocols_are_valid() {
        Config {
            minecraft_protocol: -1,
            ..Config::default()
        }
        .validate()
        .unwrap();

        Config {
            minecraft_protocol: 12345,
            protocol_routes: HashMap::new(),
            ..Config::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn parses_proxy_protocol_versions() {
        let config: Config = toml::from_str("proxy_protocol_version = \"v2\"").unwrap();

        assert_eq!(config.proxy_protocol_version, ProxyProtocolVersion::V2);
    }

    #[test]
    fn real_ip_header_defaults_to_cloudflare_header_and_must_be_valid() {
        let config: Config = toml::from_str("").unwrap();
        assert_eq!(config.real_ip_header, "CF-Connecting-IP");
        config.validate().unwrap();

        Config {
            real_ip_header: "invalid header".to_owned(),
            ..Config::default()
        }
        .validate()
        .unwrap_err();
    }

    #[test]
    fn proxy_protocol_is_disabled_when_omitted() {
        let config: Config = toml::from_str("").unwrap();

        assert!(!config.proxy_protocol);

        assert!(
            toml::from_str::<Config>("proxy_protocol = true").unwrap().proxy_protocol
        );
    }

    #[test]
    fn parses_server_verify_code() {
        let config: Config = toml::from_str("server_verify_code = \"verification-code\"").unwrap();

        assert_eq!(config.server_verify_code, "verification-code");

        Config {
            server_verify_code: "verification-code\n".to_owned(),
            ..Config::default()
        }
        .validate()
        .unwrap_err();
    }

    #[test]
    fn rejects_zero_connection_limit() {
        let config = Config {
            max_connections: 0,
            ..Config::default()
        };
        assert!(config.validate().is_err());
    }

    #[test]
    fn validates_voice_ice_server_entries() {
        Config {
            voice_chat_enabled: true,
            voice_ice_servers: vec!["stun:stun.example.com:3478".to_owned()],
            ..Config::default()
        }
        .validate()
        .unwrap();

        Config {
            voice_ice_servers: vec![String::new()],
            ..Config::default()
        }
        .validate()
        .unwrap_err();

        Config {
            voice_ice_servers: vec!["stun:example.com\n".to_owned()],
            ..Config::default()
        }
        .validate()
        .unwrap_err();
    }
}