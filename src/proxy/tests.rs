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
            0x0d, 0x0a, 0x0d, 0x0a, 0x00, 0x0d, 0x0a, 0x51, 0x55, 0x49, 0x54, 0x0a, 0x21, 0x11, 0,
            12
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
fn configured_real_ip_header_is_only_trusted_from_configured_proxy() {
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
fn reads_a_custom_real_ip_header() {
    let config = Config {
        real_ip_header: "X-Real-IP".to_owned(),
        ..Config::default()
    };
    let mut headers = HeaderMap::new();
    headers.insert("x-real-ip", "203.0.113.7".parse().unwrap());
    assert_eq!(
        resolve_client("127.0.0.1:1234".parse().unwrap(), &headers, &config).unwrap(),
        "203.0.113.7:1234".parse().unwrap()
    );
}

#[test]
fn refuses_malformed_real_ip_header_value() {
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
    let (second, mut second_receiver) = active_voice_player(second_uuid, second_session, "Second");
    let mut players = HashMap::from([(first_uuid, first), (second_uuid, second)]);

    let mut request = vec![EAGLER_INJECTED_MESSAGE_MARKER, 0x06];
    request.extend_from_slice(second_uuid.as_bytes());
    let outcome =
        handle_eagler_v5_injected_message(&request, &mut players, Some(first_uuid), first_session)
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
    let textures_response =
        handle_eagler_v5_injected_message(&textures_request, &mut players, Some(uuid), session_id)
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
            format!("GET / HTTP/1.1\r\nHost: {proxy_addr}\r\nConnection: close\r\n\r\n").as_bytes(),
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
