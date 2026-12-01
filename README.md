# ECraftXProxy

ECraftXProxy is a standalone Rust WebSocket-to-Minecraft proxy. It supports
Eagler handshake generations 1 through 5, including Eaglercraft 26.2 and 26.3.
It translates the Eaglercraft WebSocket login flow to a Minecraft TCP login and
can send the player's real IP using the HAProxy PROXY protocol.

## V1 support

- Eagler handshake generations 1 through 5, including Eaglercraft 26.2
  (Minecraft protocol 776) and 26.3 (protocol 777).
- Automatic selection of the highest Minecraft protocol advertised by the client
  (`minecraft_protocol = -1`), or an optional explicit protocol override.
- Minecraft packet framing and compression during login and play.
- Minecraft login cookies are answered with empty cookies.
- Offline-mode backends. Online-mode encryption is not supported.
- HTTP WebSocket upgrade on `/`.
- Eagler MOTD queries are answered using the backend's Minecraft status, player
  counts, sample names, and server icon.
- HAProxy PROXY protocol v1 or v2 to the backend.
- `CF-Connecting-IP` support, restricted to configured trusted proxy addresses.

The automatic option selects a protocol number advertised by the client; it does
not translate Minecraft versions. Eaglercraft 1.5's separate rewind transport,
online-mode encryption, TLS termination, and HTTP hosting are not included in
V1.

The listener accepts Eaglercraft WebSocket traffic and connects to the Minecraft
backend over TCP; it is not a general Java Edition TCP proxy.

## Initialize configuration

Run `ecraftxproxy init` to copy the example to `./config.toml`. Existing files
are preserved; use `ecraftxproxy init --force` only when you intend to replace
the current config. Running the binary without arguments prints its help.

## Build

Install Rust, then build the release binary:

```sh
cargo build --release
```

The binary is at `target/release/ecraftxproxy`.

## Configuration and run

Copy `config.example.toml` to `config.toml`, then set the backend address, the
Minecraft handshake host name, and the trusted proxy CIDRs. The root WebSocket
path uses the `minecraft_protocol` value. With the default `-1`, the proxy
selects the highest protocol advertised by the client. The example also maps
`/26.2` to 776 and `/26.3` to 777 as optional explicit overrides:

```sh
ws://proxy.example.com:8081/26.2
ws://proxy.example.com:8081/26.3
```

The backend must accept the selected Minecraft protocol directly or use a
server-side version translator such as ViaVersion. Proxy protocol does not
perform Minecraft version translation.
For Minecraft 26.3, keep server-side packet inspection libraries current as
well. PacketEvents added 26.3 support in [version 2.14.0](https://github.com/retrooper/packetevents/releases/tag/v2.14.0).
Eagler protocol V5 also has injected messages that are not Minecraft packets:
they start with `0xEE`. In particular, `0xEE 0x03` is a V5 skin/texture lookup
used by the player list, not Minecraft packet ID 494. ECraftXProxy handles V5
skin/cape lookups and EaglerXServer-style batched `0xEE 0xFF` messages locally,
without sending them to the Java backend. It reads V5 `skin_v2` and `cape_v1`
profile data during login and serves those textures to other currently connected
Eaglercraft V5 players by UUID. Textures are kept in memory only for the active
session; missing profiles fall back to the default Steve or Alex skin and no
cape. Skin data is not synchronized with Java/Vanilla players or the backend,
and Eagler V5 voice signaling can be enabled separately with `voice_chat_enabled`;
the proxy routes WebRTC signaling between active Eagler players but does not
relay audio. Configure reachable `voice_ice_servers` (STUN/TURN URLs) for your
network; authenticated TURN entries use `turn:host:port;username;password`.
Voice remains disabled by default, matching EaglerXServer's opt-in
default and its warning about abuse on public servers. The proxy uses one
shared voice group for its connected Eagler V5 clients; it does not synchronize
voice with Java/Vanilla players.
This follows the separation used by
[EaglerXServer's injected-message handler](https://github.com/lax1dude/eaglerxserver/blob/3822c777a960a15e519372399ccfda9190ad73ae/core/src/main/java/net/lax1dude/eaglercraft/backend/server/base/pipeline/EaglerInjectedMessageHandler.java)
and its [V5 packet definitions](https://github.com/lax1dude/eaglerxserver/blob/3822c777a960a15e519372399ccfda9190ad73ae/protocol-game/src/main/java/net/lax1dude/eaglercraft/v1_8/socket/protocol/GamePluginMessageProtocol.java).

```sh
./target/release/ecraftxproxy -c ./config.toml
```

Validate a config without starting the listener:

```sh
./target/release/ecraftxproxy -c ./config.toml --check-config
```

The backend must accept HAProxy PROXY protocol when `proxy_protocol = true`.
Set `proxy_protocol_version` to the same format configured by the backend;
`v1` is the default.
Bind the backend listener to a private interface/firewall it from direct public
access; otherwise clients can bypass this proxy and spoof forwarded addresses.
For Cloudflare Tunnel, allow the actual `cloudflared` connection source (for
example `127.0.0.1/32`) in `trusted_proxies`. Requests from other source addresses
cannot override the client IP with `CF-Connecting-IP`.

If `listen_addr` uses a wildcard IP and the backend requires the original
destination in the PROXY line, set `proxy_destination` to the public frontend
address and port.

## systemd

Build and install the binary and config under `/opt/ecraftxproxy`, create the
`ecraftxproxy` system user, and install the service file:

```sh
sudo useradd --system --no-create-home --home-dir /opt/ecraftxproxy --shell /usr/sbin/nologin ecraftxproxy
sudo install -d -o ecraftxproxy -g ecraftxproxy /opt/ecraftxproxy
sudo install -o root -g root target/release/ecraftxproxy /opt/ecraftxproxy/ecraftxproxy
sudo install -o ecraftxproxy -g ecraftxproxy config.example.toml /opt/ecraftxproxy/config.toml
sudo install -o root -g root packaging/ecraftxproxy.service /etc/systemd/system/ecraftxproxy.service
sudo systemctl daemon-reload
sudo systemctl enable --now ecraftxproxy
```

View logs with `journalctl -u ecraftxproxy -f`.
