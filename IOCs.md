# IOCs — `god-implant` / ToShell-derived Linux backdoor

**Date:** 2026-12-28  
**Classification:** TLP:CLEAR  
**Sanitization:** domains, URLs, and IPv4 addresses are defanged (`[.]`, `hxxp[s]`, `[:]`).
Hashes and malware configuration constants are left intact. IPv6 addresses are shown in
code spans to prevent auto-linking.

> Refang indicators only inside controlled analysis tooling. Do not browse to malicious
> hosts. Cloudflare IPs listed below are shared edge addresses and are **not** suitable
> for broad blocking.

---

## 1. File hashes

### Primary sample — `god-implant`

| Field | Value |
|---|---|
| Filename | `amd` |
| Description | Stripped Go ELF, Linux x86-64, static; ToShell-derived implant |
| Size | 6,615,436 bytes |
| SHA-256 | `3da23aa3b2b0d8cb3424f0ba1622d87856bd253eb00ce9f9b448a77f6e757203` |
| SHA-1 | `ef76dc616f6e120d4e20c611c9f4dc1db3c65e52` |
| MD5 | `cd066764107946eab93b2b228bc6ab48` |

### Related loader — `low6`

| Field | Value |
|---|---|
| Filename | `low6` |
| Description | Stripped Go ELF, Linux x86-64, static; ELF downloader/stager |
| Size | 7,520,416 bytes |
| SHA-256 | `976629dbf1e44b93ac99bfb69dbf6bf6bd8e8fe4ae510bc96a2d67aa64d0ff39` |
| SHA-1 | `70114493106199d7e82aee1923d2b003dc4d2cb4` |
| MD5 | `496820df3b5f966229021bf5920a1d20` |

### Co-hosted file — not an IOC

| Field | Value |
|---|---|
| Filename | `agent.exe` |
| Description | Signed Tencent `Tencent.AndrowsExtensionForMSOW` Windows component; unrelated to ToShell |
| Size | 1,331,240 bytes |
| SHA-256 | `e4f583412f4e68f2c6491b6e3f23e5ddb4ea3e7c40afd6c52c78c47a39bd78ee` |
| SHA-1 | `aba18d72812c539ee0ec02aadfe641482f8c8dc0` |
| MD5 | `dd34adbe7df9a34a1ae56f1bb846c34f` |

Do not treat `agent.exe` as a malicious IOC. It was only co-hosted on the same payload
domain and path prefix.

---

## 2. Network indicators

### C2

| Indicator | Type | Context | Confidence |
|---|---|---|---|
| `www[.]aws-s3[.]org` | Domain | C2 host; Cloudflare-fronted; not Amazon-owned | High |
| `wss[:]//www[.]aws-s3[.]org:443/` | URL / endpoint | WebSocket-over-TLS C2 endpoint; path `/` | High |
| `www[.]aws-s3[.]org` | TLS SNI / HTTP Host | SNI and Host header for the C2 connection | High |

### Payload and staging infrastructure

| Indicator | Type | Context | Confidence |
|---|---|---|---|
| `m[.]cloud-oss[.]online` | Domain | Payload/staging host | High |
| `cloud-oss[.]online` | Domain | Apex domain of payload host | High |
| `hxxps://m[.]cloud-oss[.]online/dl/amd` | URL | Delivery URL for primary `god-implant` ELF | High |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/low6` | URL | Delivery URL for related loader | High |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/agent.exe` | URL | Co-hosted signed Tencent PE; unrelated to ToShell | High |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/httpd` | URL | Default payload URL constructed by `low6` when run without arguments; not retrieved | Medium |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/<name>` | URL pattern | `low6` appends `argv[1]` to this prefix | High |
| `hxxps://m[.]cloud-oss[.]online/` | URL | `Referer`-style origin path constructed by `low6` | High |

### Observed Cloudflare edge addresses

These addresses were observed in public scans/reports for the domains above. They are
shared Cloudflare edge addresses and may change; **do not block these as dedicated
malicious ranges**.

| IP | Observed for | Context |
|---|---|---|
| `104.21.7[.]85` | `www[.]aws-s3[.]org` | C2 edge IP in a public Triage run |
| `172.67.135[.]232` | `www[.]aws-s3[.]org` | C2 edge IP in public scan data |
| `2606:4700:3031::6815:755` | `www[.]aws-s3[.]org` | IPv6 edge address |
| `2606:4700:3037::ac43:87e8` | `www[.]aws-s3[.]org` | IPv6 edge address |
| `104.21.44[.]152` | `m[.]cloud-oss[.]online` | Edge IP for `/dl/amd` |
| `172.67.200[.]231` | `m[.]cloud-oss[.]online` | Edge IP for `/27d621112225/agent.exe` |
| `172.64.80[.]1` | `m[.]cloud-oss[.]online` | Edge IP for host root |
| `2606:4700:3037::ac43:c8e7` | `m[.]cloud-oss[.]online` | IPv6 edge address |

### TLS/HTTP fingerprints and request artifacts

| Indicator | Type | Context | Confidence |
|---|---|---|---|
| `6aa3e70ad597aeef07e78d50366922c1` | JA3 | Public Triage observation for the C2 TLS client connection | Medium |
| `eb1d94daa7e0344597e756a1fb6e7054` | JA3S | Public Triage observation for the C2 TLS server | Medium |
| `Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36` | User-Agent | Hardcoded HTTP User-Agent in `low6` | High |
| `Accept: */*` | HTTP header | Sent by `low6` for payload download | High |
| `Referer: hxxps://m[.]cloud-oss[.]online/` | HTTP header | Origin-root Referer built by `low6` | High |

---

## 3. Malware configuration and protocol indicators

These are static configuration/analysis artifacts, not victim secrets. Per-build values
are marked; they are useful for matching this exact sample or decrypting its traffic.

| Indicator | Value | Notes |
|---|---|---|
| C2 config value | `wss[:]//www[.]aws-s3[.]org` | Embedded default and trailing config block match |
| Transport | `websocket` | Build tag `transport_ws` |
| Interval / jitter | `60` seconds / `20%` | Heartbeat timing |
| Retry wait / max backoff | `5` seconds / `600` seconds | Exponential reconnect backoff |
| Startup delay | `2–10` seconds | Random delay before first C2 connection |
| Kill date / working hours | empty | No scheduled self-termination or time window |
| Relay listen / front domain / proxy URL | empty | No boot-time relay, fronting, or proxy |
| AES-256-GCM key (base64) | `R2RXM25UT2h1dDliOWVuRzd2ckVyWFRoYjgwNlQ5ZkE=` | Controls C2 packet encryption |
| AES-256-GCM key (hex) | `476457336e544f687574396239656e4737767245725854686238303654396641` | 32 bytes |
| SM4 tunnel key (hex) | `4865cb270ba1ba5db73da4822b79f7f1` | `SHA256("god-tunnel-v1" \|\| AES key)[:16]`; WS mode uses outer AES-GCM instead |
| SM4 domain label | `god-tunnel-v1` | Operator-modified from public `toshell-tunnel-v1` |
| Capability token | `cap:v1:00000000200007ff` | Reported in heartbeat `Modules` |
| Outbound packet magic | `YTuO` | Per-build value (`xdBase=0x57`); public ToShell constant is `TSHL` |
| Default ToShell packet magic | `TSHL` | Server-side constant; inbound magic not validated |
| Heartbeat payload | `{"Status":"alive","CPUUsage":0,"MemoryUsed":0,"Modules":["cap:v1:00000000200007ff"]}` | JSON serialized by heartbeat builder |
| String-layer base (`xdBase`) | `0x57` | Per-build XOR base for `xd` strings |
| Config-block magic | `cfg-SoPeXYdC312N:` | Per-build 17-byte magic |
| Config-block XOR key | `feeb1b1e` | Per-build 4-byte key |
| Config-block offset | `0x64f07c` (272 bytes) | Trailing block in the primary ELF |

### Protocol summary

- WebSocket binary message = `AES-256-GCM(compress(encodePacket))`.
- 30-byte packet header:
  - magic (4 bytes, `YTuO` in this build)
  - version `0x01`
  - type (1 byte)
  - payload length (BE uint32)
  - session ID (BE uint64)
  - timestamp (BE uint64)
  - CRC32-IEEE (BE uint32)
- Gzip compression is used when the packet exceeds 1,024 bytes.
- AES-GCM nonce: 12 random bytes prepended to ciphertext + 16-byte tag; no AAD.
- Packet types: `0x00` register, `0x01` heartbeat, `0x02` task, `0x03` result, `0x04`
  file upload, `0x05` file download, `0x06` ack, `0x07` shell open, `0x08` shell data,
  `0x09` shell close, `0x0A` tunnel, `0x0B` relay, `0x0C` screen frame, `0x0D` relay
  status, `0x0E` module data.
- Tunnel op codes: `0x7B` Sync/dial, `0x3D` Write, `0x5F` Close, `0x2A` Ack.

---

## 4. Host artifacts and behavioral indicators

| Indicator | Type | Context |
|---|---|---|
| `/var/tmp/java` | File path | `low6` staging path (first choice), mode 0755 |
| `/var/tmp/.java` | File path | `low6` hidden staging path |
| `/dev/shm/java` | File path | `low6` staging path |
| `/dev/shm/.java` | File path | `low6` hidden staging path |
| `/tmp/java` | File path | `low6` staging path |
| `/tmp/.java` | File path | `low6` hidden staging path |
| `plugin_<pid>` | File name | `plugin_exe` temp executable (mode 0755); deleted after exit |
| `java` / `.java` | Process name / argv[0] | Staged loader payload process, typically from `/var/tmp`, `/dev/shm`, or `/tmp` |
| `memfd:<name>` | Memory-backed executable | `low6` fallback `memfd_create`; name may be a daemon `comm` or fallback name |
| `nginx`, `php-fpm`, `redis-server`, `node`, `dbus-daemon` | Fallback masquerade names | Used for memfd naming if no suitable PID-1 child exists |
| `systemd`, `init`, `sshd`, `sudo`, `su`, `dbus-daemon`, `dbus-launch`, `at-spi-bus-laun` | Excluded process names | `low6` avoids selecting these when enumerating `/proc` |
| `/bin/bash -i`, `/bin/sh -i` | Process command line | PTY interactive shell launched by the implant |
| `/bin/bash --noediting --noprofile --norc` | Process command line | Pipe fallback if PTY creation fails |
| `sh -c` | Process command line | Command execution task |
| `ps -eo pid,comm --no-headers` | Command | Process listing task |
| `kill -9 <pid>` | Command | Process kill task |
| `netstat -tulnp 2>/dev/null \|\| netstat -an` | Command | Network connection discovery task |

---

## 5. Static detection strings

### `god-implant` ELF

| String | Type | Context |
|---|---|---|
| `god-implant/main.go` | Source path | Go build/source metadata |
| `god-implant/transport_ws.go` | Source path | WebSocket transport |
| `god-implant/sm4.go` | Source path | SM4 implementation |
| `god-implant/tunnel.go` | Source path | TCP pivot/tunnel |
| `god-implant/relay.go` | Source path | Relay/mesh support |
| `main.startImplant` | Go symbol | Implant entry point |
| `main.loadConfigFromSelf` | Go symbol | Trailing config parser |
| `main.wsPollRun` | Go symbol | WebSocket C2 loop |
| `main.sm4GCMSeal` | Go symbol | SM4-GCM primitive |
| `main.deriveSM4Key` | Go symbol | SM4 key derivation |
| `main.dialViaHTTPProxy` | Go symbol | HTTP CONNECT proxy support |
| `main.sendTunnelFrame` | Go symbol | WebSocket/tunnel framing helper |
| `json:"server_url"` | Struct tag | Embedded config field |
| `json:"encryption_key"` | Struct tag | Embedded config field |
| `json:"front_domain"` | Struct tag | Domain-fronting field |
| `json:"proxy_url"` | Struct tag | Proxy field |
| `json:"relay_listen"` | Struct tag | Relay field |
| `github.com/creack/pty` | Dependency path | PTY shell support |
| `github.com/gorilla/websocket` | Dependency path | WebSocket transport |

### `low6` loader

| String | Type | Context |
|---|---|---|
| `hxxps://m[.]cloud-oss[.]online/27d621112225/` | Defanged URL prefix | Hardcoded payload base URL |
| `payload is not an ELF image (size=%d)` | Error string | ELF-magic-only validation |
| `[loader] attempt %d/%d failed: %v` | Error string | Download retry logging |
| `[loader] exec failed: %v (staged=%s)` | Error string | Disk exec fallback message |
| `download %s: all %d attempts failed, last error: %w` | Error string | Final download failure |
| `github.com/refraction-networking/utls` | Dependency path | TLS fingerprint impersonation |
| `github.com/andybalholm/brotli` | Dependency path | Compression |
| `github.com/klauspost/compress` | Dependency path | Compression |
| `/var/tmp`, `/dev/shm`, `/tmp` | Staging directories | Payload staging and memfd fallback |
| `.java`, `java` | Staged names | Loader masquerading and staging |

### Protocol labels and markers

| String | Type | Context |
|---|---|---|
| `god-tunnel-v1` | Domain separation string | Modified SM4 KDF label |
| `cap:v1:00000000200007ff` | Capability token | Heartbeat feature reporting |
| `YTuO` | Outbound packet magic | This build's randomized magic |
| `TSHL` | Default magic | Standard ToShell server constant |
| `cfg-SoPeXYdC312N:` | Config-block magic | Per-build trailing block marker |

---

## 6. Not attributed — false-positive exclusions

The following were observed in public sandbox telemetry but are unrelated to the malware
and should not be treated as IOCs:

| Indicator | Reason |
|---|---|
| `api[.]snapcraft[.]io` | Snapd/Ubuntu environment traffic in the sandbox |
| `ingress[.]openshift[.]gnome[.]org` | GNOME/desktop environment traffic |
| `1056626227[.]rsc[.]cdn77[.]org`, `1527653184[.]rsc[.]cdn77[.]org` | CDN infrastructure contacted for GNOME/desktop endpoints |
| Various CA OCSP/CRL domains | TLS certificate validation traffic |
| `agent.exe` | Signed Tencent component co-hosted on the payload host; not part of `god-implant` |

---

## 7. Confidence summary

| Category | Confidence | Notes |
|---|---|---|
| File hashes | High | Verified on acquired files |
| C2 domain/endpoint | High | Decoded from both compiled-in defaults and trailing config |
| Payload host/URLs | High | Exact URLs from public URLScan records; hashes verified for `/dl/amd` and `/27d621112225/low6` |
| Cloudflare IPs | Medium | Shared, dynamic edge addresses; observed only in public telemetry |
| JA3/JA3S | Medium | Observed in a public sandbox run; may vary by build/client stack |
| Host paths/process names | High | Recovered from `low6` decompilation |
| Config-block/protocol constants | High | Extracted statically for this exact build; per-build values may differ in other samples |
| NemesIIS link | External | Reported campaign context; not established by these files |
