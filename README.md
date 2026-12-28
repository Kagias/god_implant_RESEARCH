# `god-implant` — ToShell-derived Linux backdoor and related ELF loader

**Status:** static analysis summary  
**Date:** 2026-12-28  
**Classification:** TLP:CLEAR  
**Handling:** sanitized for public sharing; all network indicators are defanged

> **Defanging convention:** domains use `[.]` in place of `.`, URLs use `hxxp`/`hxxps`
> and `[.]`, and C2 endpoints may use `[:]` for the scheme/port delimiter. Hashes and
> malware configuration constants are left intact. Full indicators are in
> [`IOCs.md`](./IOCs.md).

---

## TL;DR

- **`god-implant`** is a stripped, statically linked Go ELF for Linux x86-64, built from the
  ToShell C2 implant template. Its Go module is named `god-implant`.
- It is configured to connect to **`wss[:]//www[.]aws-s3[.]org/`** over TLS/443 using
  WebSocket transport, with AES-256-GCM packet encryption and a 60-second heartbeat
  (20% jitter).
- Its active Linux capabilities are command execution, file operations, process
  listing/killing, PTY shell, host/network discovery, TCP tunneling/pivoting, relay,
  and `plugin_exe` (drop and run an executable). Windows-only tasks are stubs. It has
  **no built-in persistence task** on Linux.
- A related Go loader, **`low6`**, was hosted on the same payload domain
  (`m[.]cloud-oss[.]online`). It downloads an ELF, verifies only the four-byte ELF magic,
  stages it as **`java`/`.java`** under `/var/tmp`, `/dev/shm`, or `/tmp`, and executes it
  from disk or via `memfd_create`/`execveat`.
- A third co-hosted file, `agent.exe`, is a legitimate signed Tencent Windows component.
  It is unrelated to the ToShell implant and is not an IOC.
- Reported links to NemesIIS (CVE-2026-142748) and earlier builds are external campaign
  context; they are not established by the files in this analysis.

---

## At a glance

| Item | Value |
|---|---|
| Primary sample | `amd` — God-implant Linux ELF (6,615,436 bytes) |
| Primary SHA-256 | `3da23aa3b2b0d8cb3424f0ba1622d87856bd253eb00ce9f9b448a77f6e757203` |
| Family / tooling | ToShell-derived Linux implant (module `god-implant`) |
| Build | Go, ELF64 x86-64, static, stripped, `-tags=transport_ws`, `CGO_ENABLED=0` |
| C2 | `wss[:]//www[.]aws-s3[.]org/` (Cloudflare-fronted, TLS/443) |
| Transport | WebSocket binary messages |
| Control encryption | AES-256-GCM, random 12-byte nonce, gzip for packets > 1,024 bytes |
| Heartbeat / retry | 60 s ±20% jitter; retry 5 s base, exponential backoff capped at 600 s |
| Startup behavior | Random 2–10 s delay before C2 connection |
| Active capabilities | `command`, `file_list`, `file_download`, `file_upload`, `file_delete`, `process_list`, `process_kill`, `shell`, `sysinfo`, `netstat`, `relay`, `plugin_exe` |
| Persistence | None built in on Linux |
| Related loader | `low6` — SHA-256 `976629dbf1e44b93ac99bfb69dbf6bf6bd8e8fe4ae510bc96a2d67aa64d0ff39` |
| Payload host | `m[.]cloud-oss[.]online` (apex `cloud-oss[.]online`) |

---

## Attack chain

```mermaid
flowchart LR
    A["Initial access\n(reported NemesIIS context;\nnot proven by these files)"]
    B["Loader low6\n(self-delete, uTLS download,\nELF-magic check, stage as java)"]
    C["god-implant ELF\n(Linux/amd64)"]
    D["C2: wss[:]//www[.]aws-s3[.]org/\n(AES-256-GCM over WebSocket)"]
    E["Operator tasks\nshell, files, process,\nsysinfo, plugin_exe"]
    F["Tunnel / relay\ninternal TCP pivot and\nchild-implant relay"]

    A --> B --> C --> D --> E
    C --> F
```

### 1. Initial access — reported context

The supplied intelligence links the operator to exploitation of **NemesIIS
(CVE-2026-142748)** on unpatched IIS servers. That is the reported intrusion vector for
the broader campaign; the Linux ELF analyzed here contains no IIS exploit code and does
not by itself prove how it reached a Linux host.

### 2. Loader / staging (`low6`)

`low6` shares the payload host with the primary sample and acts as a downloader/stager.

1. Deletes its own executable via `os.Executable()` + `os.Remove()`.
2. Builds a payload URL:
   - with an argument: `hxxps://m[.]cloud-oss[.]online/27d621112225/` + `argv[1]`
   - with no argument: `hxxps://m[.]cloud-oss[.]online/27d621112225/httpd`
3. Downloads via HTTP GET using `uTLS` with a Chrome ClientHello preset:
   - Android Chrome 120 User-Agent
   - `Accept: */*`
   - `Referer: hxxps://m[.]cloud-oss[.]online/`
   - up to three attempts, HTTP 200 required
4. Validates **only** that the response starts with `\x7fELF`; no hash or signature check.
5. Stages the downloaded ELF, chmod `0755`, trying in order:
   - `/var/tmp/java`, `/var/tmp/.java`
   - `/dev/shm/java`, `/dev/shm/.java`
   - `/tmp/java`, `/tmp/.java`
6. Forks; the parent exits. The child calls `setsid()`, `chdir("/")`, redirects
   stdout/stderr to `/dev/null`, and `execve`s the staged file.
7. If disk execution fails, it calls `memfd_create()` with a masqueraded name, writes the
   ELF, and executes it via `execveat(..., AT_EMPTY_PATH)`. The staged file is not removed.

The loader chooses a memfd name by inspecting `/proc` for UID-owned PID 1 children
(excluding `systemd`, `init`, `sshd`, `sudo`, `su`, `dbus-daemon`, `dbus-launch`,
`at-spi-bus-laun`), or falls back to `nginx`, `php-fpm`, `redis-server`, `node`, or
`dbus-daemon` depending on which binaries exist.

> **Link confidence:** `low6` and `amd` are related by shared payload infrastructure and
> tooling context. A direct `low6 → amd` execution chain was **not** proven: `low6`'s
> default target is `/27d621112225/httpd`, while `amd` was served from `/dl/amd`.

### 3. Implant execution (`god-implant`)

1. Reads compiled-in defaults and optionally the encrypted trailing config block.
2. Sleeps a random **2–10 seconds**.
3. Loads the AES key, initializes AES-GCM, and derives the SM4 tunnel key.
4. Connects to `wss[:]//www[.]aws-s3[.]org/`.
5. Sends a Register packet, then heartbeats and receives operator tasks over WebSocket.
6. Active task handlers support shell, file operations, process control, network/host
   discovery, TCP tunnel/pivot, relay, and `plugin_exe`.

### 4. Post-exploitation and egress

- The operator can open an interactive PTY shell and run arbitrary commands.
- Files can be listed, uploaded, downloaded, and deleted.
- `plugin_exe` decodes a base64 executable to the temporary directory as `plugin_<pid>`,
  executes it detached, and deletes it after exit.
- The `tunnel` task pool dials operator-chosen TCP destinations through the victim,
  providing SOCKS-style pivoting into internal networks.
- A `relay` task can start a TCP listener on the victim and forward child implant frames
  to the C2.
- `file_download` sends file data back over the C2 channel (collection/exfiltration).
- The Linux build has no built-in persistence task; any persistence would have to be
  created externally (shell action, plugin, cron/systemd edits, etc.).

---

## Threat-actor infrastructure

### C2

| Indicator | Role | Notes |
|---|---|---|
| `www[.]aws-s3[.]org` | C2 domain | Cloudflare-fronted; not Amazon-owned; WSS on TCP/443 |
| `wss[:]//www[.]aws-s3[.]org/` | C2 endpoint | WebSocket; TLS SNI/Host `www[.]aws-s3[.]org`; path `/` |

The domain imitates Amazon S3 naming. Public telemetry at the time of analysis showed a
recent registration (late November 2026). The C2 is fronted by Cloudflare, so observed
edge IPs are shared and should not be blocked as ranges.

### Payload and staging host

| Indicator | Role |
|---|---|
| `m[.]cloud-oss[.]online` | Payload/staging host |
| `cloud-oss[.]online` | Apex domain |
| `hxxps://m[.]cloud-oss[.]online/dl/amd` | Delivery URL for the primary `god-implant` ELF |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/low6` | Delivery URL for the related loader |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/agent.exe` | Co-hosted signed Tencent PE; unrelated |
| `hxxps://m[.]cloud-oss[.]online/27d621112225/httpd` | Default payload URL referenced by `low6`; not retrieved |

The payload host also uses Cloudflare. Its naming mimics cloud object storage but it is
not operated by AWS, Alibaba, or another cloud provider.

### Co-hosted `agent.exe`

`agent.exe` was served from the same path prefix as `low6`, but it is a validly signed
Tencent Technology (Shenzhen) Company Limited binary (`Tencent.AndrowsExtensionForMSOW`)
with no ToShell indicators. It is not part of this malware chain. It can theoretically
serve as a DLL-sideloading host if paired with a malicious `pcyyb_sdk_dll.dll`, but no
such sidecar was recovered and no such use is established here.

### Infrastructure notes

- The malicious domains are **Cloudflare-fronted**; IP-based blocking is not recommended.
- Domain, SNI, HTTP Host, and URL-path hunting is more durable.
- `www[.]aws-s3[.]org` and `m[.]cloud-oss[.]online` are the only malicious domains
  attributed by this analysis. GNOME/Snap/CDN domains seen in public sandbox telemetry are
  environment noise.

---

## Technical analysis

### Sample identity

| Sample | Role | Size | SHA-256 |
|---|---|---:|---|
| `amd` | Primary `god-implant` ELF | 6,615,436 | `3da23aa3b2b0d8cb3424f0ba1622d87856bd253eb00ce9f9b448a77f6e757203` |
| `low6` | Related Go ELF loader | 7,520,416 | `976629dbf1e44b93ac99bfb69dbf6bf6bd8e8fe4ae510bc96a2d67aa64d0ff39` |
| `agent.exe` | Unrelated signed Tencent PE | 1,331,240 | `e4f583412f4e68f2c6491b6e3f23e5ddb4ea3e7c40afd6c52c78c47a39bd78ee` |

MD5, SHA-1, configuration keys, and defanged network indicators are in
[`IOCs.md`](./IOCs.md).

### Build and hardening

- Go binary with a valid `.gopclntab` function/name table despite being stripped.
- Module: `god-implant`.
- Dependencies: `github.com/creack/pty v1.1.18`,
  `github.com/gorilla/websocket v1.5.0`.
- Build tags: `transport_ws`.
- The Go build-info magic/version header is zeroed, so `go version -m` produces no output.
- Sensitive strings are stored as per-build XOR/hex blobs (`xd` layer): plaintext is
  recovered as `byte ^ (xdBase + i * 0x23)`.
- The encrypted trailing config block uses a per-build XOR key and magic. For this build:
  - config block at file offset `0x64f07c`, 272 bytes
  - magic `cfg-SoPeXYdC312N:`
  - config key `feeb1b1e`
  - string-layer base `0x57`

### Embedded configuration

| Setting | Value |
|---|---|
| `server_url` | `wss[:]//www[.]aws-s3[.]org` |
| `transport` | `websocket` |
| `interval` | 60 seconds |
| `jitter` | 20% |
| `retry_wait` | 5 seconds |
| `kill_date` | empty |
| `working_hours` | empty |
| `relay_listen` | empty (relay not started at boot; can be started by task) |
| `front_domain` | empty (no domain fronting) |
| `proxy_url` | empty (no proxy) |
| AES-256-GCM key | stored base64 in config; exact value in [`IOCs.md`](./IOCs.md) |
| Capability token | `cap:v1:00000000200007ff` |

Compiled-in defaults resolve to the same C2 URL and key, so stripping the trailing config
block does not change the implant's target.

### Capabilities

The feature token confirms the Linux build:

| Capability | Behavior on Linux |
|---|---|
| `command` | `sh -c` or direct program with arguments; captures combined output |
| `file_list` / `file_download` / `file_upload` / `file_delete` | Directory listing, chunked download, base64 upload (mode 0644), delete |
| `process_list` / `process_kill` | `ps -eo pid,comm --no-headers`; `kill -9 <pid>` |
| `shell` | PTY `/bin/bash -i` (resolved at runtime; fallback `/bin/sh`), with pipe fallback |
| `sysinfo` / `netstat` | Host/user/network metadata; `netstat -tulnp 2>/dev/null \|\| netstat -an` |
| `relay` | Optional TCP relay listener for child implants |
| `plugin_exe` | Write base64 ELF to `plugin_<pid>`, execute detached, delete on exit |

Windows-only tasks—persistence, credential access, screenshot/screen stream, injection,
UAC bypass, BYOVD, EDR/PPL tampering, BOF/DLL/shellcode loading, and `exec_module`—exist
only as Unix stubs and are **not** active capabilities.

### C2 protocol

- Transport: WebSocket binary messages over TLS (`gorilla/websocket`).
- One WebSocket message = `AES-256-GCM(compress(encodePacket(packet)))`.
- Header: 30 bytes:
  - 4-byte magic (`YTuO` in this build; ToShell's usual constant is `TSHL`)
  - version `0x01`
  - 1-byte packet type
  - big-endian uint32 payload length
  - big-endian uint64 session ID
  - big-endian uint64 timestamp
  - big-endian uint32 CRC32-IEEE of payload
- Compression: payloads > 1,024 bytes are gzip-compressed (`1f 8b`).
- Encryption: 12-byte random GCM nonce prefix followed by ciphertext + 16-byte tag; no AAD.
- Packet types: register `0x00`, heartbeat `0x01`, task `0x02`, result `0x03`, file upload
  `0x04`, file download `0x05`, ack `0x06`, shell open/data/close `0x07`–`0x09`, tunnel
  `0x0A`, relay `0x0B`, screen frame `0x0C`, relay status `0x0D`, module data `0x0E`.
- Heartbeat JSON includes `"Status":"alive"`, `"CPUUsage":0`, `"MemoryUsed":0`, and
  `"Modules":["cap:v1:00000000200007ff"]`.
- Because the per-build string key is random, this sample emits packet magic `YTuO`.
  Neither the implant's parser nor the public ToShell server parser validates inbound
  magic, so `YTuO` still interoperates with a `TSHL`-constant server.

### Tunnel and relay

- Tunnel operations: `0x7B` Sync/dial, `0x3D` Write, `0x5F` Close, `0x2A` Ack.
- Supports up to 300 concurrent tunnels, 64 KiB reads, 10-minute idle timeout.
- In this **WebSocket** build, tunnel messages are wrapped in TypeTunnel (`0x0A`) packets
  and protected by the outer AES-GCM encryption.
- The binary contains SM4-GCM code with the operator-modified derivation label
  `god-tunnel-v1`; in WebSocket mode that SM4 path is not used. It is reached only on the
  raw TCP tunnel path.
- Relay frames use TypeRelay (`0x0B`) and route child-implant sessions through the main
  C2 connection.

### Differences from public ToShell v1.5.0

- Module/source directory renamed to `god-implant`.
- SM4 domain string changed from `toshell-tunnel-v1` to `god-tunnel-v1`.
- Added `proxy_url` configuration and HTTP `CONNECT` proxy support; blank in this sample.
- Added runtime shell resolution (`/bin/bash`, then `/bin/sh`) and a WebSocket tunnel
  framing helper.
- Randomized per-build string encoding and config-block protection.
- Result: strong code overlap with ToShell, but not a byte-identical stock build.

---

## Detection and hunting

### Host indicators

High-signal process/file paths from the loader:

- `/var/tmp/java`, `/var/tmp/.java`
- `/dev/shm/java`, `/dev/shm/.java`
- `/tmp/java`, `/tmp/.java`

Processes to investigate:

- `java` or `.java` whose executable lives in one of those directories.
- A process whose `/proc/<pid>/exe` resolves to `memfd:` or an unexpected daemon name.
- Short-lived initial loader process that deleted its own executable, followed by a
  detached `setsid()` child.
- `plugin_<pid>` executable in the temp directory.

Network/process behavior of the implant:

- Long-lived outbound TLS/WebSocket session on port 443 to `www[.]aws-s3[.]org`.
- Shell children under an unexplained process: `/bin/bash -i` over a PTY, or
  `/bin/bash --noediting --noprofile --norc` / `/bin/sh`.
- Frequent `ps -eo pid,comm --no-headers` and
  `netstat -tulnp 2>/dev/null || netstat -an` from the same parent.
- Unexpected outbound TCP connections to internal hosts initiated by the victim
  (operator tunnel).
- Unexpected listening TCP sockets (operator-started relay).

### Network hunting

- DNS/TLS SNI/HTTP Host: `www[.]aws-s3[.]org`.
- Payload URLs: `m[.]cloud-oss[.]online` paths under `/dl/` and `/27d621112225/`.
- Loader request patterns:
  - `User-Agent: Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.6099.144 Mobile Safari/537.36`
  - `Referer: hxxps://m[.]cloud-oss[.]online/`
  - `Accept: */*`
- C2 connection is an encrypted WebSocket; packet contents are not visible without the
  AES key. Metadata shows regular heartbeat activity near a 60 s interval with jitter.
- Both malicious domains are Cloudflare-fronted; alert on domain/SNI/URL, not shared IPs.

### Static detection

Durable strings for YARA/logic (all present in the analyzed files):

- `god-implant/main.go`, `god-implant/transport_ws.go`, `god-implant/sm4.go`
- `main.startImplant`, `main.loadConfigFromSelf`, `main.wsPollRun`, `main.sm4GCMSeal`
- `json:"server_url"`, `json:"encryption_key"`, `json:"front_domain"`, `json:"proxy_url"`
- `github.com/creack/pty`, `github.com/gorilla/websocket`
- Loader: `[loader] attempt %d/%d failed: %v`,
  `payload is not an ELF image (size=%d)`,
  `[loader] exec failed: %v (staged=%s)`,
  `github.com/refraction-networking/utls`, `.java`, `/var/tmp`, `/dev/shm`

Avoid relying solely on the C2 URL or literal `TSHL` magic: both are obfuscated or
randomized in this build.

### MITRE ATT&CK

| Tactic | Technique | Evidence |
|---|---|---|
| Execution | T1059.004 Unix Shell | `sh -c` command task; PTY `/bin/bash -i` |
| Execution / Transfer | T1105 Ingress Tool Transfer | `plugin_exe`; loader download |
| Discovery | T1082 System Information Discovery | `sysinfo`; `/proc` and `/sys` reads |
| Discovery | T1057 Process Discovery | `ps -eo pid,comm --no-headers` |
| Discovery | T1049 System Network Connections Discovery | `netstat` |
| Collection / Exfiltration | T1005 / T1041 (context-dependent) | `file_download` sends files over C2 |
| Command and Control | T1071.001 Web Protocols | WebSocket over TLS |
| Command and Control | T1573 Encrypted Channel | AES-256-GCM |
| Command and Control | T1090 Proxy / T1572 Protocol Tunneling | Tunnel connection pool |
| Command and Control | T1090.003 Multi-hop Proxy (relay) | Relay listener and TypeRelay frames |
| Defense Evasion | T1027 Obfuscated Files or Information | XOR/hex strings, encrypted config block |
| Defense Evasion | T1140 Deobfuscate/Decode Files or Information | Runtime `xd` decoding |
| Loader | T1036 Masquerading | `java`/`.java` and daemon-name staging |
| Loader | T1070.004 File Deletion | Loader deletes its own executable |
| Loader | T1620 Reflective Code Loading | `memfd_create` + `execveat` fallback |

---

## Response checklist

1. Isolate affected hosts and preserve volatile evidence before reboot.
2. Capture and inspect running processes; check `/proc/<pid>/exe`, `cmdline`, maps, and
   socket ownership.
3. Kill the implant process tree, including shell children and `plugin_<pid>` processes.
4. Remove staging files in `/var/tmp`, `/dev/shm`, and `/tmp` after evidence capture.
5. Block and alert on `www[.]aws-s3[.]org` and `m[.]cloud-oss[.]online` at DNS, proxy,
   and TLS-SNI layers.
6. Review egress logs for long-lived WebSocket/TLS sessions and internal connection bursts
   from the host.
7. Check for external persistence created manually through the shell or `plugin_exe`.
8. For the broader campaign, patch IIS/NemesIIS and rotate ASP.NET machine keys according
   to vendor guidance.

---

## Limitations

- This is static analysis; no sample was executed and no C2 was contacted.
- Public sandbox telemetry was used only as corroboration.
- The NemesIIS link and the claim of a build one month older than the Microsoft patch are
  external intelligence claims. The files here do not independently establish either.
- The exact public ToShell commit used as the base cannot be proven.
- `hxxps://m[.]cloud-oss[.]online/27d621112225/httpd` was identified statically in `low6`
  but was not downloaded or analyzed.
- A direct `low6 → amd` execution chain is not established; they share infrastructure.
- Cloudflare edge IPs are shared and can change; use domains/SNI/URLs for controls.

---

## Indicators

See [`IOCs.md`](./IOCs.md) for the complete sanitized indicator set: hashes, defanged
domains/URLs/IPs, TLS fingerprints, loader User-Agent, malware configuration constants,
protocol markers, host paths, process names, and static detection strings.
