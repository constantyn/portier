# Home Gateway — Design

Secure access from a Fly.io app to local home devices — a Philips Hue bridge and an IKEA DIRIGERA hub — through a small gateway on a Raspberry Pi.

- **Status:** Draft v3 (IKEA DIRIGERA added, see §5.9–§5.11 and §12.4)
- **Date:** 2026-12-15
- **Reference machine:** Raspberry Pi 5, 1 GB

---

## 1. Goals and non-goals

### Goals
- A Fly.io app can control local devices without exposing anything at home to the internet:
  - **Hue bridge** (CLIP API v2): lights, light groups, scenes, eventstream (SSE).
  - **IKEA DIRIGERA hub** (unofficial local REST API): lights, smart plugs, blinds, air purifiers, live events (WebSocket).
- Least privilege: the Fly app can only do what an explicit per-device allowlist permits. For DIRIGERA, access is granted **per individual device ID**.
- Device credentials (Hue application key, DIRIGERA bearer token) **never leave the home network**.
- A small local web UI to add/remove devices, discover devices, pair hubs, approve individual hub devices, and view status and audit logs.
- Easy to add more HTTP(S) devices later.
- Cheap to run, simple to maintain, replaceable parts.

### Non-goals
- UDP / Hue Entertainment streaming (explicitly dropped).
- Non-HTTP protocols (MQTT, RTSP, Modbus…). Possible later via dedicated handlers, not in v1.
- Request-body inspection (e.g. "brightness only"). Decided: not planned; filtering is on method + path only.
- Queueing/retrying commands when home is offline. The Fly app fails fast.
- Commercial use (Tailscale Personal plan is non-commercial).
- A unified "lights" API in the gateway. Mapping rooms/lights to the right hub is the **Fly app's** job; the gateway stays a filtering proxy.
- IKEA scenes, automations and hub settings (a scene could switch plugs or move blinds outside the per-device approval).
- Sensor data from either hub (motion, door/window, environment, etc.).

---

## 2. Architecture overview

```mermaid
flowchart LR
  subgraph Fly["Fly.io"]
    A["Fly app<br/>tag:fly<br/>no device keys"]
  end
  subgraph Home["Home LAN"]
    G["Pi gateway (Go)<br/>tag:gateway<br/>WhoIs → allowlist → inject key"]
    H["Hue bridge<br/>pinned cert<br/>REST + SSE"]
    I["IKEA DIRIGERA hub<br/>pinned cert<br/>REST + WebSocket"]
  end
  U["You (browser on tailnet)"]
  A -- "Tailscale / WireGuard + ML-KEM<br/>ACL: tcp:8443 only" --> G
  U -- "HTTPS ts.net cert<br/>ACL: tcp:443 only" --> G
  G -- "TLS, pinned<br/>hue-application-key" --> H
  G -- "TLS, pinned<br/>Bearer token" --> I
```

**Request path:**
1. Fly app calls `https://<gateway>.<tailnet>.ts.net:8443/d/hue-living/clip/v2/resource/light/<id>`.
2. Traffic travels over the Tailscale tunnel (WireGuard with post-quantum hybrid key exchange).
3. The gateway identifies the caller via Tailscale `WhoIs` and requires `tag:fly`.
4. The gateway normalises the path, checks method + path against the device's allowlist (default deny).
5. The gateway strips client-supplied credentials, injects the stored device credential, and forwards to the device over TLS, verifying the **pinned** certificate.
6. Response (including SSE eventstream / WebSocket events, filtered) is streamed back; the request is written to the audit log.

**Key properties:**
- The Pi only dials **out**. No port forwarding on the router.
- The Pi is **not** a subnet router. Fly never gets a route into the LAN; it only reaches one port on the Pi.
- No self-managed PKI. Transport identity = Tailscale node identity; UI TLS = Tailscale-issued `ts.net` certificate; device TLS = pinned on first pairing.

---

## 3. Security model

### 3.1 Layers

| # | Layer | Mechanism | Protects against |
|---|---|---|---|
| 1 | Tunnel | Tailscale (WireGuard + ML-KEM-768 hybrid, v1.106+) | Eavesdropping, tampering, internet exposure |
| 2 | Network ACL | Tailscale policy: `tag:fly` → `tag:gateway:8443` only | Lateral movement from a compromised Fly app |
| 3 | Gateway: identity | `WhoIs` on the connection; proxy requires `tag:fly`, UI requires your user login | Any other tailnet node using the proxy/UI |
| 3 | Gateway: authorization | Per-device method + path allowlist, default deny | Fly app doing more than intended (reconfigure bridge, create users, delete rules) |
| 3 | Gateway: credentials | Device keys stored only on the Pi; injected per request | Key theft via Fly compromise |
| 3 | Gateway: response/event filtering | List endpoints denied; event streams filtered to approved resource types / device IDs | Fly learning about sensors or unapproved devices |
| 4 | Device trust | Certificate fingerprint pinned at pairing; Hue bridge ID verified | LAN device impersonating a hub to steal its credential |

### 3.2 Blast radius

| Compromised component | Attacker can… | Mitigation |
|---|---|---|
| Fly app | Only allowlisted operations on enabled devices. No keys, no LAN access. | Tight allowlist; revoke node in Tailscale admin |
| Tailscale account | Add nodes, change ACLs → bypass layers 1–2 | Passkey/2FA on identity provider; consider Tailnet Lock |
| Tailscale auth key (Fly secret) | Join tailnet as `tag:fly` (same rights as Fly app) | Rotate key; Tailnet Lock; key only needed on first boot |
| The Pi | Everything the Pi can reach (= anyone on your LAN) | Treat as trusted hardware; auto-updates; SSH via Tailscale only |
| Other LAN device | Nothing new: can't pass pinning, can't reach UI | — |
| Hue bridge | Full control of lights (independent of this design) | Keep bridge firmware updated |
| DIRIGERA hub | Full control of all IKEA devices, incl. plugs and blinds | Keep hub firmware updated; revoke token via IKEA app |
| DIRIGERA token (stolen from Pi) | Full hub control from your LAN, indefinitely (token doesn't expire) | Revoke via IKEA Home smart app, re-pair |

### 3.3 Threats explicitly accepted
- `PUT light/*` permits any change to a light (colour, effects, etc.), not just on/off.
- Read access (`GET`, eventstream) reveals bridge config, room names and sensor events (motion!) to the Fly app. Decide per device whether to allow sensor resources.
- Hue and DIRIGERA pairing are trust-on-first-use: the first connection must happen on a trusted LAN.
- `PATCH` on an approved DIRIGERA device permits any attribute change on that device (no body filtering). For plugs this means on/off of whatever is plugged in; for blinds, any position.
- **Physical safety:** only low-risk loads (lamps) are connected to Fly-controllable plugs. This is an operational rule, not something the gateway can enforce — see the warning in the approval UI (§6).
- The DIRIGERA API is unofficial and reverse-engineered; firmware updates may change it (§5.11).
- `ts.net` certificates appear in public Certificate Transparency logs → the gateway's **hostname is public**. Choose a non-revealing name (e.g. `gw-7f3k`, not `home-hue-gateway-amsterdam`).

---

## 4. Components

### 4.1 Hardware (reference)

| Part | Notes | ~Cost (EUR, incl. VAT) |
|---|---|---|
| Raspberry Pi 5, 1 GB | Plenty for gateway + tailscaled + SQLite | ~49 |
| Official 27 W USB-C PSU | Pi 4 PSUs are not sufficient | ~12–15 |
| Pi 5 case with active cooler | Runs 24/7 | ~10–15 |
| Storage | v1: high-endurance microSD; preferred: USB 3 SSD or M.2 HAT+ with small NVMe | ~15–40 |
| Ethernet cable | Wired only — no Wi-Fi for the gateway | — |

Expected total: ~€80–110.

### 4.2 Pi OS baseline
- Raspberry Pi OS Lite (64-bit), no desktop. Disable Wi-Fi and Bluetooth (`dtoverlay=disable-wifi`, `dtoverlay=disable-bt`).
- `unattended-upgrades` enabled; reboot window at night.
- DHCP reservation for the Pi on the router.
- SSH: Tailscale SSH only; disable `sshd` on LAN (or key-only, LAN-restricted, as a fallback during setup).
- Host firewall (nftables): drop inbound on `eth0` except DHCP, mDNS (for discovery responses) and established traffic. Everything the gateway serves listens on the Tailscale interface only.
- Time sync (systemd-timesyncd) — TLS and logs depend on it.

### 4.3 Tailscale (tailnet)

**Plan:** Personal (free, non-commercial). Usage: 1 user, 2 tagged devices (`tag:gateway`, `tag:fly`).

**Settings:**
- MagicDNS + HTTPS certificates enabled.
- Minimum client version **1.106** on both Pi and Fly (post-quantum key exchange only happens when both sides support it; otherwise it silently falls back to classic WireGuard).
- Auto-update enabled on the Pi (`tailscale set --auto-update`).
- Tagged nodes have key expiry disabled by default — verify in the admin console.
- Identity provider login protected with a passkey / strong 2FA.
- Optional: **Tailnet Lock** (new nodes must be signed by a trusted node). Trade-off: re-adding the Fly node after volume loss becomes a manual signing step.

**Policy (HuJSON) — replace the default allow-all:**

```jsonc
{
  "tagOwners": {
    "tag:gateway": ["autogroup:admin"],
    "tag:fly":     ["autogroup:admin"],
  },
  "grants": [
    // Fly app → gateway proxy port only
    { "src": ["tag:fly"], "dst": ["tag:gateway"], "ip": ["tcp:8443"] },
    // You → gateway UI only
    { "src": ["you@example.com"], "dst": ["tag:gateway"], "ip": ["tcp:443"] },
    // Your own devices can talk to each other as usual (optional)
    { "src": ["you@example.com"], "dst": ["you@example.com"], "ip": ["*"] },
  ],
  "ssh": [
    { "action": "check", "src": ["you@example.com"], "dst": ["tag:gateway"], "users": ["admin"] },
  ],
  "tests": [
    { "src": "tag:fly", "accept": ["tag:gateway:8443"], "deny": ["tag:gateway:443", "tag:gateway:22"] },
  ],
}
```

### 4.4 Gateway service (Go)

**Why Go:** single static binary, low memory, first-class Tailscale client libraries (`tailscale.com/client/local` for `WhoIs` and certificates), good `net/http/httputil` reverse-proxy support with streaming.

**Runtime:**
- systemd unit, dedicated user `gateway`, `NoNewPrivileges`, `ProtectSystem=strict`, `ReadWritePaths=/var/lib/gateway`, `AmbientCapabilities=CAP_NET_BIND_SERVICE` (for :443).
- Access to tailscaled's LocalAPI: `tailscale set --operator=gateway`.
- Listens **only on the Pi's Tailscale IPs** (100.x / fd7a:…):
  - `:8443` — device proxy (callers: `tag:fly`)
  - `:443` — web UI (callers: your user)
- TLS on both via `ts.net` certificate fetched through LocalAPI (`GetCertificate`), auto-renewed.

**Modules (keep the identity check behind an interface so Tailscale can be swapped for Headscale/plain WireGuard later):**

| Module | Responsibility |
|---|---|
| `identity` | `WhoIs(remoteAddr)` → caller {node, tags, user}. Interface, Tailscale implementation. |
| `policy` | Load allowlist config; match (device, method, normalised path) → allow/deny + reason. |
| `proxy` | Path normalisation, header sanitising, credential injection, pinned-TLS upstream, streaming. |
| `devices` | Device registry, secrets store, health checks. |
| `discovery` | mDNS browse (`_hue._tcp`, DIRIGERA's advertised service, generic `_http._tcp`/`_https._tcp`), manual add. |
| `pairing/hue` | Link-button flow, key generation, certificate pinning, bridge-ID capture. |
| `pairing/dirigera` | Action-button token flow, certificate pinning, hub device inventory. |
| `events` | SSE (Hue) and WebSocket (DIRIGERA) proxying with per-event filtering. |
| `catalog` | Gateway-generated list of approved devices per hub (§5.10). |
| `drift` | Periodic API-shape checks; alerts on unexpected responses (§5.11). |
| `audit` | SQLite writer for requests and config changes; retention job. |
| `ui` | Server-rendered HTML (Go templates + htmx or similar); no SPA build chain. |

### 4.5 Fly app integration
- Base image includes `tailscaled` ≥ 1.106; kernel TUN mode (`/dev/net/tun` is available on Fly Machines).
- **Non-ephemeral** tagged node (`tag:fly`). Ephemeral nodes would burn the Personal plan's 1,000 ephemeral-minutes/month with scale-to-zero.
- Tailscale state stored on a small Fly **volume** (`/var/lib/tailscale`) so every cold start reconnects as the same node.
- `TS_AUTHKEY` (tagged, pre-approved, non-ephemeral) as a Fly secret — only used when state is missing. Rotate periodically.
- Single machine with auto-stop/auto-start (a volume pins the app to one machine — fine for this use).
- Startup: start `tailscaled`, `tailscale up --hostname=fly-<app> --advertise-tags=tag:fly`, wait for `tailscale status` = running, then start the app.
- HTTP client to gateway: connect timeout 3 s, request timeout 10 s (except eventstream); on failure return a clear "home offline" error. No queueing.
- The Fly app never holds device credentials. It uses device IDs (`hue-living`), not LAN IPs.

#### Node.js / TypeScript backend specifics
- Kernel-mode `tailscaled` means Node needs **no proxy or special agent**: plain `fetch` (undici) reaches the gateway over the tailnet.
- The `ts.net` certificate is publicly trusted (Let's Encrypt), so Node's default CA store verifies it. Never set `NODE_TLS_REJECT_UNAUTHORIZED=0`.
- Name resolution: rely on MagicDNS (`tailscale up --accept-dns=true`). If the container's `/etc/resolv.conf` can't be managed, fall back to resolving the gateway's FQDN to its stable `100.x` IP (env var `GATEWAY_IP`) via a custom undici `connect.lookup`, keeping the hostname for TLS/SNI.
- Ship a small typed client in the Fly repo, e.g. `gateway.ts`:

```ts
const BASE = process.env.GATEWAY_URL!; // https://gw-7f3k.<tailnet>.ts.net:8443

export class HomeOfflineError extends Error {}

export async function gatewayFetch(device: string, path: string, init: RequestInit = {}) {
  try {
    const res = await fetch(`${BASE}/d/${device}${path}`, {
      ...init,
      signal: init.signal ?? AbortSignal.timeout(10_000),
    });
    if (res.status === 504 || res.status === 502) throw new HomeOfflineError(`${device}: ${res.status}`);
    return res;
  } catch (e) {
    if (e instanceof HomeOfflineError) throw e;
    throw new HomeOfflineError(`gateway unreachable: ${(e as Error).message}`);
  }
}

// usage
await gatewayFetch('hue-living', `/clip/v2/resource/light/${id}`, {
  method: 'PUT',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ on: { on: true } }),
});
```

- Hue eventstream: consume with `fetch` + a streaming SSE parser (e.g. `eventsource-parser`), with reconnect + backoff.
- DIRIGERA events: Node's built-in `WebSocket` (Node 22+) to `wss://<gw>…:8443/d/ikea-hub/<ws-path>`, with reconnect + backoff. Treat the stream as read-only.
- **Hub mapping lives in the Fly app.** Keep a small module that knows which room/light lives on which hub and translates a generic command into the hub-specific request:

```ts
type Hub = 'hue-living' | 'ikea-hub';
type LightRef = { hub: Hub; id: string };

export async function setLight(l: LightRef, on: boolean) {
  if (l.hub === 'hue-living') {
    return gatewayFetch(l.hub, `/clip/v2/resource/light/${l.id}`, {
      method: 'PUT', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ on: { on } }),
    });
  }
  return gatewayFetch(l.hub, `/v1/devices/${l.id}`, {
    method: 'PATCH', headers: { 'content-type': 'application/json' },
    body: JSON.stringify([{ attributes: { isOn: on } }]),
  });
}
```

- Build the mapping from the gateway's catalog endpoint (§5.10), not from the hubs' own device lists (those are denied).
- Third-party Hue/IKEA npm clients usually assume a direct LAN connection with a device key. Only use one if it accepts a custom base URL and works **without** a key (the gateway injects it); otherwise use the thin client above with typed request helpers.

---

## 5. Gateway behaviour in detail

### 5.1 URL scheme
```
https://<gw>.<tailnet>.ts.net:8443/d/<device-id>/<upstream-path>
```
Examples:
- `/d/hue-living/clip/v2/resource/light/3f2a…` → `https://192.168.1.20/clip/v2/resource/light/3f2a…`
- `/d/ikea-hub/v1/devices/5941…_1` → `https://192.168.1.30:8443/v1/devices/5941…_1`

Reserved (gateway-generated, never forwarded): `/healthz` (gateway up), `/d/<device-id>/_health` (device reachable), `/d/<device-id>/_catalog` (approved devices, §5.10).

### 5.2 Allowlist configuration

Stored as YAML in `/var/lib/gateway/config.yaml` (no secrets in it — safe to keep in Git). The UI edits this file.

```yaml
devices:
  hue-living:
    kind: hue
    enabled: true
    address: 192.168.1.20        # DHCP reservation
    port: 443
    tls:
      pin_sha256: "base64-spki-hash"   # captured at pairing
      expect_cn: "001788fffe123456"    # bridge ID
    credential:
      header: hue-application-key
      secret_ref: hue-living           # file in secrets dir
    rules:
      - methods: [GET]
        paths:
          - /clip/v2/resource/light
          - /clip/v2/resource/light/*
          - /clip/v2/resource/grouped_light/*
          - /clip/v2/resource/room
          - /clip/v2/resource/scene
      - methods: [PUT]
        paths:
          - /clip/v2/resource/light/*
          - /clip/v2/resource/grouped_light/*
          - /clip/v2/resource/scene/*      # recall scenes
      - methods: [GET]
        paths: [/eventstream/clip/v2]
        stream: true
    limits:
      rate_per_minute: 300
      max_body_bytes: 65536

  ikea-hub:
    kind: dirigera
    enabled: true
    address: 192.168.1.30        # DHCP reservation
    port: 8443
    tls:
      pin_sha256: "base64-spki-hash"   # captured at pairing (self-signed cert)
    credential:
      header: Authorization
      scheme: Bearer
      secret_ref: ikea-hub
    approved_devices:                  # managed in the UI; nothing is approved by default
      - id: "5941…_1"
        type: light
        name: "Woonkamer staande lamp"
        approved_by: "user:you@example.com"   # or "rule:<name>" once auto-approval exists (§13)
        approved_at: 2026-12-20T10:12:00Z
      - id: "a77c…_1"
        type: outlet
        name: "Lamp bureau (plug)"
        safety_ack: true               # you confirmed: low-risk load only
        approved_by: "user:you@example.com"
      - id: "c02e…_1"
        type: blinds
        name: "Slaapkamer"
      - id: "e91b…_1"
        type: airPurifier
        name: "Luchtreiniger"
    rules:
      - methods: [GET, PATCH]
        paths: ["/v1/devices/{approved}"]
      - websocket: true
        paths: ["/v1"]                 # event stream; exact path verified at M9
        filter: approved_devices
    limits:
      rate_per_minute: 120
      max_body_bytes: 16384
```

**Matching rules:**
- Default deny. No rule match → `403` with a reason in the audit log (not in the response body).
- `*` matches exactly one path segment; no `**` in v1 (be explicit).
- `{approved}` matches exactly one segment that is in the device's `approved_devices` list (exact string comparison, after normalisation). This gives per-device control without inspecting bodies.
- Whole v1 Hue API (`/api/...`) is never listed → always denied.
- No `POST` / `DELETE` in any template. `PATCH` only for `dirigera`.
- Hub list endpoints that would reveal all devices (DIRIGERA `GET /v1/devices`, scenes, rooms, hub settings) are **not** allowed. The Fly app uses `_catalog` instead.
- Device types that are **never approvable** for DIRIGERA: sensors of any kind (motion, open/close, environment, water leak), controllers/remotes, speakers, the hub itself. Approvable: `light`, `outlet`, `blinds`, `airPurifier` (type names as reported by the hub).

### 5.3 Request sanitising (security boundary — test heavily)
- **Reject, don't fix:** paths containing `..`, `.` segments, `//`, encoded `/` or `\` (`%2F`, `%5C`), NUL, non-UTF-8, or a raw path that differs from its cleaned form → `400`.
- Match against the cleaned path; forward exactly that path.
- Query strings: dropped unless a rule explicitly allows them.
- Remove from incoming request: `Authorization`, `Cookie`, the device's credential header (e.g. `hue-application-key`), `X-HTTP-Method-Override`, `X-Method-Override`, `X-Forwarded-*`, `Forwarded`, hop-by-hop headers.
- Set `Host` to the device; inject the stored credential (`hue-application-key: …` or `Authorization: Bearer …`). Injection happens **after** stripping, so a client-supplied `Authorization` can never reach a hub.
- Only methods `GET`, `PUT`, `PATCH` (and only where a rule allows them) are accepted at all.
- Body size limit per device.
- Responses: strip `Set-Cookie`; pass the rest through.

### 5.4 Upstream TLS (Hue and DIRIGERA)
- Neither hub presents a certificate that passes ordinary hostname/CA verification on a LAN IP. Use a custom verifier:
  - compare SPKI SHA-256 to `pin_sha256` (both hubs), **and**
  - Hue only: check certificate subject CN equals the stored bridge ID.
- Pin mismatch → `502`, device marked unhealthy, alert in UI + push. Re-pairing in the UI is the only way to accept a new certificate.
- Note: a hub firmware update may legitimately rotate its certificate. That will look exactly like an impersonation attempt; re-pair after confirming you updated the hub.

### 5.5 Streaming and events
- Disable response buffering (`FlushInterval: -1` on the reverse proxy) for SSE.
- No overall timeout on stream routes; idle timeout ~5 min; detect client disconnect and close upstream.
- Limit concurrent streams per device (e.g. 2).
- **Event filtering (both hubs):** event streams contain events for *all* resources. The gateway parses each event and forwards it only if:
  - Hue: its resource type is readable under the device's rules (sensors excluded, §12.3);
  - DIRIGERA: its device ID is in `approved_devices`.
  Events whose shape the gateway doesn't recognise are **dropped** (fail closed) and counted for drift detection (§5.11). This removes whole events only; it is not request-body filtering.
- **WebSocket (DIRIGERA):** the gateway **terminates** both WebSocket connections (Fly ↔ gateway, gateway ↔ hub) using a WebSocket library, rather than blindly passing the upgraded connection through. That's required to inspect and filter each message. The stream is read-only: messages from Fly other than ping/pong/close are dropped. The upstream connection uses the pinned TLS verifier and injected bearer token.

### 5.6 Timeouts and errors
| Situation | Gateway response |
|---|---|
| Caller not `tag:fly` | `403` |
| No matching rule | `403` |
| Malformed path | `400` |
| Device disabled | `404` |
| Device unreachable / timeout (3 s connect, 10 s request) | `504` |
| Pin mismatch | `502` |
| Rate limit exceeded | `429` |

### 5.7 Secrets storage
- `/var/lib/gateway/secrets/<secret_ref>`, mode `0600`, owner `gateway`.
- Never logged, never shown in UI after creation, never sent to Fly.
- Not backed up: recovery = re-pair the device (a button press on either hub).
- The DIRIGERA token does not expire. If the Pi is lost, stolen or compromised, revoke it in the IKEA Home smart app.

### 5.8 Audit log (SQLite, `/var/lib/gateway/audit.db`)
```sql
CREATE TABLE requests (
  ts INTEGER, caller_node TEXT, caller_tags TEXT, device TEXT,
  method TEXT, path TEXT, decision TEXT, reason TEXT,
  status INTEGER, bytes_out INTEGER, duration_ms INTEGER
);
CREATE TABLE config_changes (
  ts INTEGER, user TEXT, action TEXT, device TEXT, before_json TEXT, after_json TEXT
);
```
- Retention: 30 days for `requests` (daily cleanup), forever for `config_changes`.
- WAL mode; on SD card, batch writes (e.g. flush every few seconds) to reduce wear.
- Device approvals/revocations (including the plug safety acknowledgement) are `config_changes` entries.

### 5.9 DIRIGERA specifics
- **API status:** unofficial, reverse-engineered by the community (Python, TypeScript, Java, Rust clients exist). Treat every endpoint and payload below as "verify at M9".
- **Pairing (token):** authorisation-code flow with PKCE against the hub (`/v1/oauth/authorize` → press the hub's action button → `/v1/oauth/token`), returning a bearer token. The gateway implements this in its pairing wizard; the token goes straight to the secrets store.
- **Token lifetime:** no expiry, no refresh; revocation only via the IKEA Home smart app.
- **Control:** `PATCH /v1/devices/<id>` with a JSON array of attribute changes, e.g. `[{"attributes":{"isOn":true}}]`.
- **Events:** WebSocket on port 8443. Community reports note the hub's event socket can silently stop delivering updates while still answering pings → the gateway reconnects upstream if no event has arrived for N minutes while devices are known to be active, and the Fly client must handle reconnects.
- **Inventory:** the gateway itself (not Fly) reads `GET /v1/devices` to populate the approval UI and to detect new devices. That response never goes to Fly.
- **New-device detection lives in one place** (`devices` module, inventory diff). It emits a `device_discovered` event that the UI, notifications and — later — auto-approval (§13) all consume.

### 5.10 Catalog endpoint
`GET /d/<device-id>/_catalog` (callers: `tag:fly`) returns the approved devices for that hub, generated by the gateway:

```json
{ "device": "ikea-hub", "kind": "dirigera",
  "items": [ { "id": "5941…_1", "type": "light", "name": "Woonkamer staande lamp" } ] }
```

For Hue it lists the readable resource types. The Fly app builds its hub mapping from this, so it never needs the hubs' full device lists.

### 5.11 API drift detection (DIRIGERA)
Decision: **detect + alert, you fix it** (device stays enabled).
- Every 15 min the gateway fetches one approved device and validates the response shape (`id`, type field, `attributes` object present and of the expected types).
- It also tracks the share of WebSocket events it couldn't parse.
- On mismatch, or if unparseable events exceed a threshold: banner in the UI, push notification (ntfy), entry in the audit log with a sample (secrets redacted).
- Event filtering keeps failing closed during drift: unknown events are dropped, so drift can make Fly *blind*, never *over-informed*.
- Record the hub firmware version (if the hub exposes it) at each check, so alerts can say "changed after firmware X → Y".

---

## 6. Web UI

**Access:** `https://<gw>.<tailnet>.ts.net/` from your tailnet devices only. Authentication = Tailscale identity (`WhoIs` must return your user login; tagged nodes rejected). No passwords. CSRF protection on all state-changing forms; `SameSite=Strict` session-less design (identity per request via `WhoIs`).

**Pages:**
1. **Dashboard** — tunnel status, Tailscale version (warn if < 1.106), Fly node last seen, device health.
2. **Devices** — list, enable/disable toggle, edit address, edit rules (from templates), delete.
3. **Discover** — mDNS scan results; "add" pre-fills a device.
4. **Hue pairing wizard:**
   1. Select discovered bridge (or enter IP).
   2. Connect over TLS, show certificate fingerprint + bridge ID; you confirm.
   3. "Press the link button now" → gateway polls `POST /api` with `{"devicetype":"home-gateway#pi","generateclientkey":true}` for ~30 s.
   4. Store application key (and client key) in secrets; save pin + bridge ID; apply the default Hue rule template (disabled until you enable it).
5. **DIRIGERA pairing wizard:**
   1. Select discovered hub (or enter IP).
   2. Connect over TLS, show certificate fingerprint; you confirm.
   3. Start the token flow; "press the action button on the hub now".
   4. Store token in secrets; save pin; read inventory. **No devices approved.**
6. **DIRIGERA device approval:**
   - Table of hub devices: name, type, room, status (`approved` / `not approved` / `new` / `not approvable`).
   - Sensors, remotes, speakers etc. are shown greyed out as *not approvable*.
   - Approving a **plug** requires ticking: "Only a low-risk load (e.g. a lamp) is connected. No heaters, kettles, irons, pumps or printers." Stored as `safety_ack`.
   - Approving **blinds** shows a note that Fly can move them to any position at any time.
   - Devices added to the hub later appear as `new` and stay invisible to Fly until approved.
   - Revoking takes effect immediately (next request, and open event streams are filtered from the next event).
7. **Audit** — filterable request log and config-change history.
8. **Alerts** — pin mismatches, API drift, devices unreachable, Tailscale version warnings.

### 6.1 How you reach the UI
- Tailscale installed on your laptop/phone, signed in with the tailnet owner account.
- Bookmark the full name `https://<gw>.<tailnet>.ts.net/` (the certificate is issued for the FQDN).
- Works the same at home and away; does **not** work with Tailscale off, even on home Wi-Fi (the UI doesn't listen on the LAN).
- Auto-connect: iOS/macOS **VPN On Demand** with `*.ts.net` hostname matching; Android "Always-on VPN"; laptops keep Tailscale running.
- Before the UI exists: Tailscale SSH (`ssh admin@<gw>`).

### 6.2 UI hardening
The UI authenticates by Tailscale connection identity, which acts like an ambient credential: any request your browser sends to the Pi counts as you, including requests triggered by other websites. Therefore:
- **Never embeddable:** `Content-Security-Policy: frame-ancestors 'none'` and `X-Frame-Options: DENY` on every page.
- **State changes:** `POST` only, CSRF token required, and `Origin` (or `Sec-Fetch-Site: same-origin`) must match the UI's own origin. Anything else → `403`.
- No CORS headers on UI routes; `Cross-Origin-Resource-Policy: same-origin` by default.
- No `postMessage` listeners. The UI never exchanges browser messages with other origins.
- Strict CSP for the UI itself (`default-src 'self'`), no third-party scripts.

### 6.3 Fly app ↔ UI: link, don't embed
- The Fly app shows an **"Open home gateway"** link that opens the Pi UI as a normal top-level tab (e.g. `https://<gw>…/devices?highlight=<id>`). All confirmations happen on the Pi's own page.
- No iframe, no browser messaging between the Fly app and the UI. A compromised Fly app could otherwise trick you into approving devices (clickjacking) or drive the UI through messages.
- Home status shown inside the Fly app comes **server-side** via the proxy (`_catalog`, `_health`), never from the UI.

### 6.4 Tailnet probe (friendly "turn on Tailscale" hint)
Lets the Fly app's frontend show a hint ("Tailscale is off on this device — turn it on to open the home gateway") next to the link.

**Pi side — `GET /probe.png` on the UI port (443):**
- A fixed 1×1 PNG compiled into the binary. No identity check, no data, no side effects, no logging of caller details beyond a counter.
- The **only** path served with `Cross-Origin-Resource-Policy: cross-origin`; `Cache-Control: no-store`. Every other UI path keeps the hardening in §6.2.
- `GET` only; any query string ignored. Not reachable on the proxy port (8443).
- Reachability is still limited by the Tailscale policy: only your own devices can reach port 443, so the probe can only ever succeed on your devices.

**Fly frontend side:**

```ts
export function tailnetReachable(timeoutMs = 2000): Promise<boolean> {
  return new Promise((resolve) => {
    const img = new Image();
    const t = setTimeout(() => resolve(false), timeoutMs);
    img.onload = () => { clearTimeout(t); resolve(true); };
    img.onerror = () => { clearTimeout(t); resolve(false); };
    img.src = `${GATEWAY_UI_URL}/probe.png?t=${Date.now()}`;
  });
}
```

- Run only when the user is about to use the link (e.g. on hover/focus or when the settings page opens), not on every page load.
- Result is a UI hint only; never used for authorisation or sent to the Fly backend.

**Combined with server-side health:**
The probe is **not** a health check: it only proves "this device can reach the Pi UI". Real health comes from the Fly backend calling `/healthz` (and `/d/<id>/_health`) on the proxy; the backend exposes a simple `gatewayHealthy: boolean` to its own frontend. The frontend combines both:

| Backend: gateway | Probe | Message |
|---|---|---|
| healthy | ✓ | "Open home gateway" link |
| healthy | ✗ | "Your home gateway is online, but this device can't reach it. Turn on Tailscale." |
| unreachable | ✗ | "Your home gateway is offline." |
| unreachable | ✓ | "The gateway can't be reached from the cloud. Check its Tailscale connection." (points at the Fly side / ACL) |

- The probe must never be extended with status, hub health or error details: it's the only cross-origin-loadable path, so anything in it is visible to any website while you're on your tailnet.
- Hub-level health (reachability, pin mismatches, API drift) stays on the Pi (Alerts page + push) and, summarised, in `/d/<id>/_health` for the Fly backend.

**Limits (accepted):**
- `false` can mean Tailscale off, Pi down, wrong Tailscale account, or the browser blocking the request. The hint text should say "can't reach your home gateway from this device" rather than claim Tailscale is off.
- Browsers are adding prompts/blocks for public sites reaching private-network addresses; the probe may fail or prompt on some browsers. Degrade to just showing the link.
- The Fly frontend learns when your device is on your tailnet. Minor; accepted.

---

## 7. Encryption and future-proofing

| Link | Crypto | Post-quantum |
|---|---|---|
| Fly ↔ Pi | WireGuard + ML-KEM-768 hybrid (Tailscale ≥ 1.106 on both sides) | Yes (key exchange) |
| Browser ↔ UI | TLS 1.3 (Go `crypto/tls`, X25519MLKEM768 hybrid when browser supports it) | Key exchange yes, certificate no |
| Pi ↔ Hue | TLS as offered by bridge firmware, pinned | Out of our control; LAN only |
| Pi ↔ DIRIGERA | TLS (self-signed) as offered by hub firmware, pinned | Out of our control; LAN only |
| Tailscale control plane, ts.net certs, Tailnet Lock signatures | Classical | Not yet (vendor roadmap) |

Low "harvest-now-decrypt-later" value by design: device keys never cross the internet; only commands do.

**Swappability:**
- Tailscale → Headscale or plain WireGuard: replace the `identity` implementation and Fly startup script; gateway logic unchanged.
- Fly → any other host: only the tailnet join changes.
- Pi 5 → any Linux box (thin client, NAS container): same binary for `arm64`/`amd64`.

---

## 8. Operations

- **Updates:** OS via `unattended-upgrades`; Tailscale auto-update; gateway via a release binary + `systemctl restart` (later: simple self-update from GitHub releases, signature-verified).
- **Backups:** `config.yaml` in a private Git repo. Secrets are not backed up (re-pair). Optional SD/SSD image after initial setup.
- **Monitoring:** UI dashboard; push notifications (ntfy) for API drift, pin mismatches, and the Fly node or a device being unreachable > 10 min. Push is required now that DIRIGERA drift is "detect + alert".
- **Before updating hub firmware:** expect possible certificate rotation (re-pair) and, for DIRIGERA, possible API drift. Check the Alerts page afterwards.
- **Key rotation:**
  - Hue key: delete the app's access via the Hue app/account, re-pair in UI.
  - DIRIGERA token: revoke in the IKEA Home smart app, re-pair in UI (approvals are kept, they're tied to device IDs).
  - Tailscale auth key: create new tagged key, `fly secrets set TS_AUTHKEY=…`, revoke old.
- **Incident: Fly app compromised** → remove `tag:fly` node in Tailscale admin (instant), rotate auth key, redeploy.

---

## 9. Costs

| Item | Cost |
|---|---|
| Pi hardware (one-off) | ~€80–110 |
| Pi power (~3–5 W, 24/7) | ~€1/month |
| Tailscale Personal | €0 (1 user, 2 tagged devices) |
| Fly volume (1 GB) | cents/month |
| Fly compute | low with auto-stop; depends on your app |

---

## 10. Milestones

| # | Milestone | Done when |
|---|---|---|
| M0 | Hardware + OS baseline | Pi boots from chosen storage, updates automatically, LAN firewall active |
| M1 | Tailnet + policy | Pi joined as `tag:gateway`; policy tests pass; HTTPS certs enabled |
| M2 | Gateway core (config file, no UI) | Proxy + policy + sanitising + pinned TLS working; table-driven tests for nasty paths |
| M3 | Fly integration | Fly app joins as `tag:fly` from a cold start, calls `/healthz`, fails fast when Pi is down |
| M3b | Tailnet Lock | Lock enabled with laptop + Pi as signing nodes; Fly node signed; disablement secrets stored offline; re-sign procedure tested once |
| M4 | Hue pairing (CLI first) | Key + pin captured; lights controllable from Fly through allowlist; v1 API denied |
| M5 | Web UI | Devices, discover, Hue pairing wizard, audit pages behind Tailscale identity; hardening from §6.2 verified (framing blocked, cross-origin POST rejected); `/probe.png` + Fly "Open home gateway" link with hint (§6.4) |
| M6 | Hue eventstream | SSE streams reliably for hours; sensor events filtered out; disconnects handled |
| M7 | DIRIGERA pairing + approval | Token flow + pin; inventory read; per-device approval UI with plug safety acknowledgement; `{approved}` matching; `_catalog`; list endpoints denied; Fly controls an approved light, plug, blind and purifier; unapproved and new devices rejected |
| M8 | DIRIGERA events (WebSocket) | Gateway terminates both WebSockets; events filtered to approved IDs; unknown shapes dropped; upstream silent-stall detection and reconnect; Fly client reconnects |
| M9 | API drift detection + alerts | Shape checks every 15 min; unparseable-event threshold; ntfy push; firmware version recorded; tested by feeding a modified response |
| M10 | Hardening review | Policy tests, fuzzing of path normaliser and event parsers, systemd hardening verified, threat model re-checked for both hubs |
| Later | Rule-based auto-approval | See §13 |

Ordering rationale: Hue first (official, documented API) proves the whole chain; DIRIGERA reuses it and only adds the hub-specific parts. Endpoints and payloads in §5.9 are verified against the real hub at the start of M7.

---

## 11. Decisions log

| Decision | Choice | Rejected alternatives |
|---|---|---|
| Transport | Tailscale | Self-built mTLS tunnel with self-signed CA; Fly WireGuard peer; plain WireGuard; Headscale (kept as fallback) |
| Access model | Filtering reverse proxy | Raw L3 passthrough (subnet router); curated custom API |
| UDP / Entertainment | Not supported | L4 passthrough exception |
| Credentials | Only on the Pi | Copy to Fly secrets |
| Device addressing | DHCP reservations + device IDs | Dynamic IP tracking |
| UI auth | Tailscale identity + ts.net cert | Password + self-signed cert; passkeys |
| Audit depth | Request-level (method, path, status) | Connection-level only |
| Offline behaviour | Fail fast | Queue and retry |
| Fly node type | Non-ephemeral tagged node + volume | Ephemeral node (plan minute limits) |
| Upstream TLS trust | Pin on pairing + bridge-ID check | Signify CA verification; skip verification |
| Gateway stack | Go | Python, Node |
| Fly app stack | Node.js / TypeScript (thin `gatewayFetch` client) | Direct use of Hue/IKEA npm libraries |
| Tailnet Lock | Enable after M3 | Day one; never |
| Sensor data to Fly | Hidden on both hubs; event streams filtered | Full read access; no event stream |
| Body filtering | No | Per-attribute rules |
| Second device | IKEA DIRIGERA hub | IKEA bulbs on Hue bridge only; Zigbee/Matter on the Pi |
| DIRIGERA device types | Lights, plugs, blinds, air purifiers | Lights only |
| DIRIGERA granularity | Per device ID (`{approved}`), nothing approved by default | Whole hub (`/v1/devices/*`) |
| New hub devices | Hidden until approved | Auto-allowed |
| Plug safety | Low-risk loads only; acknowledged per plug in UI | Gateway-enforced attribute limits (needs body filtering) |
| Hub mapping (which light on which hub) | Fly app, via `_catalog` | Unified API in the gateway |
| DIRIGERA events | Live, via filtered WebSocket | Polling; later |
| DIRIGERA API drift | Detect + alert; device stays enabled; events fail closed | Auto-disable; ignore |
| Auto-approval | Planned later (§13); never for plugs/blinds; new devices only | Now; for all device types |
| Fly app ↔ Pi UI | Top-level link; status via proxy server-side | Iframe; `postMessage` channel |
| Tailscale on/off hint | Isolated `/probe.png` image probe from the Fly frontend | Server-side detection (would need Fly on tailnet for users); no hint |
| Hardware | Raspberry Pi 5, 1 GB | Pi 4 (fine, cheaper, less headroom); Compute Module (needs carrier board); Pi Zero 2 W (Wi-Fi only) |

---

## 12. Resolved questions

### 12.1 Fly app stack
Node.js / TypeScript backend. See §4.5 for the client helper and Node specifics.

### 12.2 Tailnet Lock
Tailnet Lock makes trusted devices (not Tailscale's coordination server) the authority on which nodes may join. Each new node key must be signed by a "signing node" you hold (Pi, laptop). A stolen auth key or a compromised Tailscale account/control plane can then no longer silently add a node.

- **Cost:** a new or rebuilt Fly node (e.g. lost volume) must be signed before it works: `tailscale lock sign <nodekey>` from your laptop. Keep the disablement secrets offline (password manager).
- **Decision (confirmed):** enable **after M3** (milestone M3b), once the Fly node is stable. Signing nodes: your laptop + the Pi.

### 12.3 Sensor visibility
Decision (confirmed): the Fly app may **not** see motion/presence/environment sensors.

- Hue template rules omit `motion`, `camera_motion`, `convenience_area_motion`, `security_area_motion`, `temperature`, `light_level`, `contact`, `tamper`, `device_power`, `zigbee_connectivity` resources.
- DIRIGERA: sensors are *not approvable* at all; their events are dropped because their IDs are never in `approved_devices`.
- Event streams are filtered (§5.5) so sensor events never reach Fly.
- Enabling a Hue sensor type later = adding its resource type to the device's rules. Making DIRIGERA sensors approvable would be a deliberate design change.
- Cost of this choice: the gateway must parse SSE/WebSocket events (moderate complexity, needs tests). Simpler alternative if ever needed: deny the event stream entirely and let Fly poll.

### 12.4 Second device: IKEA DIRIGERA hub (decided)
The DIRIGERA hub is added as a second device kind (`dirigera`). Architecture unchanged; additions:

- **Scope:** lights, smart plugs, blinds, air purifiers. Sensors, remotes, scenes and hub settings excluded.
- **Granularity:** the DIRIGERA API uses one URL shape (`/v1/devices/<id>`) for every device type, so path rules can't tell a plug from a light. Access is therefore granted per device ID via `{approved}` (§5.2); nothing is approved by default and new hub devices stay hidden until approved.
- **Plugs:** only low-risk loads; explicit safety acknowledgement per plug in the UI.
- **Hub mapping:** done in the Fly app using `_catalog` (§5.10); the gateway stays a proxy.
- **Events:** live via a WebSocket that the gateway terminates and filters (§5.5).
- **Unofficial API:** drift detection + alerts (§5.11); endpoints verified at the start of M7.
- **Credential:** bearer token, never expires, revocable only via the IKEA app.
- **Milestones:** M7–M9 (§10).

Still possible for individual bulbs: pairing IKEA bulbs directly to the Hue bridge (no new code). Zigbee/Matter directly on the Pi remains out of scope.

### 12.5 Request-body filtering
Not needed. Recorded as a non-goal (§1).

---

## 13. Planned: rule-based auto-approval (DIRIGERA)

Not part of M0–M10. Recorded so the v1 build keeps it easy to add.

### 13.1 Behaviour
When the inventory diff emits `device_discovered`, the gateway evaluates auto-approval rules in order. First match wins.

```yaml
auto_approve:
  - name: lights-in-living-areas
    match:
      type: light
      room: [Woonkamer, Keuken]   # optional; weaker than type-only (see 13.3)
  - name: air-purifiers
    match:
      type: airPurifier
```

- Match → device approved with `approved_by: rule:<name>`, `config_changes` entry, push notification ("auto-approved: Keuken plafondlamp via lights-in-living-areas").
- No match → current behaviour: shown as `new`, hidden from Fly until approved manually.
- Rules are edited in the UI and stored in `config.yaml`; rule changes are `config_changes` entries.

### 13.2 Hard limits (enforced in code, not configurable)
- **Plugs (`outlet`) and blinds are never auto-approved.** The safety acknowledgement (plugs) and physical-movement note (blinds) require a human decision. The rule editor rejects these types; the evaluator double-checks and refuses them even if present in the config file.
- Types that are *not approvable* (sensors, remotes, speakers, hub) can't be auto-approved either.
- Rules apply **only to newly discovered devices**, never retroactively to existing unapproved devices. Adding or changing a rule does not approve anything that already exists.
- A rule never revokes; revocation stays manual.

### 13.3 Risks
- **Rules trust hub-reported data.** `type` and `room` come from the DIRIGERA hub. Anyone with access to the IKEA app can rename rooms or move devices. Prefer type-based rules; treat room-based rules as convenience, not security.
- **Device replacement is silent.** A swapped bulb gets a new ID and is auto-approved; the push notification is the only signal. Notifications for auto-approvals cannot be turned off.
- **Unexpected types.** If the hub reports an unknown or changed type string (API drift, §5.11), the device does **not** match any rule and falls back to manual approval.

### 13.4 Prepared in v1
- `approved_by` / `approved_at` on every approval (§5.2).
- Single `device_discovered` event from the inventory diff (§5.9).
- Push notifications (ntfy) already part of operations (§8).
- Type allow-list for approvable devices already explicit (§5.2), reused as the outer bound for rules.

### 13.5 Done when
Rule editor in UI; evaluator with hard limits and unit tests (including a config file that tries to auto-approve a plug); notification on every auto-approval; audit entries; existing unapproved devices unaffected by new rules.

---

## 14. References
- Tailscale pricing: https://tailscale.com/pricing
- Tailscale post-quantum key exchange (v1.106): https://tailscale.com/blog/pqc-key-exchange
- Tailscale post-quantum docs: https://tailscale.com/docs/concepts/post-quantum-cryptography
- Hue CLIP API v2: https://developers.meethue.com/
- DIRIGERA (unofficial) TypeScript client: https://github.com/lpgera/dirigera
- DIRIGERA (unofficial) Python client: https://github.com/Leggin/dirigera
- DIRIGERA API overview (unofficial): https://apis.io/apis/ikea/dirigera-hub/
- Raspberry Pi 5 1 GB (NL reseller): https://www.kiwi-electronics.com/nl/raspberry-pi-boards-363/raspberry-pi-5-1gb-20580