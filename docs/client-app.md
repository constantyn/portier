# Building a client app for Portier

This guide is for apps (typically on Fly.io, Node.js/TypeScript) that control home devices through Portier. Each client app lives in **its own repository**. Portier itself is described in [design.md](design.md).

> Placeholders used below: `<app>` = your client app's short name (e.g. `lights`), `<gw>` = Portier's Tailscale hostname (e.g. `gw-7f3k`), `<tailnet>` = your tailnet DNS name (e.g. `tail1a2b3c.ts.net`).

---

## 1. Rules for every client app

1. **Own identity.** One app = one tailnet node = one tag `tag:fly-<app>`. Never reuse another app's tag or auth key.
2. **No device credentials.** Never store Hue keys or IKEA tokens. Portier injects them. If you find yourself needing one, the design is wrong.
3. **Device IDs, not IPs.** Address devices as `/d/<device-id>/…` (e.g. `hue-living`, `ikea-hub`). Never use LAN addresses.
4. **Use the catalog.** Discover what you may control via `_catalog`. Hub-wide list endpoints are blocked.
5. **Fail fast, don't queue.** If home is unreachable, show it and stop. Never replay stale commands later.
6. **Link, don't embed.** Never put the Portier UI in an iframe and never exchange browser messages with it. Link to it as a normal tab.
7. **Keep TLS verification on.** Never set `NODE_TLS_REJECT_UNAUTHORIZED=0`. Portier's certificate is publicly trusted.
8. **Tailscale ≥ 1.106** in your image (post-quantum key exchange with Portier).

---

## 2. Registering a new client app

Done once per app by the Portier owner.

1. **Tailscale policy** (admin console → Access controls): add the tag and grant it the proxy port only.
   ```jsonc
   "tagOwners": { "tag:fly-<app>": ["autogroup:admin"] },
   "grants": [ { "src": ["tag:fly-<app>"], "dst": ["tag:portier"], "ip": ["tcp:8443"] } ],
   "tests":  [ { "src": "tag:fly-<app>", "accept": ["tag:portier:8443"], "deny": ["tag:portier:443", "tag:portier:22"] } ]
   ```
2. **Auth key** (admin console → Settings → Keys): generate a key that is **tagged** `tag:fly-<app>`, **pre-approved**, **not ephemeral**. Reusable only if you expect to recreate the volume; otherwise one-off.
3. **Portier UI → Clients:** add client `<app>` with tag `tag:fly-<app>`, assign devices, optionally restrict to specific hub devices.
4. **Tailnet Lock** (once enabled): after the app's first boot, sign its node from your laptop: `tailscale lock sign <nodekey>`.

---

## 3. Fly.io setup

### 3.1 Dockerfile (sketch)

```dockerfile
FROM node:22-bookworm-slim

# Tailscale binaries, pinned to a version >= 1.106
COPY --from=docker.io/tailscale/tailscale:v1.106.3 /usr/local/bin/tailscaled /usr/local/bin/tailscaled
COPY --from=docker.io/tailscale/tailscale:v1.106.3 /usr/local/bin/tailscale  /usr/local/bin/tailscale
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates iptables iproute2 \
 && rm -rf /var/lib/apt/lists/* && mkdir -p /var/run/tailscale /var/lib/tailscale

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY dist ./dist
COPY start.sh ./start.sh
CMD ["./start.sh"]
```

### 3.2 `start.sh`

```sh
#!/bin/sh
set -eu

tailscaled --state=/var/lib/tailscale/tailscaled.state \
           --socket=/var/run/tailscale/tailscaled.sock &

# Auth key is only used when no state exists yet (first boot / lost volume).
tailscale up \
  --auth-key="${TS_AUTHKEY}" \
  --hostname="fly-${APP_NAME}" \
  --advertise-tags="tag:fly-${APP_NAME}" \
  --accept-dns=true

# Wait until the tailnet is up before starting the app.
i=0
until tailscale status --peers=false >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -gt 60 ] && { echo "tailscale did not come up"; exit 1; }
  sleep 0.5
done

exec node dist/server.js
```

### 3.3 `fly.toml` (relevant parts)

```toml
[env]
  APP_NAME = "<app>"
  PORTIER_URL = "https://<gw>.<tailnet>:8443"
  PORTIER_UI_URL = "https://<gw>.<tailnet>"

[mounts]
  source = "tailscale_state"        # keeps the same tailnet node across restarts
  destination = "/var/lib/tailscale"

[http_service]
  internal_port = 3000
  auto_stop_machines = "stop"
  auto_start_machines = true
  min_machines_running = 0
```

- One machine per app (the volume pins it). Scale-to-zero is fine; the first request after a cold start takes a few extra seconds while Tailscale connects.
- Secret: `fly secrets set TS_AUTHKEY=tskey-auth-…`

### 3.4 Name resolution fallback
If MagicDNS can't manage the container's `/etc/resolv.conf`, set `PORTIER_IP` to Portier's `100.x` address and use a custom `connect.lookup` in undici that resolves `<gw>.<tailnet>` to it, keeping the hostname for TLS.

---

## 4. Portier API

### 4.1 URL scheme

```
${PORTIER_URL}/d/<device-id>/<upstream-path>
```

The upstream path is the device's own API path. Portier checks it against the allowlist and forwards it.

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Portier is up and reachable from your app |
| `GET /d/<device-id>/_health` | Device is reachable from Portier |
| `GET /d/<device-id>/_catalog` | What your app may use on that device |
| `/d/<device-id>/…` | Proxied device API |

### 4.2 Status codes

| Code | Meaning | What your app should do |
|---|---|---|
| `2xx` | Device answered | — |
| `400` | Malformed path (e.g. `..`, encoded slashes) | Fix the client code |
| `403` | Not allowed (unknown client or rule denies it) | Don't retry; check allowlist / registration |
| `404` | Device unknown, disabled, or not assigned to your app | Refresh catalog |
| `429` | Rate limit | Back off |
| `502` | Device certificate mismatch | Show "home device needs attention"; don't retry in a loop |
| `504` | Device unreachable / timeout | Show "home offline" |
| network error | Portier unreachable | Show "home offline" |

Portier never explains *why* a request was denied in the response; the reason is in Portier's audit log.

### 4.3 Reference client (copy into your app)

```ts
// portier.ts
const BASE = process.env.PORTIER_URL!;

export class HomeOfflineError extends Error {}
export class NotAllowedError extends Error {}

export async function portierFetch(device: string, path: string, init: RequestInit = {}) {
  let res: Response;
  try {
    res = await fetch(`${BASE}/d/${device}${path}`, {
      ...init,
      signal: init.signal ?? AbortSignal.timeout(10_000),
    });
  } catch (e) {
    throw new HomeOfflineError(`Portier unreachable: ${(e as Error).message}`);
  }
  if (res.status === 504 || res.status === 502) throw new HomeOfflineError(`${device}: ${res.status}`);
  if (res.status === 403 || res.status === 404) throw new NotAllowedError(`${device}${path}: ${res.status}`);
  return res;
}

export async function portierHealthy(): Promise<boolean> {
  try {
    const r = await fetch(`${BASE}/healthz`, { signal: AbortSignal.timeout(3_000) });
    return r.ok;
  } catch { return false; }
}

export type CatalogItem = { id: string; type: string; name: string };
export async function catalog(device: string): Promise<CatalogItem[]> {
  const r = await portierFetch(device, '/_catalog');
  return (await r.json()).items as CatalogItem[];
}
```

### 4.4 Hue examples

```ts
// switch a light
await portierFetch('hue-living', `/clip/v2/resource/light/${id}`, {
  method: 'PUT',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ on: { on: true }, dimming: { brightness: 60 } }),
});
```

Allowed by default: read lights, light groups, rooms, scenes; change lights and light groups; recall scenes; eventstream. Sensors are never visible.

### 4.5 IKEA DIRIGERA examples

```ts
// only IDs from the catalog will work
const items = await catalog('ikea-hub');
const lamp = items.find((i) => i.type === 'light' && i.name === 'Woonkamer staande lamp')!;

await portierFetch('ikea-hub', `/v1/devices/${lamp.id}`, {
  method: 'PATCH',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify([{ attributes: { isOn: true } }]),
});
```

- Only devices approved in Portier **and** assigned to your app are usable; everything else returns `404`.
- The hub's own device list (`GET /v1/devices`) is blocked. Use `_catalog`.
- The DIRIGERA API is unofficial; payload formats may change with hub firmware.

### 4.6 Mapping across hubs
Lights can live on both hubs. Keep the mapping in your app:

```ts
type LightRef = { hub: 'hue-living' | 'ikea-hub'; id: string };

export function setLight(l: LightRef, on: boolean) {
  return l.hub === 'hue-living'
    ? portierFetch(l.hub, `/clip/v2/resource/light/${l.id}`, {
        method: 'PUT', headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ on: { on } }) })
    : portierFetch(l.hub, `/v1/devices/${l.id}`, {
        method: 'PATCH', headers: { 'content-type': 'application/json' },
        body: JSON.stringify([{ attributes: { isOn: on } }]) });
}
```

Build the mapping from `_catalog` on startup and refresh it periodically (devices can be approved/revoked at any time).

---

## 5. Events

### 5.1 Hue (SSE)

```ts
import { createParser } from 'eventsource-parser';

export async function hueEvents(onEvent: (e: unknown) => void, signal: AbortSignal) {
  const res = await fetch(`${process.env.PORTIER_URL}/d/hue-living/eventstream/clip/v2`, {
    headers: { accept: 'text/event-stream' }, signal,
  });
  const parser = createParser({ onEvent: (ev) => onEvent(JSON.parse(ev.data)) });
  const decoder = new TextDecoder();
  for await (const chunk of res.body!) parser.feed(decoder.decode(chunk, { stream: true }));
}
```

### 5.2 IKEA (WebSocket)

```ts
export function ikeaEvents(onEvent: (e: unknown) => void) {
  const url = `${process.env.PORTIER_URL!.replace('https://', 'wss://')}/d/ikea-hub/v1`;
  const ws = new WebSocket(url);           // Node 22+ global
  ws.onmessage = (m) => onEvent(JSON.parse(String(m.data)));
  return ws;                               // read-only: don't send messages
}
```

### 5.3 Rules for both
- Reconnect with exponential backoff (1 s → 60 s) on close or error.
- Expect only events for devices your app may use; sensor events never arrive.
- Events Portier can't parse are dropped. Silence can mean "nothing happened" or "API changed" — don't infer device state from silence; re-read state after reconnecting.
- Portier limits concurrent streams per device (default 2). Open one stream per device per app.

---

## 6. Linking to the Portier UI

Your app may show an **"Open home gateway"** link for the owner. Rules:
- Plain link, opens as a top-level tab: `${PORTIER_UI_URL}/devices?highlight=<id>`.
- Never iframe it, never `postMessage` with it, never call UI routes from your frontend.

### 6.1 Reachability hint (probe + health)

Backend exposes Portier's health to its own frontend (e.g. `GET /api/home-status` → `{ gatewayHealthy: boolean }`, based on `portierHealthy()`).

Frontend probe (only when the user is about to use the link):

```ts
export function tailnetReachable(timeoutMs = 2000): Promise<boolean> {
  return new Promise((resolve) => {
    const img = new Image();
    const t = setTimeout(() => resolve(false), timeoutMs);
    img.onload = () => { clearTimeout(t); resolve(true); };
    img.onerror = () => { clearTimeout(t); resolve(false); };
    img.src = `${PORTIER_UI_URL}/probe.png?t=${Date.now()}`;
  });
}
```

| Backend: gateway | Probe | Message |
|---|---|---|
| healthy | ✓ | "Open home gateway" link |
| healthy | ✗ | "Your home gateway is online, but this device can't reach it. Turn on Tailscale." |
| unreachable | ✗ | "Your home gateway is offline." |
| unreachable | ✓ | "The gateway can't be reached from the cloud. Check its Tailscale connection." |

- The probe result is a hint only. Never use it for authorisation and never send it to your backend.
- Some browsers block or prompt when public sites load private-network addresses; fall back to just showing the link.

---

## 7. Checklist before going live

- [ ] Own tag `tag:fly-<app>`, own auth key, policy grant to `tag:portier:8443` only, policy tests pass
- [ ] Client registered in Portier with only the devices it needs
- [ ] Tailscale ≥ 1.106 in the image; state on a Fly volume; node not ephemeral
- [ ] No device credentials anywhere in the repo, secrets or logs
- [ ] All device calls go through `portierFetch`; TLS verification on
- [ ] Timeouts set; "home offline" shown on `504`/network errors; no command queueing
- [ ] Event streams reconnect with backoff
- [ ] Portier UI only linked, never embedded
- [ ] Node signed (if Tailnet Lock is enabled)

## 8. Troubleshooting

| Symptom | Likely cause |
|---|---|
| `tailscale up` hangs on cold start | Auth key expired/revoked and no state on the volume; or Tailnet Lock waiting for signature |
| Network error to `PORTIER_URL` | Tailscale not up yet; MagicDNS not resolving (see §3.4); policy grant missing |
| `403` on every call | Client not registered in Portier, or wrong tag on the node |
| `404` for a device | Device not assigned to your app, not approved, or disabled |
| `502` | A hub's certificate changed (often after a firmware update); owner must re-pair in Portier |
| Events stop arriving | Upstream stall (Portier reconnects) or DIRIGERA API drift (owner gets an alert) |

## 9. Incident: your app is compromised
1. Tailscale admin → remove the app's node (instant cut-off).
2. Portier UI → Clients → disable the client.
3. Revoke the app's auth key; create a new one; redeploy from a clean build.
4. Review Portier's audit log for that client.