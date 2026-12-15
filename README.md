# Portier

Portier is a small home gateway that lets cloud apps control devices in your home without exposing your home network to the internet.

It runs on a machine at home (reference: Raspberry Pi 5, 1 GB) and sits between client apps (e.g. on Fly.io) and local devices such as a Philips Hue bridge and an IKEA DIRIGERA hub. Client apps never get a route into your network and never see device credentials. They can only do what you have explicitly allowed, per app and per device.

## What Portier does

- **Proxy with an allowlist.** Accepts requests from registered client apps over Tailscale, checks who is calling and whether the request is allowed (default deny), injects the device credential and forwards to the device.
- **Pins device certificates.** Talks to each hub over TLS using the certificate captured during pairing.
- **Filters events.** Passes on Hue (SSE) and IKEA (WebSocket) events only for approved devices; sensor events never leave the house.
- **Web UI for the owner.** Pair hubs, approve devices, register client apps, review the audit log and alerts. Reachable only from your own devices on your tailnet.
- **Watches itself.** Health checks, certificate-mismatch and API-drift alerts, push notifications.

```
client app ──Tailscale :8443──▶ Portier ──TLS, pinned──▶ Hue bridge
                                   │                  ──▶ IKEA DIRIGERA hub
you (browser) ──Tailscale :443─────┘ web UI
```

## Status

Design phase. The build plan (milestones M0–M10) is in the design document.

## Run locally (dev)

Prerequisite: Go (`winget install GoLang.Go`).

```powershell
./dev.ps1        # builds and starts the fake hub (:9443) and Portier (proxy :8443, UI :8444); Ctrl+C stops both
```

- UI: <http://127.0.0.1:8444/> ("Hallo wereld", device health, recent requests).
- Proxy: `curl.exe -H 'X-Dev-Caller: tag:fly' http://127.0.0.1:8443/d/hue-fake/clip/v2/resource/light` returns `{"hallo":"wereld"}`.
- Dev mode trusts the `X-Dev-Caller` header instead of Tailscale `WhoIs`. Localhost only, never expose it.
- `go test ./...` covers the path sanitiser, policy matching, credential injection and pin mismatch.
- `./dev.ps1 -Test` runs vet + tests on Linux in Docker; `./dev.ps1 -Arm64` cross-builds the Pi binary into `bin/linux-arm64/`; `./dev.ps1 -Docker` starts the `tag:fly` Tailscale sidecar (needs `dev/secrets/ts-authkey`). Docker is a dev tool only; the Pi runs a plain binary.
- Config `identity: dev` trusts the header and is only accepted with loopback listeners; `identity: tailscale` uses WhoIs (`allowed_tags`, `owner_login`).
- To see a pin mismatch, restart the fake hub with `bin/fakehub.exe -regen` while Portier is running; requests then return 502.

## Documentation

- [Design](docs/design.md) — architecture, security model, configuration, UI, operations, milestones and decision log.
- [Client apps](docs/client-app.md) — how to build and register an app that uses Portier (Tailscale setup, Fly config, API, events, UI link).

## Repository layout

```
portier/
├── internal/
│   ├── app/            # package main: wires features together (the only place that does)
│   ├── features/       # proxy, policy, audit, ui; later: devices, events, pairing, catalog, drift
│   └── shared/         # config, identity, ports (contracts between features), archtest
├── dev/                # dev config, fake hub (dev/fakehub), Docker dev kit (dev/docker)
├── deploy/
│   ├── tailscale/      # policy.hujson (tailnet ACL with tests)
│   └── pi/             # (planned) systemd unit, OS setup, nftables rules
├── docs/
│   ├── design.md
│   └── client-app.md
└── README.md
```

Dependency rule (enforced by `internal/shared/archtest`): features import only `shared`, never each other; `shared` never imports `features` or `app`. Features talk through the small interfaces in `shared/ports`.

## Requirements (planned)

- Raspberry Pi 5 (1 GB) or any 64-bit Linux machine, wired Ethernet
- Tailscale ≥ 1.106, with MagicDNS and HTTPS certificates enabled on the tailnet
- Go to build (cross-compile for `linux/arm64`); the Pi only needs the binary

On the machine:

| Path | Contents |
|---|---|
| `/usr/local/bin/portier` | Binary |
| `/var/lib/portier/config.yaml` | Devices, rules, approvals, clients (no secrets; keep in Git) |
| `/var/lib/portier/secrets/` | Device credentials (`0600`, not backed up; re-pair to recover) |
| `/var/lib/portier/audit.db` | Audit log (SQLite) |

## Security notes

- Keep the machine's Tailscale hostname generic (e.g. `gw-7f3k`). `ts.net` certificates are published in public Certificate Transparency logs.
- Only connect low-risk loads (lamps) to smart plugs that client apps may control.
- Protect the login of your Tailscale account with a passkey or strong 2FA; it is the master key of the setup.
- If the machine is lost or compromised, revoke the hub credentials (Hue app, IKEA Home smart app) and re-pair.