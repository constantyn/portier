# Portier TODO

Source: `docs/design.md` §10 (milestones). Tick items as they land.
Legend: [x] done, [ ] open, (hw) needs hardware or accounts, (code) code in this repo, (you) manual step.

Strategy: build and prove everything on this PC first (native Windows gateway, real Hue bridge,
fake DIRIGERA, Docker as a dev tool only). Hardware and cloud steps are in "Go live" at the end.

## Done
- [x] Design docs (`docs/design.md`, `docs/client-app.md`)
- [x] Hallo-world dev gateway: proxy, policy, audit, UI, fake hub (`dev.ps1`)
- [x] Restructure into `internal/app`, `internal/features`, `internal/shared` + archtest
- [x] M2: gateway core (nasty-path tests, default deny, credential injection, pin mismatch, 413 on oversized body)

# Local build (this PC)

## L0: Dev kit and tailnet  <- NEXT (your manual steps remain)
- [x] (code) `deploy/tailscale/policy.hujson` (default deny; `tag:fly` -> `tag:gateway:8443`; you -> `:443`; tests block)
- [x] (code) `dev/docker/Dockerfile`: `test` stage (vet + `go test -count=1`) and `build` stage (linux/arm64 + amd64)
- [x] (code) `dev/docker/compose.yaml`: `tag:fly` Tailscale sidecar + `fly-sim` container
- [x] (code) `dev.ps1` switches for the Docker pieces
- [ ] (you) Create a tailnet; enable MagicDNS + HTTPS certificates
- [ ] (you) Install Tailscale on this PC; tag it `tag:gateway`; generic hostname (e.g. `gw-7f3k`)
- [ ] (you) Paste the policy in the admin console; its tests pass
- [ ] (you) Create a tagged reusable auth key for `tag:fly` -> `dev/secrets/ts-authkey`

## L1: Tailscale identity (was M3, local part)  <- code half done
- [x] (code) `identity.Tailscale` (LocalAPI `WhoIs` behind a small interface; fail closed) + unit tests with a fake
- [x] (code) Config: `identity: dev|tailscale`; `dev` only on loopback; `allowed_tags`, `owner_login`
- [x] (code) Proxy requires an allowed tag; UI requires the owner login
- [ ] (code) Listeners on the tailnet IP with ts.net certificates (`GetCertificate`)
- [ ] (code) `/healthz` over the tailnet; fail-fast when a device is unreachable (already 504; verify end to end)
- [ ] Done when: from the Docker sidecar (`tag:fly`) a request through the tailnet returns 200; an untagged node gets 403

## L2: Hue pairing, CLI first (M4)
- [ ] (code) Pairing CLI: link-button flow, application key, certificate pin, bridge-ID (CN) check
- [ ] (code) Secrets stored under `secrets/` (`0600` on Linux; sensible ACL on Windows)
- [ ] (code) Hue rule template (no sensor resources); v1 API denied
- [ ] (you) Pair with the real Hue bridge from this PC
- [ ] Done when: lights controllable from the Docker `fly-sim` through the allowlist

## L3: Web UI (M5)
- [x] (code) Templates and CSS live in embedded files (`internal/features/ui/templates`, `static`); layout + one file per page
- [ ] (code) Devices (enable/disable, edit rules from templates), discover (mDNS), Hue pairing wizard, audit pages
- [ ] (code) Config editing with atomic write + reload; `config_changes` audit entries
- [ ] (code) Hardening per design §6.2 (framing blocked, cross-origin POST rejected, CSRF)
- [ ] (code) `/probe.png` (design §6.4)

## L4: Hue eventstream (M6)
- [ ] (code) SSE proxy with event filtering (sensor events dropped, unknown shapes dropped)
- [ ] (code) Fake hub streams events; also try the real bridge
- [ ] Done when: stable for hours; disconnects handled

## L5: DIRIGERA pairing + approval, against a fake hub (M7)
- [ ] (code) Extend `dev/fakehub` to behave like a DIRIGERA hub (inventory, PATCH, token flow)
- [ ] (code) Token flow + pin; inventory read
- [ ] (code) Per-device approval UI with plug safety acknowledgement
- [ ] (code) `{approved}` matching; `_catalog`; list endpoints denied
- [ ] Done when: fake light, plug, blind and purifier controllable; unapproved/new devices rejected

## L6: DIRIGERA events, WebSocket (M8)
- [ ] (code) Terminate both WebSockets; filter to approved IDs; drop unknown shapes
- [ ] (code) Upstream silent-stall detection + reconnect

## L7: API drift detection + alerts (M9)
- [ ] (code) Shape checks every 15 min; unparseable-event threshold
- [ ] (code) ntfy push; firmware version recorded
- [ ] (code) Tested by feeding a modified response

## L8: Software hardening (M10, software part)
- [ ] (code) Fuzz the path normaliser and event parsers
- [ ] (code) Threat model re-checked for both hubs (on paper)
- [ ] (code) Reject `Upgrade` requests on non-event routes; global method gate; per-device rate limit (429)

## Tooling: reference Fly client
- [ ] (code) `clients/node/` TypeScript client (`gatewayFetch`, SSE + WebSocket helpers) with its own `package.json`
- [ ] (code) Integration test: client in Docker `fly-sim` against local gateway + fake hubs
- [ ] (you) OK to update the "no package.json" line in `CLAUDE.local.md`

# Go live (hardware and cloud), last

## M0: Hardware + OS baseline (hw)
- [ ] Pi 5 boots from chosen storage, wired Ethernet
- [ ] Automatic OS updates
- [ ] LAN firewall (nftables) active
- [ ] DHCP reservations for hubs

## M1: Production tailnet (hw)
- [ ] Pi joined as `tag:gateway` with a generic hostname; PC retagged or removed
- [ ] Policy from `deploy/tailscale/policy.hujson` applied with your real login; tests pass

## Pi deploy (hw)
- [ ] (code) `deploy/pi/`: hardened systemd unit, OS setup notes, nftables rules
- [ ] (code) `linux/arm64` build script / release binary
- [ ] (hw) `tailscale set --operator=gateway`; service starts and survives reboot

## M3: Fly integration (hw)
- [ ] Fly app: copy `clients/node/` into the Fly repo
- [ ] Fly app joins as `tag:fly` from a cold start (non-ephemeral node + volume)
- [ ] Done when: Fly calls `/healthz`; fails fast when the Pi is down

## M3b: Tailnet Lock (hw)
- [ ] Lock enabled; laptop + Pi as signing nodes
- [ ] Fly node signed
- [ ] Disablement secrets stored offline
- [ ] Re-sign procedure tested once

## Real-hardware verification (hw)
- [ ] Hue: pair the Pi against the real bridge again; lights from Fly
- [ ] DIRIGERA: verify endpoints/payloads (§5.9) against the real hub; adjust the fake hub and code
- [ ] DIRIGERA: Fly controls an approved light, plug, blind and purifier
- [ ] systemd hardening verified (M10)

## Later
- [ ] Rule-based auto-approval (design §13)
