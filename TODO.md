# Portier TODO

Source: `docs/design.md` §10 (milestones). Tick items as they land.
Legend: [x] done, [ ] open, (hw) needs hardware or accounts, (code) code in this repo.

## Done
- [x] Design docs (`docs/design.md`, `docs/client-app.md`)
- [x] Hallo-world dev gateway: proxy, policy, audit, UI, fake hub (`dev.ps1`)
- [x] Restructure into `internal/app`, `internal/features`, `internal/shared` + archtest

## M2: Gateway core
- [x] (code) Review path-sanitiser tests; add table-driven "nasty paths" cases (encoded slashes, `..`, double-encoding, null bytes, backslashes, case tricks)
- [x] (code) Confirm default deny, credential injection and pin mismatch are tested (already listed in README)
- [x] (code) `go test -count=1 ./...` is green, archtest included

## M0: Hardware + OS baseline (hw)
- [ ] Pi 5 boots from chosen storage, wired Ethernet
- [ ] Automatic OS updates
- [ ] LAN firewall (nftables) active
- [ ] DHCP reservations for hubs

## M1: Tailnet + policy (hw)
- [ ] Pi joined as `tag:gateway` with a generic hostname (e.g. `gw-7f3k`)
- [ ] Tailscale ACL/policy with tests passing
- [ ] MagicDNS + HTTPS certs enabled

## M3: Fly integration  <- NEXT
- [ ] (code) Replace dev `X-Dev-Caller` with Tailscale `WhoIs` identity (keep dev mode behind an explicit flag, localhost only)
- [ ] (code) `/healthz` endpoint
- [ ] (code) Fail-fast behaviour when upstream is unreachable
- [ ] (code) `deploy/pi/`: systemd unit (hardened), OS setup notes, nftables rules
- [ ] (code) Cross-compile `linux/arm64` build script
- [ ] (code) Fly app: `gatewayFetch` client (Node/TypeScript)
- [ ] (hw) Fly app joins as `tag:fly` from a cold start (non-ephemeral node + volume)
- [ ] Done when: Fly calls `/healthz`; fails fast when the Pi is down

## M3b: Tailnet Lock
- [ ] Lock enabled; laptop + Pi as signing nodes
- [ ] Fly node signed
- [ ] Disablement secrets stored offline
- [ ] Re-sign procedure tested once

## M4: Hue pairing (CLI first)
- [ ] Pairing CLI captures application key + certificate pin (+ bridge-ID check)
- [ ] Secrets stored under `secrets/` with `0600`
- [ ] Hue rule template (no sensor resources)
- [ ] Lights controllable from Fly through the allowlist; v1 API denied

## M5: Web UI
- [ ] Devices, discover, Hue pairing wizard, audit pages behind Tailscale identity
- [ ] Hardening per design §6.2 (framing blocked, cross-origin POST rejected)
- [ ] `/probe.png` + Fly "Open home gateway" link with hint (§6.4)

## M6: Hue eventstream
- [ ] SSE proxy with event filtering (sensor events dropped)
- [ ] Stable for hours; disconnects handled

## M7: DIRIGERA pairing + approval
- [ ] Verify endpoints/payloads (§5.9) against the real hub first
- [ ] Token flow + pin; inventory read
- [ ] Per-device approval UI with plug safety acknowledgement
- [ ] `{approved}` matching; `_catalog`; list endpoints denied
- [ ] Fly controls an approved light, plug, blind and purifier; unapproved/new devices rejected

## M8: DIRIGERA events (WebSocket)
- [ ] Terminate both WebSockets; filter to approved IDs; drop unknown shapes
- [ ] Upstream silent-stall detection + reconnect; Fly client reconnects

## M9: API drift detection + alerts
- [ ] Shape checks every 15 min; unparseable-event threshold
- [ ] ntfy push; firmware version recorded
- [ ] Tested by feeding a modified response

## M10: Hardening review
- [ ] Policy tests; fuzz path normaliser and event parsers
- [ ] systemd hardening verified
- [ ] Threat model re-checked for both hubs

## Later
- [ ] Rule-based auto-approval (design §13)
