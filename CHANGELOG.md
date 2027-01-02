# Changelog

All notable changes to `nordility` are documented here.

## Unreleased

- The network map repeats the device, exit and route on every copy of the world, and they no longer vanish while
  dragging or zooming.
- Web pages are wider on desktop: the portfolio content width is now 90rem (was 70rem).
- Web pages use the portfolio's one content width (70rem), so pages line up with each other on desktop.
- CI uploads the wheel and sdist (kept 14 days) when the packaged files change.

### Changed
- CI: jobs are skipped when a change cannot affect them (rules in `ci.yml`).

- Add a map style picker (OpenStreetMap, Light, Dark, Satellite, Terrain) and a rail-transit overlay to the network map, remembered per browser. Each style adds only its provider's origin to the image policy; `NORDILITY_TILE_URL=off` still removes every tile provider.

- Explain a denied **Locate this device** request: the note now points at the browser's site permission and the system Location Services setting, which blocks Safari without ever prompting.

- Replace the hand-drawn network map with an OpenStreetMap basemap (vendored Leaflet). The tile provider sees the viewed area and the page origin; set `NORDILITY_TILE_URL=off` to disable it.

- Stop the WireGuard watcher from reporting permanent "routing drift": NordVPN moves the kernel `from all lookup local` rule to the watcher's reserved ip-rule priority while connected, which the exact-one-rule check counted as a conflict. The watcher now ignores that rule, so it no longer loops every interval refreshing handshakes and refusing the restore.

- The Linux CLI backend now also accepts spaced group names (`United Kingdom`) and passes the underscored form (`United_Kingdom`) that the NordVPN CLI requires.

- Fix the boot auto-connect: the Linux CLI backend now passes group names unchanged (`United_States`) instead of converting them to `United States`, which the current NordVPN CLI rejects as "server does not exist". The generated `nordility-autoconnect.service` also orders after `snap.nordvpn.nordvpnd.service` and retries on failure (`Restart=on-failure`, `RestartSec=10`) so early-boot DNS failures no longer leave the VPN down.

- Match the portfolio type scale: take the font, size and monospace stack from the shared theme tokens (`--font`, `--font-size`, `--mono`) so the top bar's font choice applies here, and keep the page heading at the home page's scale.
- Report a non-UTF-8 `config/auto-pass.ini` as the usual "invalid config" error instead of crashing with a raw `UnicodeDecodeError`.

- Fix the web service's handling of bad input and a dead network: a malformed or non-UTF-8 JSON
  body or a non-numeric `Content-Length` now returns 400 instead of 500, and a request body over
  64 KiB is refused rather than read; a failed public-IP lookup is cached for the normal interval
  so a disconnected, offline host no longer waits out the 5 s timeout on every status poll; and a
  command that produces no stdout or stderr no longer crashes the status call.

- Add a privacy-safe connection topology showing a connected device passing
  through WireGuard and NordVPN to the internet, without tracking destinations.

- Follow the current global theme through the read-only, same-origin
  `/_portfolio/global` response while keeping the root service's theme scripts
  in root-owned code.

- Refresh the vendored portfolio theme: adds the Hulk (purple and green) and Neon themes.

- Refresh the vendored theme and top bar (High contrast white and Liberty themes, a theme drop-down menu). Redeploy with `scripts/install_web_service.sh` to stage the new module.

- Let the root-service installers stage a module added to the runtime allowlist: the
  pre-stage check required every allowlisted file to already exist in `/opt/nordility`, so adding
  `portfolio_assets.py` failed with "protected runtime file must be a regular file". Existing
  files are still validated, and every file is validated again after staging.

- Serve the portfolio theme and top bar from root-owned code instead of the shared directory:
  the control page's policy forbids external files because it drives a root service, so
  `src/nordility/portfolio_assets.py` (vendored from traction-control, staged to `/opt/nordility`)
  is served under `/portfolio/` and the policy allows only that path. No user-writable file is
  ever executed on this page. Regenerate with `scripts/vendor_portfolio_assets.py`.

- Follow the portfolio system themes: the control page takes its colours from the shared tokens (`/_portfolio/theme.css`), so the theme chosen in the top bar restyles it. The built-in dark-mode media query is gone.

- Load the portfolio top bar (`<script src="/_portfolio/chrome.js" defer></script>`, served by the shared Caddy) on the control page, so the global navigation and theme rotator appear here too.
- Documented the project as platform-agnostic rather than Windows-first. The
  README now carries a platform support table covering Linux, macOS and
  Windows, separating what this package supports from what the underlying
  NordVPN executable supports, and naming the features that are genuinely
  OS-bound: `web --unix-socket` needs `AF_UNIX`, `watch-wireguard` needs Linux
  policy routing and systemd, and `login --token` guards on `sys.platform`.
- Fixed the CLI being unusable on Windows. `web.py` subclassed
  `socketserver.UnixStreamServer` at module scope, which only exists where
  `AF_UNIX` does, so importing the module raised `AttributeError` and
  `nordility --help` could not start — despite the README documenting a
  Windows-first `NordVPN.exe` backend that never touches a Unix socket. The
  class is now defined only where its base exists, and `--unix-socket` reports
  a clear message on platforms without `AF_UNIX` instead of failing at import.
- Declared `Operating System :: Microsoft :: Windows` alongside the existing
  POSIX classifier, matching the documented Windows backend.
- Added the shared `install-check` workflow, which installs the package on
  Linux, macOS and Windows and runs the console script. It is what found the
  import failure above.

- Added `watch-wireguard` plus a systemd installer so NordVPN reconnects/rotates
  automatically re-apply the WireGuard fwmark and policy-routing rule needed for
  private tunnel replies.
- Taught the WireGuard watcher to start configured `wg0` when the interface is
  down but `/etc/wireguard/wg0.conf` is present.
- Hardened WireGuard repair so config ownership is checked before any peer
  endpoint refresh, with `nordlynx` denied even if a same-named config exists.
- Made routing restoration fail closed unless the interface fwmark succeeds
  and an exact priority/fwmark/main-table policy rule exists or is added;
  policy-rule checks no longer use substring matching.
- Added complete WireGuard-fwmark collision detection and rollback of a newly
  created global rule when no authorized interface can be marked.
- Tagged Nordility's exact policy rule with routing protocol `196`, so
  verification rejects foreign rules and rollback deletes only owned state.
- Removed literal CLI token arguments and added a Linux PTY helper that invokes
  `nordvpn login --token` without a positional credential, requires the exact
  NordVPN 5.2 prompt with terminal echo disabled, and only then reads,
  forwards, and wipes the private-stdin token while suppressing child output.
- Added an adversarial Linux Podman regression that widens the prompt/echo race
  and checks process metadata, output suppression, and failed-child cleanup.
- Staged root services from an exact root-owned `/opt/nordility` module
  allowlist instead of executing the user-writable checkout; installed services
  require a separately authenticated Nord client and do not use auto-pass.
- Moved privileged web actions from loopback TCP to a `root:caddy` Unix socket
  with exact HTTPS Origin/Host and JSON checks; TCP mode is status-only.
- Added a private web control surface for NordVPN power, rotation, and country
  selection behind wiring-harness Caddy/mTLS.
- Added the portfolio-standard governance, continuity, and contributor baseline files.
