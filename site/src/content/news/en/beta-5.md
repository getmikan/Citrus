---
title: "The fifth beta: mihomo 1.19.36, Finalmask and a core that explains its errors"
description: The Naive and Sudoku 2 protocols, Finalmask masks as in Xray, desync 0.3.1, subscription mirrors and clear REALITY errors. Servers should update first.
date: 2026-12-29
---

The fifth beta release, [`v1.0.0-beta.5`](https://github.com/getmikan/Citrus/releases/tag/v1.0.0-beta.5), is out. It has fixes for the inbounds, so it is best to update servers right away. The full list of changes is in the [changelog](/Citrus/en/changelog/#v100-beta5).

## New protocols

- **mihomo v1.19.36** ([#235](https://github.com/getmikan/Citrus/pull/235)). The syncs brought the Naive outbound and inbound and Sudoku version 2, where each user has a key of their own ([#225](https://github.com/getmikan/Citrus/pull/225)).
- **Naive and Sudoku 2 users change at runtime** ([#238](https://github.com/getmikan/Citrus/pull/238)), and the connections of the others stay open.
- **Finalmask** ([#274](https://github.com/getmikan/Citrus/pull/274)). Masks between TLS and the network on VLESS and Trojan, with Xray's options. Without the `finalmask` key nothing changes. The [Finalmask](/Citrus/en/start/finalmask/) page shows how to set it up.

## Networks with DPI

- **Desync 0.3.1** ([#248](https://github.com/getmikan/Citrus/pull/248), [#252](https://github.com/getmikan/Citrus/pull/252)). On Linux and Android `fake` no longer breaks connections to close servers: the core notices that the decoy arrived and connects once more.
- **The fingerprints of today's browsers** ([#228](https://github.com/getmikan/Citrus/pull/228), [#245](https://github.com/getmikan/Citrus/pull/245)). `client-fingerprint-policy: compatibility` gives the generic names their mihomo fingerprints back.

## For clients and panels

- **Subscription mirrors** ([#242](https://github.com/getmikan/Citrus/pull/242)): `fallback-urls`, up to 8 addresses tried in order.
- **A health check that downloads data** ([#243](https://github.com/getmikan/Citrus/pull/243)): `min-bytes` finds proxies that open a connection and then freeze.
- **A history of failed connections** ([#244](https://github.com/getmikan/Citrus/pull/244)): `GET /connections/failed`.
- **REALITY errors say what to check** ([#246](https://github.com/getmikan/Citrus/pull/246)): the key, `short-id`, the server name or the clock.

## Memory and reliability

- TUN keeps at most 4096 UDP sessions, and `tun.udp-session-limit` changes the limit ([#232](https://github.com/getmikan/Citrus/pull/232), [#236](https://github.com/getmikan/Citrus/pull/236)).
- A WebSocket control frame that declares a huge length no longer crashes the core ([#218](https://github.com/getmikan/Citrus/pull/218)).
- XHTTP keeps the last data when a connection closes ([#267](https://github.com/getmikan/Citrus/pull/267)), no longer hangs after a lost upload ([#263](https://github.com/getmikan/Citrus/pull/263)) and frees the memory of closed connections at once ([#270](https://github.com/getmikan/Citrus/pull/270)).
- A proxy group leaves a dead server sooner, and a connection its client cancelled is no failure any more ([#268](https://github.com/getmikan/Citrus/pull/268)).
- DNS sends a lost UDP query again after a second ([#269](https://github.com/getmikan/Citrus/pull/269)), and a network change resets the connections of every server in `nameserver-policy` ([#261](https://github.com/getmikan/Citrus/pull/261)). Some of these fixes come from [Veles](https://github.com/Rerowros/veles).
- The inbounds check packets and addresses more strictly ([#275](https://github.com/getmikan/Citrus/pull/275)).

## What to check when you update

- `client-fingerprint: firefox`, `edge` and `ios` now send the hellos of newer browsers.
- `geox-sha256` is checked on reload too: with a wrong hash the reload fails.
- REALITY's `public-dest` refuses a dest on an address of the host itself. If dest points at the same machine, remove the flag.

The rest is on [Migrating from mihomo](/Citrus/en/migration/).

## Known limits

- At a round trip of about 20–28 ms, up to 1.6% of the first connections with `fake` alone still fail ([desync #27](https://github.com/Nemu-x/desync/issues/27)).
- Two race detector reports in the XHTTP tests are not explained yet. The stress tests saw no damaged data ([#251](https://github.com/getmikan/Citrus/pull/251)).
