# e4mc for Horizon

Port of [e4mc](https://github.com/vgskye/e4mc-minecraft-architectury) (MIT, by skyevg) to
Horizon's native mod API. Open your world to LAN and get a public `*.e4mc.link` address that
anyone can join, from any Minecraft client (vanilla, Fabric, Horizon...).

## Use

- Esc → **Open to LAN**. A few seconds later the address appears in chat. Click it to copy.
- `/e4mc stop` closes the address. `/e4mc start` opens it again. `/e4mc copy`, `/e4mc status`.
- `/e4mc start <port>` if the LAN world isn't picked up by itself.
- Settings (Mods → e4mc): turn off automatic sharing, or hide the address in chat for streaming.

## Differences from the Fabric mod

- No Dialtone (e4mc's optional peer-to-peer upgrade). Every player goes through the relay.
- No restored `/ban`, `/whitelist`, `/pardon` commands on LAN worlds.
- The LAN port is found from the world's LAN announcement (224.0.2.60:4445) instead of a mixin.
- Its own TLS 1.3 client for QUIC (`src/tls13.rs`) on pure-Rust RustCrypto crates, instead of
  rustls: Horizon's launcher refuses mods whose dependencies include `ring` or `aws-lc` (the game
  already links them), and rustls always lists `ring`. The relay's certificate chain and name
  are still checked by rustls-webpki against the Mozilla roots. Tested against a rustls QUIC
  server (ECDSA, Ed25519 and RSA certificates) and RFC 9001's test vectors.
- The broker request uses the same TLS client over TCP (`src/https.rs`), so the mod needs no extra
  manifest permissions.

## Install

This is a native (Rust source) mod: the Horizon launcher compiles it on your machine.
It is pinned to Horizon build `4d72ee15` (Minecraft 26.4.1, 23 Dec 2026).

    horizon-launcher native-lock e4mc
    horizon-launcher native-build e4mc --trust-native-code

`Cargo.lock` is included: crates the game also uses are pinned to the game's exact versions.
Install the `.hmod` into the instance's `horizon-native-mods` folder (not `horizon-mods`).
