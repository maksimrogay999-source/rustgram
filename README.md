# RustGram

Rust implementation of a Telegram client for Android, built from the protocol
core upward. The upstream repository was empty when work started.

## Current crates

- `rustgram-crypto`: AES-256-IGE, AES-256-CTR, SHA-1/SHA-256 helpers, Telegram
  RSA key, `pq` factorization, and 2048-bit Diffie–Hellman.
- `rustgram-tl`: checked TL primitive encoder/decoder for integers, byte strings,
  booleans, and vectors.
- `rustgram-mtproto`: MTProto 2.0 KDF2 and authenticated encrypted packet
  framing, plus the first `req_pq_multi` → `req_DH_params` handshake steps.
- `rustgram-transport`: abridged and intermediate TCP frame codecs.
- `rustgram-tl-gen`: schema parser and Rust generator for flat declarations with
  primitive fields; unsupported generic and flagged forms report a line number.

The API and MTProto schema inputs are in `schema/`, copied from TDLib's
`td/generate/scheme/`. Their upstream license notice is included alongside them.

## Build and verify

```sh
cargo test --workspace
```

On the MargyCode Android storage mount, set `CARGO_TARGET_DIR` to a normal Linux
filesystem (the shared-storage mount does not allow executing build scripts):

```sh
CARGO_TARGET_DIR=/root/.cache/rustgram-target cargo test --workspace
```

## Scope

This is the protocol foundation, not yet a usable Telegram app. DH handshake
completion, full Telegram schema generation, socket connection management,
session persistence, the API client, and Android UI remain to be implemented.
