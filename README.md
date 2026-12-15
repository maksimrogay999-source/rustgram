# RustGram

Rust implementation of a Telegram client for Android, built from the protocol
core upward. The upstream repository was empty when work started.

## Current crates

- `rustgram-crypto`: AES-256-IGE, AES-256-CTR, SHA-1/SHA-256 helpers, Telegram
  RSA key, `pq` factorization, and 2048-bit Diffie–Hellman.
- `rustgram-tl`: checked TL primitive encoder/decoder for integers, byte strings,
  booleans, and vectors.
- `rustgram-mtproto`: MTProto 2.0 KDF2 and authenticated encrypted packet
  framing.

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

This is the protocol foundation, not yet a usable Telegram app. TL schema code
generation, the network handshake and transport, session persistence, the API
client, and the Android UI remain to be implemented.
