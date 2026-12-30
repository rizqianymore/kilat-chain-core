# kilat-chain-core

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://github.com/rizqianymore/kilat-blockchains/blob/main/LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2021-orange.svg)](https://www.rust-lang.org/)

Shared core protocol library for **Kilat Blockchain**, used by both `kilat-node` and `kilat-wallet-cli`.

## Modules

- `crypto` — Ed25519 keypairs, signing/verification, `klt0` hex addresses, SHA-256 helpers, constant-time compare (`ct_eq`)
- `bech32m` — Pure-Rust BIP-350 Bech32m encoder/decoder for checksummed `klt1...` addresses
- `pq` — Hybrid post-quantum cryptography (`Dilithium3 / ML-DSA-65` equivalent)
- `tx` — Canonical JSON transaction serialization, signing, and dual Ed25519 + PQ verification
- `block` — Block headers, **RFC 6962** domain-separated Merkle tree (mitigates **CVE-2012-2459**), integrity & signature checks
- `consensus` — Round-robin Proof-of-Authority (`PoAConsensus`)
- `state` — Account model, atomic `apply_tx`, BTC-style halving (`50 KLT`, cap `21M KLT`), dirty-set tracking, and deterministic `compute_state_root()`
- `pow` — SHA-256 Proof-of-Work helper (`mine_pow`, `verify_pow`)
- `error` — Typed `ChainError` enum

## Testing

```bash
cargo test
```

## Related Repositories

- [kilat-blockchains](https://github.com/rizqianymore/kilat-blockchains) — Monorepo
- [kilat-node](https://github.com/rizqianymore/kilat-node) — Node daemon & block explorer
- [kilat-wallet-cli](https://github.com/rizqianymore/kilat-wallet-cli) — Cross-platform CLI wallet
- [kilat-web](https://github.com/rizqianymore/kilat-web) — Landing page

Licensed under **Apache-2.0**. Made in Indonesia.
