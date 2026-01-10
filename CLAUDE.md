# ColdSign

Offline Bitcoin address viewer and transaction signer - verifies cold wallet mnemonic generates expected BTC addresses.

## Commands

```sh
bun install      # Install dependencies
bun run dev      # Dev server with hot reload
bun run build    # Build dist/coldsign.html
bun run test.ts  # Run BIP39 test vectors
```

## Architecture

Single HTML file output via Vite + vite-plugin-singlefile. Zero runtime dependencies.

**Crypto libraries** (all audited, zero-dep):
- `@scure/bip39` - Mnemonic handling
- `@scure/bip32` - HD key derivation
- `@scure/base` - bech32 encoding
- `@noble/hashes` - SHA256, RIPEMD160

## Seed Support

- **BIP39**: Standard 12-word mnemonic with checksum validation
- **Electrum native**: Auto-detected via HMAC version prefix

## Derivation

BIP84 path `m/84'/0'/0'/0/x` for native SegWit (bc1...) addresses.
