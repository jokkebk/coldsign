# ColdSign

Offline Bitcoin address viewer and transaction signer - verifies cold wallet mnemonic generates expected BTC addresses.

## Commands

```sh
bun install --frozen-lockfile  # Install dependencies
bun run dev                    # Dev server with hot reload
bun run build                  # Build dist/coldsign.html and dist/SHA256SUMS
bun run test                   # Type check and all tests in parallel
bun run test:browser           # Drive the built page in headless Chrome
bun run test:e2e               # Bitcoin Core regtest in Docker
```

## Rules

- Only published test vectors in tests and examples, never a real seed.
- Dependencies are pinned to exact versions. A new one needs a strong reason.
- Fail closed: anything unexpected in a PSBT is an error, not a warning.
- No `innerHTML`, network, storage or console use in `src/`; `test/page.test.ts` checks the bundle.
- Keep `docs/security.md` true when behaviour changes.

## Architecture

Single HTML file built by `build.ts` with Bun's bundler. The build sets a CSP with the hashes of the one script and one style.

- `src/crypto/seed.ts`, `electrum.ts` - identify and derive seeds
- `src/crypto/wallet.ts` - accounts, addresses, ownership lookup, private keys
- `src/crypto/review.ts` - every check on a PSBT; the only way to get something signable
- `src/crypto/signing.ts` - signs a review and verifies the result
- `src/crypto/tx.ts` - independent serialisation and BIP143 digest used for that check
- `src/main.ts`, `dom.ts`, `qr.ts` - user interface

Libraries: `@scure/btc-signer`, `@scure/bip32`, `@scure/bip39`, `@scure/base`, `@noble/curves`, `@noble/hashes`, `qr`.

## Derivation

- BIP39: `m/84'/0'/0'`, native SegWit (bc1q...)
- Electrum SegWit: `m/0'`, native SegWit
- Electrum standard: `m`, legacy P2PKH (1...), view only
