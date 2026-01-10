# ColdSign

Offline Bitcoin address viewer and transaction signer for verifying cold wallet mnemonics generate the expected BTC addresses.

## Features

- **Single HTML file** - Copy to air-gapped device, no internet needed
- **BIP39 + Electrum** - Auto-detects seed format (BIP39, Electrum native)
- **Multiple derivation paths** - BIP84 (m/84'/0'/0'), Electrum SegWit (m/0'/0), Electrum Legacy (m/0)
- **PSBT signing** - Sign partially signed Bitcoin transactions offline
- **QR codes** - Generate QR codes for addresses, zpub, and signed PSBTs
- **zpub export** - Display and export account extended public key
- **Audited crypto** - Uses @scure/@noble libraries (Cure53 audited)

## Usage

```bash
bun install
bun run build
```

Copy `dist/coldsign.html` to your offline device and open in a browser.

## Development

```bash
bun run dev      # Dev server at localhost:5173
bun run test.ts  # Verify with BIP39 test vectors
```

## Security

- No external network requests
- No localStorage/cookies
- Mnemonic cleared on page unload
- CSP headers prevent external loading

**Never enter your real seed phrase on an internet-connected device.**
