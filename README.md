# ColdSign

Offline Bitcoin address viewer and transaction signer for verifying that cold wallet mnemonics generate the expected addresses and signing PSBTs air-gapped.

## Features

- **Single HTML file** - Copy to air-gapped device, no internet needed
- **BIP39 + Electrum** - Auto-detects seed format (BIP39, Electrum native)
- **Multiple derivation paths** - BIP84 (m/84'/0'/0'), Electrum SegWit (m/0'/0), Electrum Legacy (m/0)
- **PSBT signing** - Sign partially signed Bitcoin transactions offline
- **QR codes** - Generate QR codes for addresses, zpub, and signed PSBTs
- **zpub export** - Display and export account extended public key to initialize read-only wallets (e.g., Electrum) for creating transactions
- **Audited crypto** - Uses @scure/@noble libraries (Cure53 audited)

## Usage

Download the latest `coldsign.html` from [GitHub Releases](https://github.com/jokkebk/coldsign/releases), copy to your offline device, and open in a browser.

### Building from source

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
