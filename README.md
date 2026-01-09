# Cold Sign

Offline Bitcoin address viewer for verifying cold wallet mnemonics generate the expected BTC addresses.

## Features

- **Single HTML file** - Copy to air-gapped device, no internet needed
- **BIP39 + Electrum** - Auto-detects seed format
- **Native SegWit** - BIP84 derivation for bc1... addresses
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
