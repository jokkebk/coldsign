# ColdSign

Offline Bitcoin address viewer and transaction signer for verifying that cold wallet mnemonics generate the expected addresses and signing PSBTs air-gapped.

**Read [docs/security.md](docs/security.md) before using this with real funds. Do not sign with v0.1.0 or v0.1.1.**

## Features

- **Single HTML file** - Copy to an air-gapped device, no internet needed
- **BIP39 and Electrum seeds** - 12 to 24 words, with optional passphrase
- **Native SegWit** - BIP84 (m/84'/0'/0') and Electrum SegWit (m/0'); Electrum Legacy is view only
- **Strict PSBT signing** - Full review of addresses, amounts and fee; refuses anything it cannot verify
- **QR codes** - For addresses, public key and signed PSBTs
- **Watch-only export** - Public key (zpub) for a read-only wallet, such as Electrum, that creates the transactions
- **Reproducible build** - Compare your own build with the release

## Usage

Download `coldsign.html` from [GitHub Releases](https://github.com/jokkebk/coldsign/releases) or build it, [verify it](docs/security.md#verifying-the-file), copy it to your offline device and open it in a browser. For the first time, follow [First real use](docs/security.md#first-real-use).

Export PSBTs as a file or text. QR exports often leave out the previous transactions, which ColdSign needs for checking the amounts.

### Building from source

Needs [Bun](https://bun.sh) in the version named in `package.json`.

```bash
bun install --frozen-lockfile --ignore-scripts
bun run build
```

This writes `dist/coldsign.html` and `dist/SHA256SUMS`.

## Development

```bash
bun run dev            # Dev server with hot reload
bun run test           # Type check and all tests in parallel
bun run test:browser   # Built page in headless Chrome
bun run test:e2e       # Sign and mine on regtest with Bitcoin Core (Docker)
```

**Never enter your real seed phrase on an internet-connected device.**
