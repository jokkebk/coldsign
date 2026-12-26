# Security

What ColdSign protects against, what has been checked, and what remains your
risk. Written in December 2026 for the version on the `hardening` branch.

> **Do not use releases v0.1.0 or v0.1.1 for signing.** They label every
> recognised output address "(yours)", including a stranger's, and sign any fee
> without a warning. See [What was wrong before](#what-was-wrong-before).

## Threat model

ColdSign runs in a browser on a computer that is never online again after it
has seen the seed. An online computer runs a watch-only wallet, creates a PSBT
and broadcasts the result. **The online computer is assumed to be hostile.**

| Threat | Answer | What is left |
| --- | --- | --- |
| Tampered PSBT: other destination, fake change, hidden fee | Everything shown is recomputed. Only addresses derived from the seed count as yours. Anything unusual is refused or needs its own confirmation. | You must compare the destination with a source the online computer cannot change. |
| Understated input amounts (segwit v0 fee attack) | The full previous transaction is required for every input, and its hash must be the txid being spent. | - |
| Compromised dependency or build | Few exact-pinned packages, frozen lockfile, reproducible build, pinned CI actions. | A malicious version that was already published when it was pinned. Bun itself is trusted. |
| Seed leaking from the page | No network code. The policy blocks connections, images, forms, other scripts and HTML from text. Seed entry is blocked while online. | A hostile browser, extension or operating system. See below. |
| User error | Checksums, no guessing of the seed type, passphrase and path shown, fee limits. | A mistyped passphrase looks like a valid, different wallet. |
| Wrong network or derivation | Mainnet only. Testnet paths are refused. The path follows the seed type, and unusual pairs show a warning. | PSBTs carry no network name, so one with no path information cannot be recognised as testnet. |

## What is checked before signing

ColdSign signs all inputs or none. It **refuses** unless:

- the PSBT is version 0, with transaction version 1 or 2
- every input is a native SegWit coin whose address was derived from the seed
  (the first 500 receiving or 500 change addresses)
- every input includes its full previous transaction, the hash matches, and any
  other data about the coin agrees with it
- the signature type is ALL, and there are no signatures, scripts or taproot
  data already attached
- no coin is spent twice
- every output is an ordinary address (`bc1q`, `bc1p`, `1...`, `3...`) on which
  two separate decoders agree
- the fee is not negative, at most 0.01 BTC and at most 1000 sat/vB

It **asks for a separate confirmation** of each:

- external address and amount, shown in full
- fee over 100 sat/vB, under 1 sat/vB, over 50 000 sat, or over 2% of the amount sent
- output marked in the PSBT as a wallet address although it is not yours
- more than one external output, more than one output back to you, or an output
  under 546 sat
- change to an address number far above those being spent, which a restored wallet
  might not find by itself
- lock time more than about ten weeks ahead (one day if given as a time), or a
  relative lock time; any lock time in force is always shown

The signer uses the exact text that was reviewed. Editing the PSBT, seed or
passphrase withdraws the review at once. After signing, the result is parsed
again, and each signature is verified against the reviewed amounts and outputs
with a second implementation of the signature digest. The signed PSBT is built
afresh from the fields it needs, so no other data passes through.

## Seeds

- BIP39 with 12, 15, 18, 21 or 24 English words, and Electrum 2.0+ SegWit and
  standard seeds. Passphrases (Electrum: "seed extension") work for both.
  Electrum extensions with characters that Electrum might read differently, such as
  some emoji, are refused.
- Not supported: other languages, pre-2.0 Electrum seeds, Electrum 2FA, taproot,
  nested SegWit, multisig, accounts other than the first, signing from `1...`
  addresses.
- A phrase valid as both BIP39 and Electrum is not guessed; you must choose.
- The seed and master key are wiped after deriving the two chain keys that are
  kept. The page clears itself on "Clear everything", on reload or closing,
  after 10 idle minutes, and when the computer goes online.

JavaScript cannot reliably erase memory. The words are in the text field and in
immutable strings until the browser frees them, and may reach swap or a crash
dump. **Treat the computer as holding the seed until it is powered off**, and
prefer one without a disk, such as a live USB system.

## What has been verified

`bun run test` runs in about two seconds without a network:

- official vectors for BIP39, BIP32, BIP84, BIP143 and BIP174
- fingerprints, public keys and addresses for 18 wallets against embit,
  bip_utils and Electrum 4.9.0
- PSBTs made by Bitcoin Core 32.1 and Electrum 4.9.0
- negative tests for each rule above, truncation at every byte, and corruption of
  every byte: each is either refused or signed exactly as displayed
- the built page: policy hashes, no network, storage, logging or `eval` code

Slower checks, run by hand:

- `bun run test:e2e` (Docker): Bitcoin Core imports the public key, creates four
  kinds of transactions, and accepts and mines what ColdSign signed on regtest.
- `bun run test:electrum` (Docker): Electrum creates a PSBT, then verifies and
  finalizes the signed one.
- `bun run test:browser` (Chrome): the built file over `file://`, from seed entry
  to signature. Attempts to send data from inside the page do not reach a test
  server.

The same source gave the same SHA-256 on macOS (arm64) and Linux (arm64 and x64).

## Remaining risks

- **No professional has audited ColdSign.** This review was done by an AI
  assistant, with tests against independent software.
- The libraries have been audited, but in older versions: Cure53 reviewed
  `@scure/btc-signer` 0.3.0 in 2023. Version 2.5.0, used here, has only had later
  self-audits by its author. `micro-packed` and `qr` state no audit.
- A page policy cannot stop a hostile browser, extension or operating system. It
  also cannot stop a page from navigating to another address. Being offline is
  the real protection, not the policy.
- `navigator.onLine` can be wrong in both directions. Check the network yourself.
- A malicious build could leak the seed through the signatures themselves, even
  offline. Building it yourself and comparing hashes is the defence.
- JavaScript cryptography is not strictly constant-time. This matters only if
  somebody can measure the offline computer closely.
- ColdSign cannot know whether a coin is already spent, or what a reasonable fee
  is today. It keeps no history, so it cannot warn about paying somebody twice. If
  a payment seems lost, find out why before signing another.
- If the online computer is hostile, the exchange's deposit address you see on it
  may be false. No signer can detect that.

## Verifying the file

Best: build it yourself and compare with the release.

```bash
bun install --frozen-lockfile --ignore-scripts
bun run test
bun run build
```

The build needs the Bun version named in `package.json`. The hash it prints must
be the one in the release's `SHA256SUMS`. Releases made by the current workflow
also carry a GitHub attestation of the commit and workflow that built them:

```bash
gh attestation verify coldsign.html --repo jokkebk/coldsign
```

Write the hash down on paper. After copying the file to the offline computer,
compute it there and compare it with the paper, not with a file on the same USB
stick. On Linux or Tails:

```bash
sha256sum coldsign.html
```

On macOS:

```bash
shasum -a 256 coldsign.html
```

## First real use

1. Build and verify the file as above. Copy it to a computer that will not go
   online again with the seed in memory, ideally a live USB system such as Tails
   with networking disabled, in a browser without extensions.
2. Enter the seed offline. Check that the first receiving address is one that you
   have really used. If not, stop: the passphrase, seed format or path is wrong.
3. Transfer the public key (zpub) to a watch-only wallet in Electrum or Sparrow
   online. Check that addresses and balance match your own records.
4. Create a **small** payment, for example 20 EUR worth, to the exchange. Read the
   deposit address from a second device, such as the exchange's phone app.
   Export the PSBT as a file or text, not as a QR code.
5. Review it in ColdSign. Compare the whole address with the second device, then
   the amount, the fee and the change. Sign.
6. Load the signed PSBT in Electrum or Sparrow. The transaction ID, addresses,
   amounts and fee must be the same as in ColdSign. Ideally check it with both.
7. Broadcast, and wait until the exchange has credited it.
8. Only then sign the real amount, repeating every check with a newly confirmed
   deposit address. Consider several smaller payments.
9. Power off the offline computer.

Anything unexpected at any step is a reason to stop. An unsigned transaction
costs nothing.

## What was wrong before

Found in v0.1.1 and fixed:

- **Critical:** every output with a recognisable address was shown as "(yours)" in
  green, and the notice about external payments never appeared.
- **Critical:** no fee check. A payment of 0.00001 BTC from a 1 BTC coin was
  signed, giving 0.99999 BTC to miners, with the fee shown only as a number.
- **High:** input amounts were taken from unproven PSBT data, so the shown fee
  could be false.
- **High:** addresses were shortened to 18 characters, which lookalike addresses
  can match in part.
- **High:** after pasting a new PSBT, the button signed it for 0.3 seconds while the
  old one was still displayed. An old signature also stayed visible under an
  invalid PSBT.
- **Medium:** inputs that could not be signed were skipped silently, and foreign
  inputs were marked "can sign".
- **Medium:** Electrum seeds used the BIP84 path by default, and "Electrum Legacy"
  showed `bc1` addresses that Electrum never uses. Coins sent to such addresses
  are reachable with the "ColdSign 0.1" option.
- **Medium:** phrases valid as both BIP39 and Electrum were silently read as BIP39.
- **Medium:** the policy allowed inline scripts, and pages were built from HTML
  strings.
- **Medium:** version ranges in dependencies, an unfrozen install and unpinned
  actions in the release job, which had write access.
