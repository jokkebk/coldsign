import { hmac } from '@noble/hashes/hmac.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'

export type ElectrumSeedType =
  | 'standard'      // 01 - Legacy P2PKH
  | 'segwit'        // 100 - Native SegWit
  | 'standard-2fa'  // 101
  | 'segwit-2fa'    // 102

/** Electrum's normalize_text(), without its CJK whitespace rule. */
export function normalizeElectrumText(text: string): string {
  return text
    .normalize('NFKD')
    .toLowerCase()
    .replace(/\p{M}/gu, '')
    .trim()
    .split(/\s+/)
    .join(' ')
}

export function detectElectrumSeedType(mnemonic: string): ElectrumSeedType | null {
  const hash = hmac(
    sha512,
    utf8ToBytes('Seed version'),
    utf8ToBytes(normalizeElectrumText(mnemonic)),
  )
  const hex = bytesToHex(hash)

  if (hex.startsWith('01')) return 'standard'
  if (hex.startsWith('100')) return 'segwit'
  if (hex.startsWith('101')) return 'standard-2fa'
  if (hex.startsWith('102')) return 'segwit-2fa'
  return null
}

export function electrumMnemonicToSeed(mnemonic: string, passphrase = ''): Uint8Array {
  return pbkdf2(
    sha512,
    utf8ToBytes(normalizeElectrumText(mnemonic)),
    utf8ToBytes('electrum' + normalizeElectrumText(passphrase)),
    { c: 2048, dkLen: 64 },
  )
}
