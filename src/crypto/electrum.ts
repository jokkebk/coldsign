import { hmac } from '@noble/hashes/hmac.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js'

export type ElectrumSeedType =
  | 'standard'      // 01 - Legacy P2PKH
  | 'segwit'        // 100 - Native SegWit
  | 'standard-2fa'  // 101
  | 'segwit-2fa'    // 102

// Accents that Electrum removes (Unicode combining class above 0). JavaScript
// has no access to that property, so only these well-known ones are handled.
const REMOVED_MARKS = /[\u0300-\u034e\u0350-\u036f\u3099\u309a]/g
// Electrum joins CJK words, and splits on control characters differently.
const DIFFERS_FROM_ELECTRUM = /\p{M}|\p{Cc}|\ufeff|[\u1100-\u{10ffff}] [\u1100-\u{10ffff}]/u

/**
 * Electrum's normalize_text(). Text that might be treated differently there is
 * refused, because the result would silently be another wallet.
 */
export function normalizeElectrumText(text: string): string {
  const normalized = text
    .replace(/[\t\r\n]/g, ' ')
    .normalize('NFKD')
    .toLowerCase()
    .replace(REMOVED_MARKS, '')
    .replace(/^ +| +$/g, '')
    .replace(/ +/g, ' ')
  if (DIFFERS_FROM_ELECTRUM.test(normalized)) {
    throw new Error('This seed extension has characters that ColdSign cannot process like Electrum')
  }
  return normalized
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
