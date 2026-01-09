import { hmac } from '@noble/hashes/hmac.js'
import { sha512 } from '@noble/hashes/sha2.js'
import { pbkdf2 } from '@noble/hashes/pbkdf2.js'
import { bytesToHex } from '@noble/hashes/utils.js'

const ELECTRUM_SEED_PREFIX = 'Seed version'

export type ElectrumSeedType =
  | 'standard'      // 01 - Legacy P2PKH
  | 'segwit'        // 100 - Native SegWit
  | 'standard-2fa'  // 101
  | 'segwit-2fa'    // 102
  | null            // Not an Electrum seed

export function detectElectrumSeedType(mnemonic: string): ElectrumSeedType {
  const normalized = mnemonic.trim().toLowerCase().split(/\s+/).join(' ')
  const encoder = new TextEncoder()
  const hash = hmac(sha512, encoder.encode(ELECTRUM_SEED_PREFIX), encoder.encode(normalized))
  const hex = bytesToHex(hash)

  if (hex.startsWith('01')) return 'standard'
  if (hex.startsWith('100')) return 'segwit'
  if (hex.startsWith('101')) return 'standard-2fa'
  if (hex.startsWith('102')) return 'segwit-2fa'

  return null
}

export function electrumMnemonicToSeed(mnemonic: string, passphrase: string = ''): Uint8Array {
  const normalized = mnemonic.trim().toLowerCase().split(/\s+/).join(' ')
  const password = new TextEncoder().encode(normalized)
  const salt = new TextEncoder().encode('electrum' + passphrase)

  return pbkdf2(sha512, password, salt, { c: 2048, dkLen: 64 })
}

export function isElectrumSeed(mnemonic: string): boolean {
  return detectElectrumSeedType(mnemonic) !== null
}
