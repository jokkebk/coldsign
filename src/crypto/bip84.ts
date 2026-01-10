import { HDKey } from '@scure/bip32'
import { base58check } from '@scure/base'
import { sha256 } from '@noble/hashes/sha2.js'
import { pubkeyToP2WPKH } from './address'

// Create base58check codec with sha256
const bs58check = base58check(sha256)

// Version bytes for extended keys
const XPUB_VERSION = 0x0488b21e
const ZPUB_VERSION = 0x04b24746

export type DerivationType = 'bip84' | 'electrum-segwit' | 'electrum-legacy'

export interface DerivedAddress {
  index: number
  path: string
  address: string
}

// Base paths without the chain (0=receiving, 1=change) suffix
export const DERIVATION_PATHS: Record<DerivationType, { base: string; description: string }> = {
  'bip84': {
    base: "m/84'/0'/0'",
    description: "BIP84"
  },
  'electrum-segwit': {
    base: "m/0'",
    description: "Electrum SegWit"
  },
  'electrum-legacy': {
    base: "m",
    description: "Electrum Legacy"
  }
}

export function deriveAddresses(
  seed: Uint8Array,
  derivation: DerivationType,
  chain: 0 | 1,  // 0 = receiving, 1 = change
  count: number = 10
): DerivedAddress[] {
  const master = HDKey.fromMasterSeed(seed)
  const addresses: DerivedAddress[] = []
  const basePath = DERIVATION_PATHS[derivation].base

  for (let i = 0; i < count; i++) {
    const path = `${basePath}/${chain}/${i}`
    const child = master.derive(path)

    if (!child.publicKey) {
      throw new Error(`Failed to derive public key at ${path}`)
    }

    const address = pubkeyToP2WPKH(child.publicKey)
    addresses.push({ index: i, path, address })
  }

  return addresses
}

export function getAddressPath(derivation: DerivationType, chain: 0 | 1): string {
  return `${DERIVATION_PATHS[derivation].base}/${chain}`
}

export function deriveZpub(seed: Uint8Array, derivation: DerivationType): string {
  const master = HDKey.fromMasterSeed(seed)
  const basePath = DERIVATION_PATHS[derivation].base
  const accountKey = master.derive(basePath)

  // Get the xpub and decode it
  const xpub = accountKey.publicExtendedKey
  if (!xpub) {
    throw new Error('Failed to derive extended public key')
  }

  // Decode xpub, replace version bytes with zpub version, re-encode
  const decoded = bs58check.decode(xpub)
  const zpubBytes = new Uint8Array(decoded.length)
  zpubBytes.set(decoded)

  // Replace version bytes (first 4 bytes)
  zpubBytes[0] = (ZPUB_VERSION >> 24) & 0xff
  zpubBytes[1] = (ZPUB_VERSION >> 16) & 0xff
  zpubBytes[2] = (ZPUB_VERSION >> 8) & 0xff
  zpubBytes[3] = ZPUB_VERSION & 0xff

  return bs58check.encode(zpubBytes)
}
