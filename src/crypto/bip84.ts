import { HDKey } from '@scure/bip32'
import { pubkeyToP2WPKH } from './address'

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
