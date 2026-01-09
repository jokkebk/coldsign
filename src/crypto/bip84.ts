import { HDKey } from '@scure/bip32'
import { pubkeyToP2WPKH } from './address'

export type DerivationType = 'bip84' | 'electrum-segwit' | 'electrum-legacy'

export interface DerivedAddress {
  index: number
  path: string
  address: string
}

export const DERIVATION_PATHS: Record<DerivationType, { base: string; description: string }> = {
  'bip84': {
    base: "m/84'/0'/0'/0",
    description: "BIP84 (m/84'/0'/0'/0/x)"
  },
  'electrum-segwit': {
    base: "m/0'/0",
    description: "Electrum SegWit (m/0'/0/x)"
  },
  'electrum-legacy': {
    base: "m/0",
    description: "Electrum Legacy (m/0/x)"
  }
}

export function deriveAddresses(
  seed: Uint8Array,
  derivation: DerivationType,
  count: number = 10
): DerivedAddress[] {
  const master = HDKey.fromMasterSeed(seed)
  const addresses: DerivedAddress[] = []
  const basePath = DERIVATION_PATHS[derivation].base

  for (let i = 0; i < count; i++) {
    const path = `${basePath}/${i}`
    const child = master.derive(path)

    if (!child.publicKey) {
      throw new Error(`Failed to derive public key at ${path}`)
    }

    const address = pubkeyToP2WPKH(child.publicKey)
    addresses.push({ index: i, path, address })
  }

  return addresses
}
