import { HDKey } from '@scure/bip32'
import { pubkeyToP2WPKH } from './address'

export interface DerivedAddress {
  index: number
  path: string
  address: string
}

export function deriveAddressesBIP84(
  seed: Uint8Array,
  count: number = 10
): DerivedAddress[] {
  const master = HDKey.fromMasterSeed(seed)
  const addresses: DerivedAddress[] = []

  for (let i = 0; i < count; i++) {
    const path = `m/84'/0'/0'/0/${i}`
    const child = master.derive(path)

    if (!child.publicKey) {
      throw new Error(`Failed to derive public key at ${path}`)
    }

    const address = pubkeyToP2WPKH(child.publicKey)
    addresses.push({ index: i, path, address })
  }

  return addresses
}

export function deriveAddressesElectrum(
  seed: Uint8Array,
  count: number = 10
): DerivedAddress[] {
  const master = HDKey.fromMasterSeed(seed)
  const addresses: DerivedAddress[] = []

  for (let i = 0; i < count; i++) {
    const path = `m/0'/0/${i}`
    const child = master.derive(path)

    if (!child.publicKey) {
      throw new Error(`Failed to derive public key at ${path}`)
    }

    const address = pubkeyToP2WPKH(child.publicKey)
    addresses.push({ index: i, path, address })
  }

  return addresses
}
