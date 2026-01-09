import { sha256 } from '@noble/hashes/sha2.js'
import { ripemd160 } from '@noble/hashes/legacy.js'
import { bech32 } from '@scure/base'

export function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data))
}

export function pubkeyToP2WPKH(pubkey: Uint8Array): string {
  const hash = hash160(pubkey)
  const words = bech32.toWords(hash)
  return bech32.encode('bc', [0, ...words])
}
