import { sha256 } from '@noble/hashes/sha2.js'
import { ripemd160 } from '@noble/hashes/legacy.js'
import { bech32, bech32m, createBase58check } from '@scure/base'

// Mainnet only. There is intentionally no way to switch network.
const base58check = createBase58check(sha256)
const HRP = 'bc'
const P2PKH_VERSION = 0x00
const P2SH_VERSION = 0x05

export type ScriptType = 'p2wpkh' | 'p2wsh' | 'p2tr' | 'p2pkh' | 'p2sh'

export function hash160(data: Uint8Array): Uint8Array {
  return ripemd160(sha256(data))
}

export function p2wpkhScript(pubkey: Uint8Array): Uint8Array {
  return Uint8Array.of(0x00, 0x14, ...hash160(pubkey))
}

export function p2pkhScript(pubkey: Uint8Array): Uint8Array {
  return Uint8Array.of(0x76, 0xa9, 0x14, ...hash160(pubkey), 0x88, 0xac)
}

/** Recognises the standard single-destination scripts; anything else is null. */
export function describeScript(s: Uint8Array): { type: ScriptType; address: string } | null {
  const segwit = (type: ScriptType, version: 0 | 1) => ({
    type,
    address: (version === 0 ? bech32 : bech32m).encode(HRP, [
      version,
      ...bech32.toWords(s.slice(2)),
    ]),
  })
  const legacy = (type: ScriptType, version: number, hash: Uint8Array) => ({
    type,
    address: base58check.encode(Uint8Array.of(version, ...hash)),
  })

  if (s.length === 22 && s[0] === 0x00 && s[1] === 0x14) return segwit('p2wpkh', 0)
  if (s.length === 34 && s[0] === 0x00 && s[1] === 0x20) return segwit('p2wsh', 0)
  if (s.length === 34 && s[0] === 0x51 && s[1] === 0x20) return segwit('p2tr', 1)
  if (
    s.length === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 &&
    s[23] === 0x88 && s[24] === 0xac
  ) {
    return legacy('p2pkh', P2PKH_VERSION, s.slice(3, 23))
  }
  if (s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87) {
    return legacy('p2sh', P2SH_VERSION, s.slice(2, 22))
  }
  return null
}
