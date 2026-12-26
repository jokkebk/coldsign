// A second, minimal implementation of transaction serialisation and the BIP143
// digest. It exists so that what the user reviewed can be checked against what
// @scure/btc-signer actually signed, without asking the library itself.
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex, concatBytes, hexToBytes } from '@noble/hashes/utils.js'

export interface TxIn {
  readonly txid: string // display order (big endian) hex
  readonly vout: number
  readonly sequence: number
}

export interface TxOut {
  readonly script: string // hex
  readonly amount: bigint
}

export interface UnsignedTx {
  readonly version: number
  readonly lockTime: number
  readonly inputs: readonly TxIn[]
  readonly outputs: readonly TxOut[]
}

export const SIGHASH_ALL = 1

const sha256d = (...parts: Uint8Array[]) => sha256(sha256(concatBytes(...parts)))

function uint(value: number | bigint, bytes: 1 | 2 | 4 | 8): Uint8Array {
  let rest = BigInt(value)
  const out = new Uint8Array(bytes)
  for (let i = 0; i < bytes; i++, rest >>= 8n) out[i] = Number(rest & 0xffn)
  if (rest !== 0n) throw new Error('Integer out of range')
  return out
}

function varInt(n: number): Uint8Array {
  if (n < 0xfd) return uint(n, 1)
  if (n <= 0xffff) return concatBytes(uint(0xfd, 1), uint(n, 2))
  return concatBytes(uint(0xfe, 1), uint(n, 4))
}

const outpoint = (i: TxIn) => concatBytes(hexToBytes(i.txid).reverse(), uint(i.vout, 4))

function output(o: TxOut): Uint8Array {
  const script = hexToBytes(o.script)
  return concatBytes(uint(o.amount, 8), varInt(script.length), script)
}

export function serializeUnsigned(tx: UnsignedTx): Uint8Array {
  return concatBytes(
    uint(tx.version, 4),
    varInt(tx.inputs.length),
    ...tx.inputs.flatMap((i) => [outpoint(i), uint(0, 1), uint(i.sequence, 4)]),
    varInt(tx.outputs.length),
    ...tx.outputs.map(output),
    uint(tx.lockTime, 4),
  )
}

/** For native SegWit inputs the txid does not change when signatures are added. */
export function txidOf(tx: UnsignedTx): string {
  return bytesToHex(sha256d(serializeUnsigned(tx)).reverse())
}

/** BIP143 digest of a P2WPKH input, always SIGHASH_ALL. */
export function p2wpkhDigest(
  tx: UnsignedTx,
  index: number,
  pubkeyHash: Uint8Array,
  amount: bigint,
): Uint8Array {
  const input = tx.inputs[index]
  if (!input) throw new Error('No such input')
  return sha256d(
    uint(tx.version, 4),
    sha256d(...tx.inputs.map(outpoint)),
    sha256d(...tx.inputs.map((i) => uint(i.sequence, 4))),
    outpoint(input),
    Uint8Array.of(0x19, 0x76, 0xa9, 0x14, ...pubkeyHash, 0x88, 0xac),
    uint(amount, 8),
    uint(input.sequence, 4),
    sha256d(...tx.outputs.map(output)),
    uint(tx.lockTime, 4),
    uint(SIGHASH_ALL, 4),
  )
}

/** Upper bound for the signed size, with 72-byte signatures. */
export function signedVsize(tx: UnsignedTx): number {
  const witness = 2 + tx.inputs.length * (1 + 1 + 72 + 1 + 33)
  return Math.ceil((serializeUnsigned(tx).length * 4 + witness) / 4)
}
