import { describe, expect, test } from 'bun:test'
import { base64, hex } from '@scure/base'
import { Transaction } from '@scure/btc-signer'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { hash160 } from '../src/crypto/address'
import { reviewPsbt, type Review } from '../src/crypto/review'
import { signReviewed, verifySigned } from '../src/crypto/signing'
import { p2wpkhDigest, serializeUnsigned, type UnsignedTx } from '../src/crypto/tx'
import { ABANDON, makePsbt, ownScript, scriptOf, STRANGER, wallet } from './helpers'
import { Wallet } from '../src/crypto/wallet'

test('BIP143 official P2WPKH vector', () => {
  const tx: UnsignedTx = {
    version: 1,
    lockTime: 17,
    inputs: [
      { txid: hex.encode(hex.decode('fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f').reverse()), vout: 0, sequence: 0xffffffee },
      { txid: hex.encode(hex.decode('ef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a').reverse()), vout: 1, sequence: 0xffffffff },
    ],
    outputs: [
      { script: '76a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac', amount: 112340000n },
      { script: '76a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac', amount: 223450000n },
    ],
  }
  expect(hex.encode(serializeUnsigned(tx))).toBe(
    '0100000002fff7f7881a8099afa6940d42d1e7f6362bec38171ea3edf433541db4e4ad969f0000000000eeffffffef51e1b804cc89d182d279655c3aa89e815b1b309fe287d9b2b55d57b90ec68a0100000000ffffffff02202cb206000000001976a9148280b37df378db99f66f85c95a783a76ac7a6d5988ac9093510d000000001976a9143bde42dbee7e4dbe6a21b2d50ce2f0167faa815988ac11000000',
  )
  const pubkey = hex.decode('025476c2e83188368da1ff3e292e7acafcdb3566bb0ad253f62fc70f07aeee6357')
  expect(hex.encode(p2wpkhDigest(tx, 1, hash160(pubkey), 600000000n))).toBe(
    'c37af31116d1b27caf68aae9e3ac82f1477929014d5b917657d0eb49478cb670',
  )
})

const threeCoins = () => makePsbt({
  coins: [
    { script: ownScript(0, 0), amount: 1_000_000n },
    { script: ownScript(1, 42), amount: 2_000_000n },
    { script: ownScript(0, 0), amount: 3_000_000n },
  ],
  payments: [
    { script: scriptOf(STRANGER), amount: 5_000_000n },
    { script: ownScript(1, 43), amount: 998_000n },
  ],
})

describe('signing', () => {
  const review = reviewPsbt(threeCoins(), wallet)
  const signed = signReviewed(review)

  test('signs every input and changes nothing else', () => {
    for (const psbt of [signed.psbt, signed.compactPsbt]) {
      const tx = Transaction.fromPSBT(base64.decode(psbt))
      expect(hex.encode(tx.unsignedTx)).toBe(hex.encode(serializeUnsigned(review.unsigned)))
      tx.finalize()
      expect(tx.isFinal).toBe(true)
      expect(tx.id).toBe(review.txid)
      expect(tx.vsize).toBeLessThanOrEqual(Math.ceil(Number(review.fee) / review.feeRate))
    }
    expect(signed.compactPsbt.length).toBeLessThan(signed.psbt.length)
  })

  test('is deterministic', () => {
    expect(signReviewed(review)).toEqual(signed)
  })

  test('carries no unknown fields out of the offline machine', () => {
    const tx = Transaction.fromPSBT(base64.decode(threeCoins()), { unknown: 'ignore' })
    const marker = hex.decode('c0ffee00c0ffee00')
    tx.updateInput(0, { unknown: [[{ type: 0xf0, key: marker }, marker]] } as never)
    const psbt = base64.encode(tx.toPSBT(0))
    expect(hex.encode(base64.decode(psbt))).toContain('c0ffee00')
    expect(hex.encode(base64.decode(signReviewed(reviewPsbt(psbt, wallet)).psbt)))
      .not.toContain('c0ffee00')
  })

  test('drops output data that ColdSign does not use', () => {
    const script = hex.decode('c0ffee00c0ffee00')
    const psbt = makePsbt({
      payments: [{ script: scriptOf(STRANGER), amount: 999_000n, output: { redeemScript: script } }],
    })
    expect(hex.encode(base64.decode(psbt))).toContain('c0ffee00')
    expect(hex.encode(base64.decode(signReviewed(reviewPsbt(psbt, wallet)).psbt)))
      .not.toContain('c0ffee00')
  })

  test('fails completely when the reviewed data does not match the PSBT', () => {
    const { unsigned } = review
    const tampered: Review[] = [
      { ...review, psbt: threeCoins() },
      { ...review, unsigned: { ...unsigned, lockTime: 1 } },
      { ...review, unsigned: { ...unsigned, outputs: unsigned.outputs.slice(0, 1) } },
      { ...review, inputs: review.inputs.map((i) => ({ ...i, amount: i.amount - 1n })) },
      { ...review, inputs: review.inputs.map((i) => ({ ...i, owner: { chain: 0, index: 9, path: 'x' } })) },
    ]
    for (const r of tampered) expect(() => signReviewed(r)).toThrow()
  })

  test('a wiped wallet cannot sign', () => {
    const w = Wallet.open(ABANDON)
    const r = reviewPsbt(threeCoins(), w)
    w.wipe()
    expect(() => signReviewed(r)).toThrow('cleared')
  })

  test('verification catches missing, foreign and altered signatures', () => {
    expect(() => verifySigned(review.psbt, review)).toThrow('bad signature on input 1')
    const replaceSignature = (change: (key: Uint8Array, sig: Uint8Array) => [Uint8Array, Uint8Array]) => {
      const tx = Transaction.fromPSBT(base64.decode(signed.psbt))
      const [key, sig] = tx.getInput(1).partialSig![0]!
      tx.updateInput(1, { partialSig: undefined }, true)
      tx.updateInput(1, { partialSig: [change(key, sig)] }, true)
      return base64.encode(tx.toPSBT(0))
    }
    const digest = p2wpkhDigest(review.unsigned, 1, new Uint8Array(20), 1n)
    const strangerKey = new Uint8Array(32).fill(5)
    const strangerSig = secp256k1.sign(digest, strangerKey, { prehash: false, format: 'der' })
    const other = Transaction.fromPSBT(base64.decode(signed.psbt)).getInput(0).partialSig![0]!
    for (const forged of [
      replaceSignature((key) => [key, Uint8Array.of(...strangerSig, 1)]),
      replaceSignature(() => [secp256k1.getPublicKey(strangerKey), Uint8Array.of(...strangerSig, 1)]),
      replaceSignature(() => [other[0], other[1]]),
    ]) {
      expect(() => verifySigned(forged, review)).toThrow('bad signature on input 2')
    }
    expect(() => verifySigned(replaceSignature((k, s) => [k, s]), review)).not.toThrow()
  })
})

// Any single corrupted byte must be refused, or be shown truthfully in the review.
test('corrupting any byte never signs something other than what is shown', () => {
  const original = base64.decode(makePsbt())
  let refused = 0
  let signedCount = 0
  for (let i = 0; i < original.length; i++) {
    for (const flip of [0x01, 0x80]) {
      const bytes = original.slice()
      bytes[i]! ^= flip
      let review: Review
      try {
        review = reviewPsbt(base64.encode(bytes), wallet)
      } catch {
        refused++
        continue
      }
      const tx = Transaction.fromPSBT(base64.decode(signReviewed(review).psbt))
      tx.finalize()
      expect(tx.id).toBe(review.txid)
      review.outputs.forEach((o, n) => {
        expect(tx.getOutputAddress(n)).toBe(o.address)
        expect(tx.getOutput(n).amount).toBe(o.amount)
      })
      expect(tx.fee).toBe(review.fee)
      signedCount++
    }
  }
  expect(refused).toBeGreaterThan(original.length)
  expect(signedCount).toBeGreaterThan(0)
})
