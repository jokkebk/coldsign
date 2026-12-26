import { describe, expect, test } from 'bun:test'
import { base64, hex } from '@scure/base'
import { Transaction } from '@scure/btc-signer'
import { reviewPsbt } from '../src/crypto/review'
import { formatBtc } from '../src/crypto/format'
import { SCAN_LIMIT, Wallet } from '../src/crypto/wallet'
import {
  ABANDON, makePsbt, otherWallet, ownScript, previousTx, scriptOf, STRANGER, wallet,
} from './helpers'
import bip174 from './vectors/bip174.json'

const NOW = Date.parse('2026-12-26T12:00:00Z')
const review = (psbt: string, w = wallet) => reviewPsbt(psbt, w, NOW)
const refuses = (psbt: string, message: string | RegExp, w = wallet) =>
  expect(() => review(psbt, w)).toThrow(message)

const pay = (amount: bigint, script = scriptOf(STRANGER)) => ({ script, amount })
const change = (amount: bigint, index = 0) => ({ script: ownScript(1, index), amount })
const derivation = (path: number[]) => ({
  bip32Derivation: [[hex.decode('02' + '79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798'), { fingerprint: 1, path }]],
})
const H = 0x80000000

describe('an ordinary payment', () => {
  const r = review(makePsbt())

  test('shows where the money goes, with nothing to be cautious about', () => {
    expect(r.outputs.map(({ address, amount, owner }) => [address, amount, owner?.path])).toEqual([
      [STRANGER, 400_000n, undefined],
      [wallet.address(1, 0).address, 599_000n, "m/84'/0'/0'/1/0"],
    ])
    expect(r.inputs[0]).toMatchObject({ amount: 1_000_000n, owner: { path: "m/84'/0'/0'/0/0" } })
    expect(r).toMatchObject({
      totalIn: 1_000_000n, totalExternal: 400_000n, totalOwn: 599_000n, fee: 1_000n, cautions: [],
    })
    expect(r.feeRate).toBeCloseTo(1000 / 141, 0)
  })

  test('accepts line breaks in the base64', () => {
    expect(review(makePsbt().replace(/(.{64})/g, '$1\r\n')).fee).toBe(1_000n)
  })
})

describe('refuses inputs', () => {
  test('without the full previous transaction (fee attack)', () => {
    refuses(makePsbt({ coins: [{ input: { nonWitnessUtxo: undefined } }] }), 'cannot be verified')
  })

  test('where witnessUtxo understates the amount', () => {
    // Built from bytes: the library will not create such a PSBT.
    const bytes = base64.decode(makePsbt())
    const amount = hex.encode(new Uint8Array(new BigUint64Array([1_000_000n]).buffer))
    const all = hex.encode(bytes)
    const lie = hex.encode(new Uint8Array(new BigUint64Array([999_000n]).buffer))
    const last = all.lastIndexOf(amount) // witnessUtxo comes after nonWitnessUtxo
    refuses(
      base64.encode(hex.decode(all.slice(0, last) + lie + all.slice(last + 16))),
      /different|conflicting/,
    )
    const first = all.indexOf(amount) // the previous transaction itself
    refuses(
      base64.encode(hex.decode(all.slice(0, first) + lie + all.slice(first + 16))),
      /txid|different|conflicting|does not match/,
    )
  })

  test('with somebody else\'s previous transaction', () => {
    const other = previousTx(ownScript(0, 0), 1_000_000n)
    const good = Transaction.fromPSBT(base64.decode(makePsbt()))
    const all = hex.encode(good.toPSBT(0))
    const swapped = all.replaceAll(
      hex.encode(good.getInput(0).txid!.slice().reverse()),
      hex.encode(hex.decode(other.id).reverse()),
    )
    expect(swapped).not.toBe(all)
    refuses(base64.encode(hex.decode(swapped)), /txid|does not match/)
  })

  test('that belong to another wallet, or to none', () => {
    refuses(makePsbt(), 'does not belong to this wallet', otherWallet)
    refuses(makePsbt({ coins: [{}, { script: scriptOf(STRANGER) }] }), 'Input 2')
    refuses(makePsbt(), 'does not belong', Wallet.open(ABANDON, { passphrase: 'typo' }))
    refuses(makePsbt(), 'does not belong', Wallet.open(ABANDON, { account: 'electrum-segwit' }))
    refuses(makePsbt({ coins: [{ script: ownScript(0, SCAN_LIMIT) }] }), 'does not belong')
  })

  test('with any signature type other than ALL', () => {
    for (const sighashType of [0, 2, 3, 0x81, 0x82, 0x83]) {
      refuses(makePsbt({ coins: [{ input: { sighashType } }] }), 'only ALL is allowed')
    }
    expect(review(makePsbt({ coins: [{ input: { sighashType: 1 } }] })).fee).toBe(1_000n)
  })

  test('with scripts, signatures or taproot data attached', () => {
    refuses(
      makePsbt({ coins: [{ input: { finalScriptWitness: [Uint8Array.of(1)] } }] }),
      'unexpected field: finalScriptWitness',
    )
    refuses(
      makePsbt({ coins: [{ input: { witnessScript: Uint8Array.of(0x51) } }] }),
      /witnessScript/,
    )
  })

  test('that spend the same coin twice', () => {
    const previous = previousTx(ownScript(0, 0), 1_000_000n)
    const input = { txid: previous.id, nonWitnessUtxo: hex.encode(previous.toBytes(true, true)) }
    refuses(makePsbt({ coins: [{ input }, { input }] }), 'same coin')
    expect(review(makePsbt({ coins: [{ input }] })).fee).toBe(1_000n)
  })

  test('with testnet derivation paths', () => {
    refuses(
      makePsbt({ coins: [{ input: derivation([84 + H, 1 + H, H, 0, 0]) }] }), 'not for Bitcoin mainnet',
    )
    // Paths relative to an imported zpub, as Electrum writes them, are fine.
    expect(review(makePsbt({ coins: [{ input: derivation([0, 0]) }] })).fee).toBe(1_000n)
    expect(review(makePsbt({ coins: [{ input: derivation([84 + H, H, H, 0, 0]) }] })).fee).toBe(1_000n)
  })

  test('from legacy wallets, which are view only', () => {
    refuses(makePsbt(), 'only for native SegWit', Wallet.open(ABANDON, { account: 'electrum-legacy' }))
  })
})

describe('outputs', () => {
  test('of strangers are never shown as own, whatever the PSBT claims', () => {
    // Regression: v0.1.1 labelled every recognised address "(yours)".
    const r = review(makePsbt({
      payments: [pay(400_000n), { ...pay(599_000n), output: derivation([84 + H, H, H, 1, 0]) }],
    }))
    expect(r.outputs.map((o) => o.owner)).toEqual([null, null])
    expect(r.totalExternal).toBe(999_000n)
    expect(r.cautions.join()).toContain('fake change address')
    expect(r.cautions.join()).toContain('2 different outputs')
  })

  test('change beyond the scan limit is not trusted', () => {
    const r = review(makePsbt({ payments: [pay(400_000n), change(599_000n, SCAN_LIMIT)] }))
    expect(r.outputs[1]!.owner).toBeNull()
  })

  test('change that a restored wallet might not find needs confirmation', () => {
    const cautions = (index: number) =>
      review(makePsbt({ payments: [pay(400_000n), change(599_000n, index)] })).cautions.join()
    expect(cautions(20)).toBe('')
    expect(cautions(21)).toContain("m/84'/0'/0'/1/21 is yours, but")
    expect(cautions(SCAN_LIMIT - 1)).toContain('may not find it')
  })

  test('must be ordinary addresses', () => {
    for (const script of [
      '6a0568656c6c6f', // OP_RETURN
      '51', // anyone can spend
      '51024e73', // pay to anchor
      '21' + '02' + '11'.repeat(32) + 'ac', // bare public key
      '5120' + 'ff'.repeat(32), // taproot key not on the curve: unspendable
    ]) {
      refuses(
        makePsbt({ payments: [pay(400_000n), { script: hex.decode(script), amount: 599_000n }] }),
        'Output 2',
      )
    }
    expect(() => makePsbt({ payments: [] })).not.toThrow()
    refuses(makePsbt({ payments: [] }), 'no outputs')
  })

  test('cannot exceed inputs, be zero, or overflow', () => {
    refuses(makePsbt({ payments: [pay(1_000_001n)] }), 'more than the inputs')
    refuses(makePsbt({ payments: [pay(0n)] }), 'invalid amount')
    refuses(makePsbt({ payments: [pay(2n ** 63n - 1n), pay(2n ** 63n - 1n)] }), 'invalid amount')
  })

  test('dust needs confirmation', () => {
    expect(review(makePsbt({ payments: [pay(100n), change(998_900n)] })).cautions.join())
      .toContain('only 100 sat')
  })
})

describe('fees', () => {
  test('absurd fees are refused', () => {
    // The released version signed exactly this kind of transaction silently.
    refuses(
      makePsbt({ coins: [{ amount: 100_000_000n }], payments: [pay(1_000n)] }), 'over the limit',
    )
    refuses(makePsbt({ payments: [pay(500_000n), change(340_000n)] }), 'Fee rate')
    // Large in total although the rate alone would pass.
    refuses(
      makePsbt({ coins: Array(20).fill({}), payments: [pay(18_999_999n)] }), 'Fee of 0.01000001 BTC',
    )
  })

  test('fees hidden among own outputs need confirmation', () => {
    const toSelf = review(makePsbt({ coins: [{ amount: 20_000n }], payments: [change(9_200n)] }))
    expect(toSelf.cautions.join()).toContain('117.3% of the amount')
    const padded = review(makePsbt({
      coins: [{ amount: 70_000_000n }],
      payments: [pay(60_000_000n), ...Array.from({ length: 300 }, () => change(1_000n)), change(8_760_000n)],
    }))
    expect(padded.feeRate).toBeLessThan(100)
    expect(padded.cautions.join()).toContain('The fee is large: 0.00940000 BTC')
    expect(padded.cautions.join()).toContain('301 outputs return')
  })

  test('high and very low fees need confirmation', () => {
    const cautions = (fee: bigint, sent = 400_000n) =>
      review(makePsbt({ payments: [pay(sent), change(1_000_000n - sent - fee)] })).cautions.join()
    expect(cautions(20_000n)).toContain('fee rate is high: 142')
    expect(cautions(20_000n)).toContain('5% of the amount')
    expect(cautions(3_000n, 100_000n)).toContain('3% of the amount')
    expect(cautions(50n)).toContain('may not confirm')
    expect(cautions(2_000n)).toBe('')
  })
})

describe('timing', () => {
  test('a lock time in force is always shown', () => {
    const shown = (sequence: number) =>
      review(makePsbt({ tx: { lockTime: 980_000 }, coins: [{ input: { sequence } }] })).notBefore
    expect(shown(0xfffffffd)).toBe('block 980000')
    expect(shown(0xffffffff)).toBeNull()
  })

  const locked = (lockTime: number, sequence = 0xfffffffd, version = 2) =>
    review(makePsbt({ tx: { lockTime, version }, coins: [{ input: { sequence } }] })).cautions.join()

  test('far-future locks need confirmation, current ones do not', () => {
    expect(locked(980_000)).toBe('') // about today
    expect(locked(1_500_000)).toContain('locked until block 1500000')
    expect(locked(1_500_000, 0xffffffff)).toBe('') // lock time not in force
    expect(locked(NOW / 1000 - 3600)).toBe('')
    expect(locked(2_000_000_000)).toContain('locked until 2033')
    expect(locked(0, 100)).toContain('relative time lock')
    expect(locked(0, 100, 1)).toBe('')
  })
})

describe('malformed PSBTs', () => {
  test('wrong formats', () => {
    refuses('', 'not a base64 PSBT')
    refuses('hello', 'not a base64 PSBT')
    refuses(hex.encode(base64.decode(makePsbt())), 'not a base64 PSBT')
    refuses('cHNidP8', /.+/)
    refuses(`${makePsbt()}!`, /.+/)
    refuses('cHNidP' + 'A'.repeat(8_000_000), 'too large')
  })

  test('version 2 and unusual transaction versions', () => {
    const v0 = Transaction.fromPSBT(base64.decode(makePsbt()))
    refuses(base64.encode(v0.toPSBT(2)), 'Only PSBT version 0')
    refuses(makePsbt({ tx: { version: 3 } }), 'Unsupported transaction version')
  })

  test('trailing bytes and truncation at any point', () => {
    const bytes = base64.decode(makePsbt())
    for (const extra of [[1], [0, 0], [0, 0, 0], [1, 2, 3], [...bytes]]) {
      refuses(base64.encode(Uint8Array.of(...bytes, ...extra)), /.+/)
    }
    // The library tolerates one empty map at the end; it carries no data.
    expect(review(base64.encode(Uint8Array.of(...bytes, 0))).txid)
      .toBe(review(base64.encode(bytes)).txid)
    for (let length = 6; length < bytes.length; length++) {
      refuses(base64.encode(bytes.slice(0, length)), /.+/)
    }
  })

  // None of the official PSBTs belong to the test wallet, so all must be refused.
  for (const kind of ['invalid', 'valid', 'signerMustReject'] as const) {
    test(`BIP174 official vectors: ${kind}`, () => {
      expect(bip174[kind].length).toBeGreaterThan(3)
      for (const { psbt } of bip174[kind]) refuses(psbt, /.+/)
    })
  }
})

test('BIP174 official vectors parse as specified', () => {
  for (const { name, psbt } of bip174.invalid) {
    expect(() => Transaction.fromPSBT(base64.decode(psbt)), name).toThrow()
  }
  // Except the vector with zero inputs, all valid ones must be readable.
  const readable = bip174.valid.filter(({ psbt }) => {
    try {
      return Transaction.fromPSBT(base64.decode(psbt), {
        allowUnknownInputs: true, allowUnknownOutputs: true, unknown: 'ignore',
      })
    } catch {
      return false
    }
  })
  expect(readable.length).toBe(bip174.valid.length)
})

test('amounts are never rounded or shortened', () => {
  expect(formatBtc(1n)).toBe('0.00000001 BTC')
  expect(formatBtc(100_000_000n)).toBe('1.00000000 BTC')
  expect(formatBtc(2_099_999_997_690_001n)).toBe('20999999.97690001 BTC')
})
