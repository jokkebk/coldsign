import { expect, test } from 'bun:test'
import { base64 } from '@scure/base'
import { Transaction } from '@scure/btc-signer'
import { reviewPsbt } from '../src/crypto/review'
import { signReviewed } from '../src/crypto/signing'
import { wallet } from './helpers'
import core from './vectors/core-regtest.json'
import electrum from './vectors/electrum-psbt.json'

// PSBTs made by Bitcoin Core 32.1 and Electrum 4.9.0. finalTx is what those
// programs made of ColdSign's signatures; Core mined its ones on regtest.
// Recorded by scripts/regtest-e2e.ts and scripts/electrum-check.ts.
for (const { name, psbt, txid, fee, finalTx } of [...core, ...electrum]) {
  test(name, () => {
    const review = reviewPsbt(psbt, wallet)
    expect(review.txid).toBe(txid)
    expect(review.fee).toBe(BigInt(fee))
    expect(review.outputs.filter((o) => !o.owner)).toHaveLength(1)
    const signed = signReviewed(review)
    for (const result of [signed.psbt, signed.compactPsbt]) {
      const tx = Transaction.fromPSBT(base64.decode(result))
      tx.finalize()
      expect(tx.hex).toBe(finalTx)
    }
  })
}
