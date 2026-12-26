import { Transaction } from '@scure/btc-signer'
import { secp256k1 } from '@noble/curves/secp256k1.js'
import { base64 } from '@scure/base'
import { bytesToHex } from '@noble/hashes/utils.js'
import { hash160, p2wpkhScript } from './address'
import { STRICT_PSBT, type Review } from './review'
import { p2wpkhDigest, serializeUnsigned, SIGHASH_ALL } from './tx'

export interface SignedPsbt {
  /** Full PSBT with one partial signature per input, not finalized. */
  readonly psbt: string
  /** The same without previous transactions, small enough for more QR codes. */
  readonly compactPsbt: string
}

/**
 * Signs exactly the reviewed transaction: all inputs or none. The result is
 * parsed again and every signature is checked against the reviewed amounts and
 * outputs before anything is returned.
 */
export function signReviewed(review: Review): SignedPsbt {
  const tx = cleanCopy(Transaction.fromPSBT(base64.decode(review.psbt), STRICT_PSBT))
  assertSameTransaction(tx, review)

  review.inputs.forEach((input, i) => {
    // A raw key, because PSBT fingerprints from watch-only wallets often differ.
    review.wallet.withPrivateKey(input.owner, (key) => tx.signIdx(key, i, [SIGHASH_ALL]))
  })

  const psbt = base64.encode(tx.toPSBT(0))
  verifySigned(psbt, review)

  for (let i = 0; i < tx.inputsLength; i++) {
    tx.updateInput(i, { nonWitnessUtxo: undefined }, true)
  }
  const compactPsbt = base64.encode(tx.toPSBT(0))
  verifySigned(compactPsbt, review)

  return { psbt, compactPsbt }
}

/** Only what a wallet needs to finish the transaction; no other PSBT data passes. */
function cleanCopy(source: Transaction): Transaction {
  const { version, lockTime } = source
  const tx = new Transaction({ ...STRICT_PSBT, version, lockTime })
  for (let i = 0; i < source.inputsLength; i++) {
    const { txid, index, sequence, nonWitnessUtxo, bip32Derivation } = source.getInput(i)
    const witnessUtxo = nonWitnessUtxo!.outputs[index!]!
    tx.addInput({ txid, index, sequence, nonWitnessUtxo, witnessUtxo, bip32Derivation })
  }
  for (let i = 0; i < source.outputsLength; i++) {
    const { script, amount, bip32Derivation } = source.getOutput(i)
    tx.addOutput({ script, amount, bip32Derivation })
  }
  return tx
}

function assertSameTransaction(tx: Transaction, review: Review): void {
  if (bytesToHex(tx.unsignedTx) !== bytesToHex(serializeUnsigned(review.unsigned))) {
    throw new Error('Internal check failed: this is not the transaction that was reviewed')
  }
}

export function verifySigned(psbt: string, review: Review): void {
  const tx = Transaction.fromPSBT(base64.decode(psbt), STRICT_PSBT)
  assertSameTransaction(tx, review)

  review.inputs.forEach((input, i) => {
    const signatures = tx.getInput(i).partialSig ?? []
    const [pubkey, signature] = signatures[0] ?? []
    const ok =
      signatures.length === 1 &&
      pubkey !== undefined &&
      signature !== undefined &&
      signature.at(-1) === SIGHASH_ALL &&
      review.wallet.findOwner(p2wpkhScript(pubkey))?.path === input.owner.path &&
      secp256k1.verify(
        signature.slice(0, -1),
        p2wpkhDigest(review.unsigned, i, hash160(pubkey), input.amount),
        pubkey,
        { prehash: false, format: 'der', lowS: true },
      )
    if (!ok) throw new Error(`Internal check failed: bad signature on input ${i + 1}`)
  })
}
