import { base64, hex } from '@scure/base'
import { Address, OutScript, Transaction } from '@scure/btc-signer'
import { Wallet, type Chain } from '../src/crypto/wallet'

export const ABANDON =
  'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'
export const LEGAL =
  'legal winner thank year wave sausage worth useful legal winner thank yellow'

/** BIP173 example address: valid, and nobody's in these tests. */
export const STRANGER = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'

export const wallet = Wallet.open(ABANDON)
export const otherWallet = Wallet.open(LEGAL)

export const scriptOf = (address: string) => OutScript.encode(Address().decode(address) as never)
export const ownScript = (chain: Chain, index: number) =>
  scriptOf(wallet.address(chain, index).address)

export interface Coin {
  script?: Uint8Array
  amount?: bigint
  /** Merged into the PSBT input; use undefined to drop a field. */
  input?: Record<string, unknown>
}

export interface Payment {
  script?: Uint8Array
  amount: bigint
  output?: Record<string, unknown>
}

let serial = 0

/** A previous transaction that pays `amount` to `script` in its second output. */
export function previousTx(script: Uint8Array, amount: bigint): Transaction {
  const tx = new Transaction()
  const seed = new Uint8Array(32)
  new DataView(seed.buffer).setUint32(0, ++serial)
  tx.addOutput({ script: scriptOf(STRANGER), amount: 1234n })
  tx.addOutput({ script, amount })
  tx.addInput({ txid: seed, index: 0, finalScriptWitness: [Uint8Array.of(1)] })
  return tx
}

/** Default: one 0.01 BTC coin, 0.004 to a stranger, 0.00599 change, 1000 sat fee. */
export function makePsbt({
  coins = [{}],
  payments = [
    { script: scriptOf(STRANGER), amount: 400_000n },
    { script: ownScript(1, 0), amount: 599_000n },
  ],
  tx: options = {},
}: {
  coins?: Coin[]
  payments?: Payment[]
  tx?: { version?: number; lockTime?: number }
} = {}): string {
  const tx = new Transaction({
    ...options, allowUnknownOutputs: true, disableScriptCheck: true, unknown: 'ignore',
  })
  for (const { script = scriptOf(STRANGER), amount, output = {} } of payments) {
    tx.addOutput({ script, amount, ...output })
  }
  for (const { script = ownScript(0, 0), amount = 1_000_000n, input = {} } of coins) {
    const previous = previousTx(script, amount)
    tx.addInput({
      txid: previous.id,
      index: 1,
      nonWitnessUtxo: hex.encode(previous.toBytes(true, true)),
      witnessUtxo: { script, amount },
      ...input,
    })
  }
  return base64.encode(tx.toPSBT(0))
}
