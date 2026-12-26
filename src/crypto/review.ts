import { Transaction } from '@scure/btc-signer'
import { RawOldTx } from '@scure/btc-signer/script.js'
import { base64 } from '@scure/base'
import { sha256 } from '@noble/hashes/sha2.js'
import { bytesToHex } from '@noble/hashes/utils.js'
import { describeScript, type ScriptType } from './address'
import { formatBtc } from './format'
import { serializeUnsigned, signedVsize, SIGHASH_ALL, txidOf, type UnsignedTx } from './tx'
import type { Owner, Wallet } from './wallet'

export interface ReviewedInput {
  readonly outpoint: string
  readonly address: string
  readonly amount: bigint
  readonly owner: Owner
}

export interface ReviewedOutput {
  readonly address: string
  readonly type: ScriptType
  readonly amount: bigint
  /** Set only when the address was derived from the seed. */
  readonly owner: Owner | null
}

export interface Review {
  readonly wallet: Wallet
  /** The exact bytes that were reviewed; signing uses these and nothing else. */
  readonly psbt: string
  readonly unsigned: UnsignedTx
  readonly txid: string
  readonly inputs: readonly ReviewedInput[]
  readonly outputs: readonly ReviewedOutput[]
  readonly totalIn: bigint
  readonly totalExternal: bigint
  readonly totalOwn: bigint
  readonly fee: bigint
  readonly feeRate: number // sat/vB, slightly underestimated
  /** Earliest block or time for confirming, or null. */
  readonly notBefore: string | null
  /** Unusual but possibly intended. Each needs its own confirmation. */
  readonly cautions: readonly string[]
}

// Refused outright.
const MAX_PSBT_CHARS = 8_000_000
const MAX_MONEY = 21_000_000n * 100_000_000n
const MAX_FEE = 1_000_000n // 0.01 BTC
const MAX_FEE_RATE = 1000 // sat/vB
// Needs confirmation.
const HIGH_FEE_RATE = 100 // sat/vB
const HIGH_FEE_PERCENT = 2n // of the amount leaving the wallet
const HIGH_FEE = 50_000n // sat
const DUST = 546n
/** Default gap limit of common wallets when restoring from a seed. */
const GAP_LIMIT = 20

const LOCKTIME_IS_TIME = 500_000_000
const SEQUENCE_FINAL = 0xffffffff
const SEQUENCE_NO_RELATIVE_LOCK = 0x80000000
const HARDENED = 0x80000000

/** Parsing options shared by review and signing. */
export const STRICT_PSBT = {
  strictPrevoutValidation: true,
  allowUnknownInputs: false,
  allowUnknownOutputs: false,
  allowLegacyWitnessUtxo: false,
  disableScriptCheck: false,
  // Opaque fields could carry data out of the offline machine, so drop them.
  unknown: 'strip',
  proprietary: 'strip',
} as const

const ALLOWED_INPUT_FIELDS = new Set([
  'txid', 'index', 'sequence', 'nonWitnessUtxo', 'witnessUtxo', 'sighashType', 'bip32Derivation',
])

type Bip32Derivation = ReturnType<Transaction['getInput']>['bip32Derivation']

/** PSBTs do not name their network, but standard paths include the coin type. */
function assertMainnetPaths(derivations: Bip32Derivation, where: string): void {
  for (const [, { path }] of derivations ?? []) {
    const [purpose, coin] = path
    const isStandard =
      purpose !== undefined && [44, 49, 84, 86].includes(purpose - HARDENED) && path.length >= 3
    if (isStandard && coin !== HARDENED) {
      throw new Error(`${where} is not for Bitcoin mainnet (coin type is not 0')`)
    }
  }
}

function libraryAddress(tx: Transaction, index: number): string | undefined {
  try {
    return tx.getOutputAddress(index)
  } catch {
    return undefined // a script the library does not consider spendable
  }
}

function estimatedHeight(now: number): number {
  const REF_HEIGHT = 840_000 // mined 2024-04-20
  const REF_TIME = 1_713_571_767
  return REF_HEIGHT + Math.floor((now / 1000 - REF_TIME) / 600)
}

/** The lock time in words, or null when it has no effect. */
function describeLockTime(tx: UnsignedTx): string | null {
  const active = tx.inputs.some((i) => i.sequence !== SEQUENCE_FINAL)
  if (tx.lockTime === 0 || !active) return null
  return tx.lockTime >= LOCKTIME_IS_TIME
    ? new Date(tx.lockTime * 1000).toISOString()
    : `block ${tx.lockTime}`
}

function lockTimeCaution(tx: UnsignedTx, now: number): string | null {
  const when = describeLockTime(tx)
  if (!when) return null
  const DAY = 86_400
  const suffix = '. It cannot confirm before that. (Also shown if this computer\'s clock is wrong.)'
  if (tx.lockTime >= LOCKTIME_IS_TIME) {
    return tx.lockTime > now / 1000 + DAY
      ? `Transaction is locked until ${when}${suffix}`
      : null
  }
  // Wallets normally set the current height; allow for a drifting estimate.
  return tx.lockTime > estimatedHeight(now) + 10_000
    ? `Transaction is locked until ${when}, far in the future${suffix}`
    : null
}

/**
 * Checks a PSBT against the wallet. Throws unless every input is a P2WPKH coin
 * of this wallet with a proven amount and every output is an ordinary address.
 * Nothing in the PSBT is trusted to say what belongs to the wallet.
 */
export function reviewPsbt(psbtText: string, wallet: Wallet, now = Date.now()): Review {
  if (wallet.account.script !== 'p2wpkh') {
    throw new Error('Signing is supported only for native SegWit (bc1q...) wallets')
  }
  if (psbtText.length > MAX_PSBT_CHARS) throw new Error('PSBT is too large')
  const psbt = psbtText.replace(/\s+/g, '')
  if (!psbt.startsWith('cHNidP')) throw new Error('This is not a base64 PSBT')

  const tx = Transaction.fromPSBT(base64.decode(psbt), STRICT_PSBT)
  if (tx.opts.PSBTVersion !== 0) {
    throw new Error('Only PSBT version 0 is supported. In Bitcoin Core, set psbt_version to 0.')
  }
  if (tx.version !== 1 && tx.version !== 2) {
    throw new Error(`Unsupported transaction version ${tx.version}`)
  }
  if (tx.inputsLength === 0) throw new Error('Transaction has no inputs')
  if (tx.outputsLength === 0) throw new Error('Transaction has no outputs')

  const inputs: ReviewedInput[] = []
  const unsignedInputs: UnsignedTx['inputs'][number][] = []
  for (let i = 0; i < tx.inputsLength; i++) {
    const name = `Input ${i + 1}`
    const input = tx.getInput(i)

    for (const [field, value] of Object.entries(input)) {
      if (value !== undefined && !ALLOWED_INPUT_FIELDS.has(field)) {
        throw new Error(`${name} has an unexpected field: ${field}`)
      }
    }
    if (input.sighashType !== undefined && input.sighashType !== SIGHASH_ALL) {
      throw new Error(`${name} asks for signature type ${input.sighashType}; only ALL is allowed`)
    }
    if (!input.txid || input.index === undefined || input.sequence === undefined) {
      throw new Error(`${name} is incomplete`)
    }

    // The amount is only proven by the full previous transaction, whose hash is
    // the txid being spent. witnessUtxo alone is just a claim (BIP143 fee attack).
    const previous = input.nonWitnessUtxo
    if (!previous) {
      throw new Error(
        `${name} lacks its full previous transaction, so its amount cannot be verified. ` +
          'Export the PSBT as a file or text; QR exports often leave this out.',
      )
    }
    const txid = bytesToHex(input.txid)
    const previousTxid = bytesToHex(sha256(sha256(RawOldTx.encode(previous))).reverse())
    if (previousTxid !== txid) {
      throw new Error(`${name}: the previous transaction does not match the coin being spent`)
    }
    const coin = previous.outputs[input.index]
    if (!coin) throw new Error(`${name}: no such output in the previous transaction`)
    const script = bytesToHex(coin.script)
    if (
      input.witnessUtxo &&
      (input.witnessUtxo.amount !== coin.amount || bytesToHex(input.witnessUtxo.script) !== script)
    ) {
      throw new Error(`${name}: conflicting data about the coin being spent`)
    }
    if (coin.amount <= 0n || coin.amount > MAX_MONEY) throw new Error(`${name}: invalid amount`)

    const owner = wallet.findOwner(coin.script)
    if (!owner) {
      const address = describeScript(coin.script)?.address ?? 'unknown script'
      throw new Error(
        `${name} (${address}) does not belong to this wallet. ` +
          'Check the seed, passphrase and derivation path.',
      )
    }
    assertMainnetPaths(input.bip32Derivation, name)

    const outpoint = `${txid}:${input.index}`
    if (inputs.some((other) => other.outpoint === outpoint)) {
      throw new Error(`${name} spends the same coin as another input`)
    }
    const { address } = wallet.address(owner.chain, owner.index)
    inputs.push({ outpoint, address, amount: coin.amount, owner })
    unsignedInputs.push({ txid, vout: input.index, sequence: input.sequence })
  }

  const cautions: string[] = []
  const outputs: ReviewedOutput[] = []
  const unsignedOutputs: UnsignedTx['outputs'][number][] = []
  for (let i = 0; i < tx.outputsLength; i++) {
    const name = `Output ${i + 1}`
    const output = tx.getOutput(i)
    if (!output.script || output.amount === undefined) throw new Error(`${name} is incomplete`)
    if (output.amount <= 0n || output.amount > MAX_MONEY) throw new Error(`${name}: invalid amount`)

    // Two independent decoders must agree on the address.
    const known = describeScript(output.script)
    if (!known) throw new Error(`${name} does not pay to an ordinary address`)
    if (libraryAddress(tx, i) !== known.address) throw new Error(`${name}: address is not valid`)

    const owner = wallet.findOwner(output.script)
    assertMainnetPaths(output.bip32Derivation, name)
    if (!owner && (output.bip32Derivation?.length || output.tapBip32Derivation?.length)) {
      cautions.push(
        `${name} (${known.address}) is marked as somebody's wallet address in the PSBT, ` +
          'but it is NOT an address of this wallet. It may be a fake change address.',
      )
    }
    if (output.amount < DUST) {
      cautions.push(`${name} is only ${output.amount} sat, which the network may refuse to relay.`)
    }
    outputs.push({ ...known, amount: output.amount, owner })
    unsignedOutputs.push({ script: bytesToHex(output.script), amount: output.amount })
  }

  const unsigned: UnsignedTx = {
    version: tx.version,
    lockTime: tx.lockTime,
    inputs: unsignedInputs,
    outputs: unsignedOutputs,
  }
  if (bytesToHex(tx.unsignedTx) !== bytesToHex(serializeUnsigned(unsigned))) {
    throw new Error('Internal check failed: transaction was not understood correctly')
  }

  const sum = (items: readonly { amount: bigint }[]) => items.reduce((s, o) => s + o.amount, 0n)
  const totalIn = sum(inputs)
  const totalOwn = sum(outputs.filter((o) => o.owner))
  const totalExternal = sum(outputs.filter((o) => !o.owner))
  const fee = totalIn - totalOwn - totalExternal
  const feeRate = Number(fee) / signedVsize(unsigned)

  if (fee < 0n) throw new Error('Outputs are worth more than the inputs')
  if (fee > MAX_FEE) {
    throw new Error(`Fee of ${formatBtc(fee)} is over the limit of ${formatBtc(MAX_FEE)}`)
  }
  if (feeRate > MAX_FEE_RATE) {
    throw new Error(`Fee rate of ${feeRate.toFixed(0)} sat/vB is over the limit of ${MAX_FEE_RATE}`)
  }
  if (feeRate > HIGH_FEE_RATE) {
    cautions.push(`The fee rate is high: ${feeRate.toFixed(0)} sat/vB.`)
  }
  const sent = totalExternal || totalOwn
  if (fee * 100n > sent * HIGH_FEE_PERCENT) {
    const percent = Number((fee * 1000n) / sent) / 10
    cautions.push(`The fee is ${percent}% of the amount being sent.`)
  }
  if (fee > HIGH_FEE) cautions.push(`The fee is large: ${formatBtc(fee)}.`)
  if (feeRate < 1) {
    cautions.push(`The fee rate is only ${feeRate.toFixed(2)} sat/vB; this may not confirm.`)
  }
  const externalCount = outputs.filter((o) => !o.owner).length
  if (externalCount > 1) {
    cautions.push(`This pays ${externalCount} different outputs outside your wallet.`)
  }
  const own = outputs.flatMap((o) => o.owner ?? [])
  if (own.length > 1) {
    cautions.push(`${own.length} outputs return to your wallet, which costs more in fees than one.`)
  }
  const highestSpent = Math.max(...inputs.map((i) => i.owner.index))
  for (const { index, path } of own) {
    if (index > highestSpent + GAP_LIMIT) {
      cautions.push(
        `Address ${path} is yours, but its number is much higher than those being spent. ` +
          'A wallet restored from the seed may not find it by itself.',
      )
    }
  }
  const locked = lockTimeCaution(unsigned, now)
  if (locked) cautions.push(locked)
  if (
    unsigned.version >= 2 &&
    unsigned.inputs.some((i) => i.sequence < SEQUENCE_NO_RELATIVE_LOCK && i.sequence & 0xffff)
  ) {
    cautions.push('An input has a relative time lock, so the transaction may not confirm yet.')
  }

  return Object.freeze({
    wallet, psbt, unsigned, txid: txidOf(unsigned), inputs, outputs,
    totalIn, totalExternal, totalOwn, fee, feeRate, notBefore: describeLockTime(unsigned), cautions,
  })
}
