import { Transaction } from '@scure/btc-signer'
import { base64, bech32 } from '@scure/base'
import { HDKey } from '@scure/bip32'
import { DERIVATION_PATHS, type DerivationType } from './bip84'
import { pubkeyToP2WPKH } from './address'

export interface PsbtInput {
  index: number
  address: string | null
  amount: bigint
  canSign: boolean
  keyIndex: number | null
  chain: 0 | 1 | null
}

export interface PsbtOutput {
  address: string | null
  amount: bigint
  isKnown: boolean
  chain: 0 | 1 | null  // 0 = receiving, 1 = change
  keyIndex: number | null
}

export interface ParsedPsbt {
  inputs: PsbtInput[]
  outputs: PsbtOutput[]
  fee: bigint
  signableCount: number
}

export interface SigningResult {
  signedPsbtBase64: string
  inputsSigned: number[]
  totalInputs: number
}

const ADDRESS_SCAN_LIMIT = 100

interface AddressInfo {
  index: number
  chain: 0 | 1
  key: HDKey
}

function buildAddressMap(
  seed: Uint8Array,
  derivation: DerivationType
): Map<string, AddressInfo> {
  const master = HDKey.fromMasterSeed(seed)
  const basePath = DERIVATION_PATHS[derivation].base
  const map = new Map<string, AddressInfo>()

  // Scan both chains (0 = receiving, 1 = change)
  for (const chain of [0, 1] as const) {
    for (let i = 0; i < ADDRESS_SCAN_LIMIT; i++) {
      const path = `${basePath}/${chain}/${i}`
      const child = master.derive(path)
      if (child.publicKey) {
        const address = pubkeyToP2WPKH(child.publicKey)
        map.set(address, { index: i, chain, key: child })
      }
    }
  }

  return map
}

function scriptToAddress(script: Uint8Array): string | null {
  // P2WPKH: OP_0 <20-byte-hash>
  if (script.length === 22 && script[0] === 0x00 && script[1] === 0x14) {
    const hash = script.slice(2)
    const words = bech32.toWords(hash)
    return bech32.encode('bc', [0, ...words])
  }
  return null
}

export function parsePsbt(
  psbtBase64: string,
  seed: Uint8Array,
  derivation: DerivationType
): ParsedPsbt {
  const psbtBytes = base64.decode(psbtBase64)
  const tx = Transaction.fromPSBT(psbtBytes)
  const addressMap = buildAddressMap(seed, derivation)

  const inputs: PsbtInput[] = []
  for (let i = 0; i < tx.inputsLength; i++) {
    const input = tx.getInput(i)
    let address: string | null = null
    let amount = 0n

    if (input.witnessUtxo) {
      amount = input.witnessUtxo.amount
      address = scriptToAddress(input.witnessUtxo.script)
    }

    const match = address ? addressMap.get(address) : null
    inputs.push({
      index: i,
      address,
      amount,
      canSign: match !== null,
      keyIndex: match?.index ?? null,
      chain: match?.chain ?? null,
    })
  }

  const outputs: PsbtOutput[] = []
  for (let i = 0; i < tx.outputsLength; i++) {
    const output = tx.getOutput(i)
    const address = tx.getOutputAddress(i) ?? null
    const match = address ? addressMap.get(address) : null

    outputs.push({
      address,
      amount: output.amount ?? 0n,
      isKnown: match !== null,
      chain: match?.chain ?? null,
      keyIndex: match?.index ?? null,
    })
  }

  return {
    inputs,
    outputs,
    fee: tx.fee,
    signableCount: inputs.filter((i) => i.canSign).length,
  }
}

export function signPsbt(
  psbtBase64: string,
  seed: Uint8Array,
  derivation: DerivationType
): SigningResult {
  const psbtBytes = base64.decode(psbtBase64)
  const tx = Transaction.fromPSBT(psbtBytes)
  const addressMap = buildAddressMap(seed, derivation)

  const inputsSigned: number[] = []

  for (let i = 0; i < tx.inputsLength; i++) {
    const input = tx.getInput(i)

    if (input.witnessUtxo) {
      const address = scriptToAddress(input.witnessUtxo.script)
      if (address) {
        const match = addressMap.get(address)
        if (match && match.key.privateKey) {
          try {
            // Use raw private key to avoid fingerprint mismatch with PSBT's bip32Derivation
            tx.signIdx(match.key.privateKey, i)
            inputsSigned.push(i)
          } catch (e) {
            console.warn(`Failed to sign input ${i}:`, e)
          }
        }
      }
    }
  }

  // Don't finalize - return PSBT with partial signatures
  // so the receiving wallet can verify and finalize

  console.log(`Signed ${inputsSigned.length} of ${tx.inputsLength} inputs:`, inputsSigned)

  // Wipe private keys from memory
  for (const { key } of addressMap.values()) {
    key.wipePrivateData()
  }

  const signedPsbtBytes = tx.toPSBT()
  const signedPsbtBase64 = base64.encode(signedPsbtBytes)

  return {
    signedPsbtBase64,
    inputsSigned,
    totalInputs: tx.inputsLength,
  }
}

export function formatBtc(satoshis: bigint): string {
  const btc = Number(satoshis) / 100_000_000
  return btc.toFixed(8).replace(/\.?0+$/, '') + ' BTC'
}
