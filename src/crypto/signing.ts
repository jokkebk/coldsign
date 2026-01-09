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
}

export interface PsbtOutput {
  address: string | null
  amount: bigint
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

function buildAddressMap(
  seed: Uint8Array,
  derivation: DerivationType
): Map<string, { index: number; key: HDKey }> {
  const master = HDKey.fromMasterSeed(seed)
  const basePath = DERIVATION_PATHS[derivation].base
  const map = new Map<string, { index: number; key: HDKey }>()

  for (let i = 0; i < ADDRESS_SCAN_LIMIT; i++) {
    const path = `${basePath}/${i}`
    const child = master.derive(path)
    if (child.publicKey) {
      const address = pubkeyToP2WPKH(child.publicKey)
      map.set(address, { index: i, key: child })
    }
  }

  return map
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

    // Get address from witnessUtxo (for SegWit)
    if (input.witnessUtxo) {
      amount = input.witnessUtxo.amount
      // Try to derive address from script
      const script = input.witnessUtxo.script
      if (script.length === 22 && script[0] === 0x00 && script[1] === 0x14) {
        // P2WPKH: OP_0 <20-byte-hash>
        const hash = script.slice(2)
        // Reconstruct bc1q address from hash
                const words = bech32.toWords(hash)
        address = bech32.encode('bc', [0, ...words])
      }
    }

    const match = address ? addressMap.get(address) : null
    inputs.push({
      index: i,
      address,
      amount,
      canSign: match !== null,
      keyIndex: match?.index ?? null,
    })
  }

  const outputs: PsbtOutput[] = []
  for (let i = 0; i < tx.outputsLength; i++) {
    const output = tx.getOutput(i)
    outputs.push({
      address: tx.getOutputAddress(i) ?? null,
      amount: output.amount ?? 0n,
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

    // Get address from witnessUtxo
    if (input.witnessUtxo) {
      const script = input.witnessUtxo.script
      if (script.length === 22 && script[0] === 0x00 && script[1] === 0x14) {
        const hash = script.slice(2)
                const words = bech32.toWords(hash)
        const address = bech32.encode('bc', [0, ...words])

        const match = addressMap.get(address)
        if (match && match.key.privateKey) {
          try {
            tx.signIdx(match.key, i)
            inputsSigned.push(i)
          } catch (e) {
            console.warn(`Failed to sign input ${i}:`, e)
          }
        }
      }
    }
  }

  // Finalize signed inputs
  for (const idx of inputsSigned) {
    try {
      tx.finalizeIdx(idx)
    } catch (e) {
      // May fail if not all required signatures present
      console.warn(`Failed to finalize input ${idx}:`, e)
    }
  }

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
