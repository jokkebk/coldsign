import { HDKey } from '@scure/bip32'
import { createBase58check } from '@scure/base'
import { bytesToHex } from '@noble/hashes/utils.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { describeScript, p2pkhScript, p2wpkhScript } from './address'
import { deriveSeed, identifySeed, splitWords, type SeedChoice, type SeedKind } from './seed'

const base58check = createBase58check(sha256)
const ZPUB_VERSION = [0x04, 0xb2, 0x47, 0x46]

/** Addresses 0..SCAN_LIMIT-1 of both chains count as "ours"; nothing else does. */
export const SCAN_LIMIT = 500

export type Chain = 0 | 1 // 0 = receiving, 1 = change

export type AccountType = 'bip84' | 'electrum-segwit' | 'electrum-legacy' | 'coldsign-0.1-legacy'

interface Account {
  base: string
  script: 'p2wpkh' | 'p2pkh'
  description: string
  usedBy: SeedKind | null
}

export const ACCOUNTS: Record<AccountType, Account> = {
  'bip84': {
    base: "m/84'/0'/0'",
    script: 'p2wpkh',
    description: 'BIP84 native SegWit',
    usedBy: 'bip39',
  },
  'electrum-segwit': {
    base: "m/0'",
    script: 'p2wpkh',
    description: 'Electrum SegWit',
    usedBy: 'electrum-segwit',
  },
  'electrum-legacy': {
    base: 'm',
    script: 'p2pkh',
    description: 'Electrum Legacy',
    usedBy: 'electrum-standard',
  },
  // ColdSign 0.1 showed bc1 addresses for "Electrum Legacy". No wallet does that,
  // but coins sent to such an address must stay reachable.
  'coldsign-0.1-legacy': {
    base: 'm',
    script: 'p2wpkh',
    description: 'ColdSign 0.1 "Electrum Legacy" bc1 addresses',
    usedBy: null,
  },
}

export interface DerivedAddress {
  index: number
  path: string
  address: string
}

export interface Owner {
  chain: Chain
  index: number
  path: string
}

export interface OpenOptions {
  passphrase?: string
  seed?: SeedChoice
  account?: AccountType | 'auto'
}

/**
 * Holds only the two chain-level private nodes. The mnemonic, the seed and the
 * master key are not kept.
 */
export class Wallet {
  readonly seedKind: SeedKind
  readonly accountType: AccountType
  readonly account: Account
  /** Set when this seed format and path are not used together by known wallets. */
  readonly nonStandard: boolean
  /** xpub for legacy accounts, zpub for native SegWit ones. */
  readonly extendedPublicKey: string
  readonly masterFingerprint: string
  readonly #chains: [HDKey, HDKey]
  #owned: Map<string, Owner> | null = null
  #wiped = false

  static open(mnemonic: string, options: OpenOptions = {}): Wallet {
    const words = splitWords(mnemonic)
    const kind = identifySeed(words, options.seed ?? 'auto')
    const seed = deriveSeed(words, kind, options.passphrase ?? '')
    try {
      return new Wallet(seed, kind, options.account ?? 'auto')
    } finally {
      seed.fill(0)
    }
  }

  private constructor(seed: Uint8Array, kind: SeedKind, choice: AccountType | 'auto') {
    const types = Object.keys(ACCOUNTS) as AccountType[]
    this.seedKind = kind
    this.accountType = choice === 'auto' ? types.find((t) => ACCOUNTS[t].usedBy === kind)! : choice
    this.account = ACCOUNTS[this.accountType]
    this.nonStandard = this.account.usedBy !== kind

    const master = HDKey.fromMasterSeed(seed)
    const node = master.derive(this.account.base)
    this.masterFingerprint = master.fingerprint.toString(16).padStart(8, '0')
    this.#chains = [node.deriveChild(0), node.deriveChild(1)]

    const xpub = node.publicExtendedKey
    this.extendedPublicKey =
      this.account.script === 'p2wpkh'
        ? base58check.encode(Uint8Array.of(...ZPUB_VERSION, ...base58check.decode(xpub).slice(4)))
        : xpub
    node.wipePrivateData()
    master.wipePrivateData()
  }

  #node(chain: Chain, index: number): HDKey {
    if (this.#wiped) throw new Error('Wallet has been cleared')
    const node = this.#chains[chain].deriveChild(index)
    // On the (never seen) invalid index the library returns the next valid one.
    if (node.index !== index) throw new Error(`Invalid key at index ${index}`)
    return node
  }

  #script(chain: Chain, index: number): Uint8Array {
    const node = this.#node(chain, index)
    const pubkey = node.publicKey!
    node.wipePrivateData()
    return this.account.script === 'p2wpkh' ? p2wpkhScript(pubkey) : p2pkhScript(pubkey)
  }

  path(chain: Chain, index: number): string {
    return `${this.account.base}/${chain}/${index}`
  }

  address(chain: Chain, index: number): DerivedAddress {
    const { address } = describeScript(this.#script(chain, index))!
    return { index, path: this.path(chain, index), address }
  }

  /**
   * Looks a script up among addresses derived from the seed. PSBT derivation
   * hints play no part in this.
   */
  findOwner(script: Uint8Array): Owner | null {
    if (!this.#owned) {
      const owned = new Map<string, Owner>()
      for (const chain of [0, 1] as const) {
        for (let index = 0; index < SCAN_LIMIT; index++) {
          const owner = { chain, index, path: this.path(chain, index) }
          owned.set(bytesToHex(this.#script(chain, index)), owner)
        }
      }
      this.#owned = owned
    }
    return this.#owned.get(bytesToHex(script)) ?? null
  }

  /** The key is zeroed as soon as the callback returns. */
  withPrivateKey<T>(owner: Owner, use: (privateKey: Uint8Array) => T): T {
    const node = this.#node(owner.chain, owner.index)
    const privateKey = node.privateKey
    node.wipePrivateData()
    if (!privateKey) throw new Error('No private key')
    try {
      return use(privateKey)
    } finally {
      privateKey.fill(0)
    }
  }

  wipe(): void {
    this.#wiped = true
    this.#owned = null
    for (const chain of this.#chains) chain.wipePrivateData()
  }
}
