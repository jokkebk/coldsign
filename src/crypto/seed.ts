import * as bip39 from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { detectElectrumSeedType, electrumMnemonicToSeed } from './electrum'

export type SeedChoice = 'auto' | 'bip39' | 'electrum'
export type SeedKind = 'bip39' | 'electrum-segwit' | 'electrum-standard'

const BIP39_WORD_COUNTS = [12, 15, 18, 21, 24]
const MIN_WORDS = 12
const MAX_WORDS = 25
const KNOWN_WORDS = new Set(wordlist)

export function splitWords(text: string): string[] {
  return text.trim().toLowerCase().split(/\s+/).filter(Boolean)
}

/**
 * Decides what kind of seed this is, or throws. Never guesses: a phrase that is
 * valid in both formats gives two different wallets, so the user must choose.
 * Error messages name word positions, never the words.
 */
export function identifySeed(words: string[], choice: SeedChoice): SeedKind {
  if (words.length < MIN_WORDS || words.length > MAX_WORDS) {
    throw new Error(`Expected 12 to 24 words, got ${words.length}`)
  }
  const unknown = words.flatMap((w, i) => (KNOWN_WORDS.has(w) ? [] : [i + 1]))
  if (unknown.length > 0) {
    throw new Error(
      `Not in the English word list: word number ${unknown.join(', ')}. ` +
        'Other languages and pre-2.0 Electrum seeds are not supported.',
    )
  }

  const mnemonic = words.join(' ')
  const isBip39 =
    BIP39_WORD_COUNTS.includes(words.length) && bip39.validateMnemonic(mnemonic, wordlist)
  const electrumType = detectElectrumSeedType(mnemonic)

  if (choice === 'auto' && isBip39 && electrumType) {
    throw new Error(
      'This phrase is valid both as BIP39 and as an Electrum seed. ' +
        'Select the format of the wallet that created it.',
    )
  }
  if (choice !== 'electrum' && isBip39) return 'bip39'
  if (choice === 'bip39') {
    throw new Error(
      BIP39_WORD_COUNTS.includes(words.length)
        ? 'Invalid BIP39 mnemonic: checksum failed'
        : `BIP39 needs 12, 15, 18, 21 or 24 words, got ${words.length}`,
    )
  }
  if (electrumType === 'segwit') return 'electrum-segwit'
  if (electrumType === 'standard') return 'electrum-standard'
  if (electrumType) throw new Error('Electrum two-factor (2FA) seeds are not supported')
  throw new Error(
    choice === 'electrum'
      ? 'Not a valid Electrum seed: version check failed'
      : 'Not a valid BIP39 or Electrum seed: check the words and their order',
  )
}

/** The caller owns the returned bytes and must wipe them. */
export function deriveSeed(words: string[], kind: SeedKind, passphrase: string): Uint8Array {
  const mnemonic = words.join(' ')
  return kind === 'bip39'
    ? bip39.mnemonicToSeedSync(mnemonic, passphrase)
    : electrumMnemonicToSeed(mnemonic, passphrase)
}
