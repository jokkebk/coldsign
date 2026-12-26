import { describe, expect, test } from 'bun:test'
import { hex } from '@scure/base'
import { entropyToMnemonic, mnemonicToEntropy } from '@scure/bip39'
import { wordlist } from '@scure/bip39/wordlists/english.js'
import { deriveSeed, identifySeed, splitWords } from '../src/crypto/seed'
import { detectElectrumSeedType, normalizeElectrumText } from '../src/crypto/electrum'
import { ABANDON, LEGAL } from './helpers'
import vectors from './vectors/bip39-english.json'

const identify = (text: string, choice: 'auto' | 'bip39' | 'electrum' = 'auto') =>
  identifySeed(splitWords(text), choice)

describe('BIP39 official vectors', () => {
  for (const [entropy, mnemonic, seed] of vectors as [string, string, string, string][]) {
    test(`${mnemonic.split(' ').length} words, ${entropy.slice(0, 8)}...`, () => {
      expect(hex.encode(mnemonicToEntropy(mnemonic, wordlist))).toBe(entropy)
      expect(identify(mnemonic, 'bip39')).toBe('bip39')
      expect(hex.encode(deriveSeed(splitWords(mnemonic), 'bip39', 'TREZOR'))).toBe(seed)
    })
  }
})

describe('seed identification', () => {
  test('accepts every BIP39 length', () => {
    for (const [bytes, words] of [[16, 12], [20, 15], [24, 18], [28, 21], [32, 24]] as const) {
      const mnemonic = entropyToMnemonic(new Uint8Array(bytes).fill(7), wordlist)
      expect(splitWords(mnemonic)).toHaveLength(words)
      expect(identify(mnemonic, 'bip39')).toBe('bip39')
    }
  })

  test('ignores case and extra whitespace', () => {
    expect(identify(`  ${ABANDON.toUpperCase().replaceAll(' ', '\n\t ')} `)).toBe('bip39')
  })

  test('rejects a wrong checksum, swapped words and wrong lengths', () => {
    expect(() => identify(ABANDON.replace('about', 'abandon'))).toThrow('Not a valid')
    expect(() => identify(ABANDON.replace('about', 'abandon'), 'bip39')).toThrow('checksum')
    expect(() => identify(LEGAL.replace('legal winner', 'winner legal'))).toThrow('Not a valid')
    expect(() => identify('')).toThrow('got 0')
    expect(() => identify(ABANDON.split(' ').slice(1).join(' '))).toThrow('got 11')
    expect(() => identify(`${ABANDON} ${ABANDON} ${ABANDON}`)).toThrow('got 36')
    expect(() => identify(`${ABANDON} abandon`, 'bip39')).toThrow('BIP39 needs')
  })

  test('reports unknown words by position without repeating them', () => {
    const text = ABANDON.replace('about', 'sekret')
    expect(() => identify(text)).toThrow('word number 12')
    expect(() => identify(text)).not.toThrow('sekret')
  })

  test('Electrum seed types', () => {
    const segwit = 'wild father tree among universe such mobile favorite target dynamic credit identify'
    const standard =
      'cram swing cover prefer miss modify ritual silly deliver chunk behind inform able'
    expect(identify(segwit)).toBe('electrum-segwit')
    expect(identify(standard)).toBe('electrum-standard')
    expect(() => identify(segwit, 'bip39')).toThrow('checksum')
    expect(() => identify(ABANDON, 'electrum')).toThrow('version check')
    expect(() =>
      identify('science dawn member doll dutch real can brick knife deny drive list'),
    ).toThrow('2FA')
  })

  test('Electrum passphrases that Electrum would read differently are refused', () => {
    for (const text of ['I \u2764\ufe0f BTC', '1\ufe0f\u20e3', '\u0e01\u0e34', '\u0915\u093f', '\u7ed9 \u6211', 'a\u0001b', 'a\u034fb']) {
      expect(() => normalizeElectrumText(text)).toThrow('seed extension')
    }
    expect(normalizeElectrumText(' \u00c1RA\u00d1A \t Dif\u00edcil ')).toBe('arana dificil')
    expect(normalizeElectrumText('\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440')).toBe('\u043f\u0440\u0438\u0432\u0435\u0442 \u043c\u0438\u0440')
    expect(normalizeElectrumText('\u7ed9\u6211\u4e00\u4e9b')).toBe('\u7ed9\u6211\u4e00\u4e9b')
  })

  test('a phrase valid in both formats is never guessed', () => {
    let both = ''
    for (let i = 0; !both; i++) {
      const entropy = new Uint8Array(16)
      new DataView(entropy.buffer).setUint32(0, i)
      const candidate = entropyToMnemonic(entropy, wordlist)
      if (detectElectrumSeedType(candidate) === 'segwit') both = candidate
    }
    expect(() => identify(both)).toThrow('valid both')
    expect(identify(both, 'bip39')).toBe('bip39')
    expect(identify(both, 'electrum')).toBe('electrum-segwit')
  })
})
