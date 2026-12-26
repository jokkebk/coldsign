import { describe, expect, test } from 'bun:test'
import { hex } from '@scure/base'
import { HDKey } from '@scure/bip32'
import { SCAN_LIMIT, Wallet, type AccountType } from '../src/crypto/wallet'
import { describeScript } from '../src/crypto/address'
import { ABANDON, otherWallet, ownScript, scriptOf, STRANGER, wallet } from './helpers'
import derivation from './vectors/derivation.json'

// https://github.com/bitcoin/bips/blob/master/bip-0032.mediawiki, vectors 1-4
const BIP32 = [
  ['000102030405060708090a0b0c0d0e0f', "m/0'/1/2'/2/1000000000",
    'xprvA41z7zogVVwxVSgdKUHDy1SKmdb533PjDz7J6N6mV6uS3ze1ai8FHa8kmHScGpWmj4WggLyQjgPie1rFSruoUihUZREPSL39UNdE3BBDu76'],
  ['fffcf9f6f3f0edeae7e4e1dedbd8d5d2cfccc9c6c3c0bdbab7b4b1aeaba8a5a29f9c999693908d8a8784817e7b7875726f6c696663605d5a5754514e4b484542',
    "m/0/2147483647'/1/2147483646'/2",
    'xprvA2nrNbFZABcdryreWet9Ea4LvTJcGsqrMzxHx98MMrotbir7yrKCEXw7nadnHM8Dq38EGfSh6dqA9QWTyefMLEcBYJUuekgW4BYPJcr9E7j'],
  // Leading zeros must be kept
  ['4b381541583be4423346c643850da4b320e46a87ae3d2a4e6da11eba819cd4acba45d239319ac14f863b8d5ab5a0d0c64d2e8a1e7d1457df2e5a3c51c73235be',
    "m/0'",
    'xprv9uPDJpEQgRQfDcW7BkF7eTya6RPxXeJCqCJGHuCJ4GiRVLzkTXBAJMu2qaMWPrS7AANYqdq6vcBcBUdJCVVFceUvJFjaPdGZ2y9WACViL4L'],
  ['3ddd5602285899a946114506157c7997e5444528f3003f6134712147db19b678', "m/0'/1'",
    'xprv9xJocDuwtYCMNAo3Zw76WENQeAS6WGXQ55RCy7tDJ8oALr4FWkuVoHJeHVAcAqiZLE7Je3vZJHxspZdFHfnBEjHqU5hG1Jaj32dVoS6XLT1'],
] as const

test('BIP32 official vectors', () => {
  for (const [seed, path, xprv] of BIP32) {
    expect(HDKey.fromMasterSeed(hex.decode(seed)).derive(path).privateExtendedKey).toBe(xprv)
  }
})

test('BIP84 official vector', () => {
  expect(wallet.extendedPublicKey).toBe(
    'zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs',
  )
  expect(wallet.address(0, 0).address).toBe('bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu')
  expect(wallet.address(0, 1).address).toBe('bc1qnjg0jd8228aq7egyzacy8cys3knf9xvrerkf9g')
  expect(wallet.address(1, 0).address).toBe('bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el')
})

// Generated with embit + bip_utils (BIP39) and Electrum 4.9.0; see scripts/vectors.
describe('matches independent wallets', () => {
  derivation.forEach((v, n) => {
    test(`${v.account} #${n} (${v.mnemonic.split(' ').length} words${v.passphrase && ', passphrase'})`, () => {
      const w = Wallet.open(v.mnemonic, {
        passphrase: v.passphrase,
        seed: v.kind === 'bip39' ? 'bip39' : 'electrum',
      })
      expect(w.accountType).toBe(v.account as AccountType)
      expect(w.nonStandard).toBe(false)
      expect(w.masterFingerprint).toBe(v.fingerprint)
      expect(w.extendedPublicKey).toBe(v.xpub)
      expect(v.indexes.map((i) => w.address(0, i).address)).toEqual(v.receiving)
      expect(v.indexes.map((i) => w.address(1, i).address)).toEqual(v.change)
    })
  })
})

describe('Wallet', () => {
  test('recognises only its own scripts, up to the scan limit', () => {
    expect(wallet.findOwner(ownScript(1, 7))).toEqual({ chain: 1, index: 7, path: "m/84'/0'/0'/1/7" })
    expect(wallet.findOwner(ownScript(0, SCAN_LIMIT - 1))?.index).toBe(SCAN_LIMIT - 1)
    expect(wallet.findOwner(ownScript(0, SCAN_LIMIT))).toBeNull()
    expect(wallet.findOwner(scriptOf(STRANGER))).toBeNull()
    expect(wallet.findOwner(scriptOf(otherWallet.address(0, 0).address))).toBeNull()
  })

  test('flags unusual seed and path combinations', () => {
    const electrum = 'wild father tree among universe such mobile favorite target dynamic credit identify'
    expect(Wallet.open(electrum, { account: 'bip84' }).nonStandard).toBe(true)
    expect(Wallet.open(ABANDON, { account: 'electrum-segwit' }).nonStandard).toBe(true)
    expect(Wallet.open(electrum, { account: 'electrum-segwit' }).nonStandard).toBe(false)
  })

  test('coins on ColdSign 0.1 "Electrum Legacy" bc1 addresses stay reachable', () => {
    // Output of v0.1.1 for this seed and option.
    const old = Wallet.open(ABANDON, { account: 'coldsign-0.1-legacy' })
    expect(old.address(0, 0)).toEqual({
      index: 0, path: 'm/0/0', address: 'bc1qrh98qvlnec9k9au5auntfj3y2tmmw9w0353lqd',
    })
    expect(old.nonStandard).toBe(true)
  })

  test('cannot be used after wiping, and keys are zeroed after use', () => {
    const w = Wallet.open(ABANDON)
    let leaked: Uint8Array | undefined
    w.withPrivateKey({ chain: 0, index: 0, path: '' }, (key) => {
      leaked = key
      expect(key.some((b) => b !== 0)).toBe(true)
    })
    expect(leaked!.every((b) => b === 0)).toBe(true)
    w.wipe()
    expect(() => w.address(0, 0)).toThrow('cleared')
    expect(() => w.findOwner(ownScript(0, 0))).toThrow('cleared')
    expect(() => w.withPrivateKey({ chain: 0, index: 0, path: '' }, () => 0)).toThrow('cleared')
  })

  test('exposes no secrets when serialised or inspected', () => {
    const text = JSON.stringify(wallet) + Bun.inspect(wallet)
    expect(text).not.toContain('abandon')
    expect(text).not.toContain('xprv')
  })
})

test('describeScript covers standard types and nothing else', () => {
  // From BIP173, BIP350, BIP341 and the genesis era; decoded by the library for comparison.
  for (const [address, type] of [
    [STRANGER, 'p2wpkh'],
    ['bc1qrp33g0q5c5txsp9arysrx4k6zdkfs4nce4xj0gdcccefvpysxf3qccfmv3', 'p2wsh'],
    ['bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0', 'p2tr'],
    ['1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa', 'p2pkh'],
    ['3P14159f73E4gFr7JterCCQh9QjiTjiZrG', 'p2sh'],
  ] as const) {
    expect(describeScript(scriptOf(address))).toEqual({ address, type })
  }
  expect(describeScript(hex.decode('6a0568656c6c6f'))).toBeNull() // OP_RETURN
  expect(describeScript(hex.decode('51024e73'))).toBeNull() // P2A
  expect(describeScript(new Uint8Array())).toBeNull()
  expect(describeScript(hex.decode('5220' + '11'.repeat(32)))).toBeNull() // future witness v2
})
