import { validateMnemonic, mnemonicToSeed } from './src/crypto/bip39'
import { deriveAddresses } from './src/crypto/bip84'

// BIP39 test vector - the famous "abandon" mnemonic
const testMnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

// Expected first BIP84 address from this mnemonic
const expectedAddress = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'

console.log('Testing BIP39 + BIP84 address generation...\n')

// Validate mnemonic
const isValid = validateMnemonic(testMnemonic)
console.log(`Mnemonic valid: ${isValid}`)

// Generate seed
const seed = mnemonicToSeed(testMnemonic)
console.log(`Seed (hex): ${Buffer.from(seed).toString('hex').slice(0, 64)}...`)

// Derive addresses with BIP84
const addresses = deriveAddresses(seed, 'bip84', 3)

console.log('\nBIP84 addresses (m/84\'/0\'/0\'/0/x):')
for (const addr of addresses) {
  const match = addr.index === 0 && addr.address === expectedAddress ? ' ✓ MATCH!' : ''
  console.log(`  ${addr.path}: ${addr.address}${match}`)
}

console.log(`\nExpected first address: ${expectedAddress}`)
console.log(`Got first address:      ${addresses[0].address}`)
console.log(`\nTest ${addresses[0].address === expectedAddress ? 'PASSED ✓' : 'FAILED ✗'}`)
