import { validateMnemonic, mnemonicToSeed } from './src/crypto/bip39'
import { deriveAddresses } from './src/crypto/bip84'

// BIP39 test vector - the famous "abandon" mnemonic
const testMnemonic = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about'

// Expected first BIP84 address from this mnemonic (receiving chain)
const expectedAddress = 'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu'

console.log('Testing BIP39 + BIP84 address generation...\n')

// Validate mnemonic
const isValid = validateMnemonic(testMnemonic)
console.log(`Mnemonic valid: ${isValid}`)

// Generate seed
const seed = mnemonicToSeed(testMnemonic)
console.log(`Seed (hex): ${Buffer.from(seed).toString('hex').slice(0, 64)}...`)

// Derive receiving addresses (chain 0)
const receiving = deriveAddresses(seed, 'bip84', 0, 3)

console.log('\nReceiving addresses (m/84\'/0\'/0\'/0/x):')
for (const addr of receiving) {
  const match = addr.index === 0 && addr.address === expectedAddress ? ' ✓ MATCH!' : ''
  console.log(`  ${addr.path}: ${addr.address}${match}`)
}

// Derive change addresses (chain 1)
const change = deriveAddresses(seed, 'bip84', 1, 3)

console.log('\nChange addresses (m/84\'/0\'/0\'/1/x):')
for (const addr of change) {
  console.log(`  ${addr.path}: ${addr.address}`)
}

console.log(`\nExpected first receiving: ${expectedAddress}`)
console.log(`Got first receiving:      ${receiving[0].address}`)
console.log(`\nTest ${receiving[0].address === expectedAddress ? 'PASSED ✓' : 'FAILED ✗'}`)
