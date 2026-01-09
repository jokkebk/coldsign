import { validateMnemonic, mnemonicToSeed, normalizeMnemonic } from './crypto/bip39'
import { detectElectrumSeedType, electrumMnemonicToSeed, isElectrumSeed } from './crypto/electrum'
import { deriveAddressesBIP84, deriveAddressesElectrum } from './crypto/bip84'
import type { DerivedAddress } from './crypto/bip84'

type SeedType = 'auto' | 'bip39' | 'electrum'

interface GenerationResult {
  addresses: DerivedAddress[]
  seedType: 'bip39' | 'electrum'
  electrumType?: string
  derivationBase: string
}

function getSelectedSeedType(): SeedType {
  const radios = document.getElementsByName('seedType') as NodeListOf<HTMLInputElement>
  for (const radio of radios) {
    if (radio.checked) return radio.value as SeedType
  }
  return 'auto'
}

function generateAddresses(mnemonic: string, seedType: SeedType): GenerationResult {
  const normalized = normalizeMnemonic(mnemonic)
  const words = normalized.split(' ')

  if (words.length !== 12) {
    throw new Error(`Expected 12 words, got ${words.length}`)
  }

  if (seedType === 'bip39') {
    if (!validateMnemonic(normalized)) {
      throw new Error('Invalid BIP39 mnemonic (checksum failed)')
    }
    const seed = mnemonicToSeed(normalized)
    return {
      addresses: deriveAddressesBIP84(seed),
      seedType: 'bip39',
      derivationBase: "m/84'/0'/0'/0"
    }
  }

  if (seedType === 'electrum') {
    const electrumType = detectElectrumSeedType(normalized)
    if (!electrumType) {
      throw new Error('Not a valid Electrum seed (version prefix not recognized)')
    }
    const seed = electrumMnemonicToSeed(normalized)

    if (electrumType === 'segwit') {
      return {
        addresses: deriveAddressesBIP84(seed),
        seedType: 'electrum',
        electrumType,
        derivationBase: "m/84'/0'/0'/0"
      }
    } else {
      return {
        addresses: deriveAddressesElectrum(seed),
        seedType: 'electrum',
        electrumType,
        derivationBase: "m/0'/0"
      }
    }
  }

  // Auto-detect
  const isBip39Valid = validateMnemonic(normalized)
  const electrumType = detectElectrumSeedType(normalized)

  if (isBip39Valid) {
    const seed = mnemonicToSeed(normalized)
    return {
      addresses: deriveAddressesBIP84(seed),
      seedType: 'bip39',
      derivationBase: "m/84'/0'/0'/0"
    }
  }

  if (electrumType) {
    const seed = electrumMnemonicToSeed(normalized)

    if (electrumType === 'segwit') {
      return {
        addresses: deriveAddressesBIP84(seed),
        seedType: 'electrum',
        electrumType,
        derivationBase: "m/84'/0'/0'/0"
      }
    } else {
      return {
        addresses: deriveAddressesElectrum(seed),
        seedType: 'electrum',
        electrumType,
        derivationBase: "m/0'/0"
      }
    }
  }

  throw new Error(
    'Could not identify seed format. Not a valid BIP39 mnemonic and not a recognized Electrum seed.'
  )
}

function renderResults(result: GenerationResult): string {
  const typeLabel = result.seedType === 'electrum'
    ? `Electrum (${result.electrumType})`
    : 'BIP39'

  let html = `
    <div class="result-header">
      Addresses - ${typeLabel}
      <span class="derivation-path">${result.derivationBase}/i</span>
    </div>
    <ul class="address-list">
  `

  for (const addr of result.addresses) {
    html += `
      <li class="address-item">
        <span class="address-index">${addr.index}:</span>
        <span class="address-value">${addr.address}</span>
        <button class="copy-btn" data-address="${addr.address}">Copy</button>
      </li>
    `
  }

  html += '</ul>'

  if (result.seedType === 'electrum' && result.electrumType !== 'segwit') {
    html += `
      <div class="info">
        Note: This appears to be an Electrum ${result.electrumType} seed.
        Using Electrum's standard derivation path. If addresses don't match,
        try forcing BIP39 mode.
      </div>
    `
  }

  return html
}

function renderError(message: string): string {
  return `<div class="error">${message}</div>`
}

function copyToClipboard(text: string, button: HTMLButtonElement) {
  navigator.clipboard.writeText(text).then(() => {
    const original = button.textContent
    button.textContent = 'Copied!'
    setTimeout(() => {
      button.textContent = original
    }, 1500)
  })
}

function clearMnemonicFromMemory(textarea: HTMLTextAreaElement) {
  const length = textarea.value.length
  textarea.value = 'x'.repeat(length)
  textarea.value = ''
}

document.addEventListener('DOMContentLoaded', () => {
  const mnemonicInput = document.getElementById('mnemonic') as HTMLTextAreaElement
  const generateBtn = document.getElementById('generate') as HTMLButtonElement
  const resultsDiv = document.getElementById('results') as HTMLDivElement

  generateBtn.addEventListener('click', () => {
    const mnemonic = mnemonicInput.value
    const seedType = getSelectedSeedType()

    if (!mnemonic.trim()) {
      resultsDiv.innerHTML = renderError('Please enter a mnemonic')
      return
    }

    try {
      const result = generateAddresses(mnemonic, seedType)
      resultsDiv.innerHTML = renderResults(result)
    } catch (err) {
      resultsDiv.innerHTML = renderError(err instanceof Error ? err.message : String(err))
    }
  })

  resultsDiv.addEventListener('click', (e) => {
    const target = e.target as HTMLElement
    if (target.classList.contains('copy-btn')) {
      const address = target.getAttribute('data-address')
      if (address) {
        copyToClipboard(address, target as HTMLButtonElement)
      }
    }
  })

  // Clear mnemonic when user leaves the page
  window.addEventListener('beforeunload', () => {
    clearMnemonicFromMemory(mnemonicInput)
  })
})
