import { validateMnemonic, mnemonicToSeed, normalizeMnemonic } from './crypto/bip39'
import { detectElectrumSeedType, electrumMnemonicToSeed } from './crypto/electrum'
import { deriveAddresses, DERIVATION_PATHS } from './crypto/bip84'
import type { DerivedAddress, DerivationType } from './crypto/bip84'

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

function getSelectedDerivation(): DerivationType {
  const radios = document.getElementsByName('derivation') as NodeListOf<HTMLInputElement>
  for (const radio of radios) {
    if (radio.checked) return radio.value as DerivationType
  }
  return 'bip84'
}

function generateAddresses(mnemonic: string, seedType: SeedType, derivation: DerivationType): GenerationResult {
  const normalized = normalizeMnemonic(mnemonic)
  const words = normalized.split(' ')

  if (words.length !== 12) {
    throw new Error(`Expected 12 words, got ${words.length}`)
  }

  const derivationBase = DERIVATION_PATHS[derivation].base

  if (seedType === 'bip39') {
    if (!validateMnemonic(normalized)) {
      throw new Error('Invalid BIP39 mnemonic (checksum failed)')
    }
    const seed = mnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'bip39',
      derivationBase
    }
  }

  if (seedType === 'electrum') {
    const electrumType = detectElectrumSeedType(normalized)
    if (!electrumType) {
      throw new Error('Not a valid Electrum seed (version prefix not recognized)')
    }
    const seed = electrumMnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'electrum',
      electrumType,
      derivationBase
    }
  }

  // Auto-detect seed format
  const isBip39Valid = validateMnemonic(normalized)
  const electrumType = detectElectrumSeedType(normalized)

  if (isBip39Valid) {
    const seed = mnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'bip39',
      derivationBase
    }
  }

  if (electrumType) {
    const seed = electrumMnemonicToSeed(normalized)
    return {
      addresses: deriveAddresses(seed, derivation),
      seedType: 'electrum',
      electrumType,
      derivationBase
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
      <span class="derivation-path">${result.derivationBase}/x</span>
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
  const resultsDiv = document.getElementById('results') as HTMLDivElement
  const seedTypeRadios = document.getElementsByName('seedType')
  const derivationRadios = document.getElementsByName('derivation')

  let debounceTimer: ReturnType<typeof setTimeout>

  function tryGenerate() {
    const mnemonic = mnemonicInput.value
    const words = mnemonic.trim().split(/\s+/).filter(w => w.length > 0)

    if (words.length !== 12) {
      resultsDiv.innerHTML = ''
      return
    }

    const seedType = getSelectedSeedType()
    const derivation = getSelectedDerivation()

    try {
      const result = generateAddresses(mnemonic, seedType, derivation)
      resultsDiv.innerHTML = renderResults(result)
    } catch (err) {
      resultsDiv.innerHTML = renderError(err instanceof Error ? err.message : String(err))
    }
  }

  function debouncedGenerate() {
    clearTimeout(debounceTimer)
    debounceTimer = setTimeout(tryGenerate, 300)
  }

  mnemonicInput.addEventListener('input', debouncedGenerate)

  for (const radio of seedTypeRadios) {
    radio.addEventListener('change', tryGenerate)
  }
  for (const radio of derivationRadios) {
    radio.addEventListener('change', tryGenerate)
  }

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
