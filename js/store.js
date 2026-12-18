const prefix = 'murmur.'

export const KEYS = {
  identity: prefix + 'identity',
  network: prefix + 'network',
  privateKey: prefix + 'privateKey',
  posts: prefix + 'posts',
  peers: prefix + 'peers',
  peerHints: prefix + 'peerHints',
  keys: prefix + 'keys',
  stars: prefix + 'stars',
  theme: prefix + 'theme',
}

export const DEFAULT_IDENTITY = {
  handle: '',
  name: '',
  bio: '',
  avatar: '',
  publicKey: null,
  fingerprint: '',
}

export const DEFAULT_NETWORK = {
  stun: true,
  turnUrl: '',
  turnUser: '',
  turnCredential: '',
}

export function load(key, fallback) {
  try {
    const raw = localStorage.getItem(key)
    if (raw === null) return structuredClone(fallback)
    const parsed = JSON.parse(raw)
    if (parsed === null || typeof parsed !== 'object') return structuredClone(fallback)
    return parsed
  } catch {
    return structuredClone(fallback)
  }
}

export function save(key, value) {
  try {
    localStorage.setItem(key, JSON.stringify(value))
  } catch (err) {
    console.warn('Murmur: could not save to localStorage', err)
  }
}

export function uid() {
  return Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8)
}
