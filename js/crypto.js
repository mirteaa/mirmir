/*
 * Murmur's identity layer. Everything here is Web Crypto — no libraries, no server.
 *
 * - ECDSA P-256 / SHA-256 signs posts and profiles.
 * - A fingerprint is SHA-256 of the canonical public JWK. Compare it out of
 *   band (chat, keybase, in person) to know you're following who you think.
 * - Followers pin a key the first time they see it ("trust on first use").
 *   A later key change is surfaced instead of silently accepted.
 */

const ALGO = { name: 'ECDSA', namedCurve: 'P-256' }
const SIGN = { name: 'ECDSA', hash: 'SHA-256' }
const importedPublic = new Map()

export function stableStringify(value) {
  if (Array.isArray(value)) return '[' + value.map(stableStringify).join(',') + ']'
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + stableStringify(value[k])).join(',') + '}'
  }
  return JSON.stringify(value)
}

export function bytesToB64(bytes) {
  let binary = ''
  for (let i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 8192))
  }
  return btoa(binary)
}

export function b64ToBytes(b64) {
  const binary = atob(b64)
  return Uint8Array.from(binary, char => char.charCodeAt(0))
}

export function base64url(bytes) {
  return bytesToB64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function fromBase64url(text) {
  const b64 = String(text).replace(/-/g, '+').replace(/_/g, '/')
  return b64ToBytes(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='))
}

/** Only the four public EC coordinates count — Web Crypto also emits key_ops/ext. */
export function canonicalPublic(jwk) {
  if (!jwk || typeof jwk !== 'object') return null
  const out = {}
  for (const field of ['kty', 'crv', 'x', 'y']) {
    if (jwk[field] !== undefined) out[field] = jwk[field]
  }
  return out
}

export function publicFromPrivate(jwk) {
  if (!jwk?.d) throw new Error('This key is missing its private component.')
  const publicJwk = canonicalPublic(jwk)
  if (!publicJwk.crv || !publicJwk.x || !publicJwk.y) throw new Error('This key is missing public coordinates.')
  return publicJwk
}

export async function createKey() {
  const pair = await crypto.subtle.generateKey(ALGO, true, ['sign', 'verify'])
  const privateJwk = await crypto.subtle.exportKey('jwk', pair.privateKey)
  const publicJwk = canonicalPublic(await crypto.subtle.exportKey('jwk', pair.publicKey))
  return { privateJwk, publicJwk, fingerprint: await fingerprint(publicJwk) }
}

export async function fingerprint(publicJwk) {
  const canonical = canonicalPublic(publicJwk)
  if (!canonical?.crv || !canonical.x || !canonical.y) return ''
  const bytes = new TextEncoder().encode(stableStringify(canonical))
  const digest = await crypto.subtle.digest('SHA-256', bytes)
  const hex = [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, '0')).join('')
  return hex.toUpperCase()
}

export function shortFingerprint(fp) {
  const clean = String(fp || '').replace(/[^A-F0-9]/gi, '').toUpperCase()
  if (!clean) return '—'
  return (clean.match(/.{1,4}/g) || []).slice(0, 6).join(' ')
}

export async function importPrivate(jwk) {
  return crypto.subtle.importKey('jwk', jwk, ALGO, true, ['sign'])
}

async function importPublic(jwk) {
  const canonical = canonicalPublic(jwk)
  if (!canonical?.crv) throw new Error('Invalid public key.')
  const key = stableStringify(canonical)
  if (importedPublic.has(key)) return importedPublic.get(key)
  const promise = crypto.subtle.importKey('jwk', canonical, ALGO, true, ['verify'])
  importedPublic.set(key, promise)
  return promise
}

export function postPayload(post) {
  return stableStringify({
    v: 1,
    id: post.id,
    author: post.author,
    text: post.text,
    createdAt: post.createdAt,
    replyTo: post.replyTo ?? null,
    tags: post.tags ?? [],
  })
}

export function profilePayload(profile) {
  return stableStringify({
    v: 1,
    handle: profile.handle ?? '',
    name: profile.name ?? '',
    bio: profile.bio ?? '',
    avatar: profile.avatar ?? '',
    site: profile.site ?? '',
    publicKey: profile.publicKey ?? null,
    fingerprint: profile.fingerprint ?? '',
  })
}

async function sign(text, privateKey) {
  const signature = await crypto.subtle.sign(SIGN, privateKey, new TextEncoder().encode(text))
  return base64url(new Uint8Array(signature))
}

async function verify(text, signature, publicKey) {
  try {
    return await crypto.subtle.verify(SIGN, publicKey, fromBase64url(signature), new TextEncoder().encode(text))
  } catch {
    return false
  }
}

export async function signPost(post, privateKey) {
  return sign(postPayload(post), privateKey)
}

export async function verifyPost(post, publicJwk) {
  if (!post.sig || !publicJwk) return false
  return verify(postPayload(post), post.sig, await importPublic(publicJwk))
}

export async function signProfile(profile, privateKey) {
  return sign(profilePayload(profile), privateKey)
}

/** Generic signed envelope, used for handshakes and peer lists. */
export async function signData(payload, privateKey) {
  return sign(stableStringify(payload), privateKey)
}

export async function verifyData(payload, signature, publicJwk) {
  if (!signature || !publicJwk) return false
  return verify(stableStringify(payload), signature, await importPublic(publicJwk))
}

export async function verifyProfile(profile, publicJwk) {
  if (!profile.signature || !publicJwk) return false
  return verify(profilePayload(profile), profile.signature, await importPublic(publicJwk))
}

/* --- encrypted key backup --- */

const ITERATIONS = 210000

async function deriveKey(passphrase, salt, usages) {
  const material = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(passphrase), 'PBKDF2', false, ['deriveKey'],
  )
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: ITERATIONS, hash: 'SHA-256' },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    usages,
  )
}

export async function encryptKey(jwk, passphrase) {
  if (!passphrase) throw new Error('Choose a passphrase for the backup.')
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const key = await deriveKey(passphrase, salt, ['encrypt'])
  const data = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv }, key, new TextEncoder().encode(stableStringify(jwk)),
  )
  return {
    v: 1,
    kdf: 'PBKDF2-SHA256',
    iterations: ITERATIONS,
    salt: bytesToB64(salt),
    iv: bytesToB64(iv),
    data: bytesToB64(new Uint8Array(data)),
  }
}

export async function decryptKey(blob, passphrase) {
  if (!blob || blob.v !== 1) throw new Error('Unrecognized key backup.')
  if (!passphrase) throw new Error('Enter the backup passphrase.')
  const salt = b64ToBytes(blob.salt)
  const iv = b64ToBytes(blob.iv)
  const key = await deriveKey(passphrase, salt, ['decrypt'])
  try {
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, b64ToBytes(blob.data))
    const jwk = JSON.parse(new TextDecoder().decode(plain))
    if (jwk.kty !== 'EC' || !jwk.d) throw new Error('Not a private signing key.')
    return jwk
  } catch (err) {
    if (err instanceof Error && err.message === 'Not a private signing key.') throw err
    throw new Error('Wrong passphrase or damaged backup.')
  }
}
