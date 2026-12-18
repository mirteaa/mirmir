import { KEYS, DEFAULT_IDENTITY, DEFAULT_NETWORK, load, save, uid } from './store.js'
import {
  createKey, fingerprint, shortFingerprint, publicFromPrivate, importPrivate,
  signPost, signProfile, signData, verifyData, verifyPost as verifyPostSig,
  verifyProfile, encryptKey, decryptKey,
} from './crypto.js'
import {
  createInvite, answerInvite, completeInvite, acceptAnswer,
  readPacket, encodePacket, decodePacket, closeConnection,
} from './net.js'

let page = document.body.dataset.page || 'feed'
const $ = selector => document.querySelector(selector)
const $$ = selector => [...document.querySelectorAll(selector)]
const on = (selector, event, fn) => { const el = $(selector); if (el) el.addEventListener(event, fn) }

const state = {
  identity: { ...DEFAULT_IDENTITY, ...load(KEYS.identity, {}) },
  network: { ...DEFAULT_NETWORK, ...load(KEYS.network, {}) },
  privateJwk: load(KEYS.privateKey, null),
  posts: load(KEYS.posts, []),
  peers: load(KEYS.peers, {}),
  peerHints: load(KEYS.peerHints, {}),
  keys: load(KEYS.keys, {}),
  stars: new Set(load(KEYS.stars, [])),
  verification: new Map(),
  connections: new Map(),
  halfOpen: new Set(),
  pendingOffer: null,
  onlyStarred: false,
  verifiedOnly: false,
  tag: null,
}

const myId = () => state.identity.fingerprint || 'local'
const postKey = post => `${post.author}|${post.id}`
let cachedKey = null

async function key() {
  if (!state.privateJwk) throw new Error('make a key in settings first')
  if (!cachedKey) cachedKey = importPrivate(state.privateJwk)
  return cachedKey
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c])
}

function linkify(text) {
  return esc(text)
    .replace(/(https?:\/\/[^\s<]+)/g, '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>')
    .replace(/(^|[\s(])(#[\p{L}\p{N}_-]+)/gu, '$1<a href="#" class="tag-link" data-tag="$2">$2</a>')
}

function timeAgo(iso) {
  const then = Date.parse(iso)
  if (Number.isNaN(then)) return ''
  const seconds = Math.round((then - Date.now()) / 1000)
  const rtf = new Intl.RelativeTimeFormat(undefined, { numeric: 'auto' })
  for (const [unit, size] of [['year', 31536000], ['month', 2592000], ['week', 604800], ['day', 86400], ['hour', 3600], ['minute', 60]]) {
    if (Math.abs(seconds) >= size) return rtf.format(Math.round(seconds / size), unit)
  }
  return 'now'
}

function toast(message) {
  const el = $('#toast')
  if (!el) return
  el.textContent = message
  el.hidden = false
  clearTimeout(toast.timer)
  toast.timer = setTimeout(() => { el.hidden = true }, 4000)
}

function setStatus(selector, message, isError = false) {
  const el = $(selector)
  if (!el) return
  el.textContent = message
  el.classList.toggle('has-error', isError)
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text)
    toast(`${label} copied`)
  } catch {
    toast('clipboard unavailable')
  }
}

function avatar(profile, large = false) {
  const cls = `avatar${large ? ' avatar-large' : ''}`
  if (profile?.avatar && /^https?:\/\//.test(profile.avatar)) {
    return `<img class="${cls}" src="${esc(profile.avatar)}" alt="" loading="lazy">`
  }
  return `<span class="${cls}" aria-hidden="true">${esc(String(profile?.name || profile?.handle || '?').slice(0, 2).toUpperCase())}</span>`
}

function shortId(author) {
  if (author === myId()) return state.identity.handle ? `@${state.identity.handle}` : 'you'
  const peer = state.peers[author]
  return peer?.handle ? `@${peer.handle}` : shortFingerprint(author)
}

/* verification */

function candidateKeys(author) {
  const keys = []
  if (author === myId() && state.identity.publicKey) keys.push(state.identity.publicKey)
  const peer = state.peers[author]
  if (peer?.publicKey) keys.push(peer.publicKey)
  for (const jwk of peer?.history || []) keys.push(jwk)
  if (state.keys[author]) keys.push(state.keys[author])
  return keys
}

async function verifyOne(post) {
  if (!post.sig) return 'unsigned'
  const keys = candidateKeys(post.author)
  if (!keys.length) return 'nokey'
  for (const jwk of keys) if (await verifyPostSig(post, jwk)) return 'verified'
  return 'invalid'
}

async function verifyAll() {
  await Promise.all(state.posts.map(async post => {
    state.verification.set(postKey(post), await verifyOne(post))
  }))
  renderAll()
}

function badge(status) {
  if (status === 'verified') return '<span class="verify-badge is-verified">✓ verified</span>'
  if (status === 'invalid') return '<span class="verify-badge is-warning">bad signature</span>'
  if (status === 'unsigned') return '<span class="verify-badge">unsigned</span>'
  if (status === 'nokey') return '<span class="verify-badge">no key</span>'
  return '<span class="verify-badge">uncheckable</span>'
}

/* rendering */

function renderPost(post) {
  const mine = post.author === myId()
  const profile = mine ? state.identity : state.peers[post.author]
  const name = mine ? (state.identity.name || 'you') : (profile?.name || shortId(post.author))
  const status = state.verification.get(postKey(post)) || 'uncheckable'
  const star = state.stars.has(postKey(post))

  return `<article class="post">
    <div class="post-head">
      ${avatar(profile)}
      <div class="post-author">
        <a href="peer.html?id=${encodeURIComponent(post.author)}"><span class="author-name">${esc(name)}</span></a>
        <div><span class="author-handle">${esc(shortId(post.author))}</span><span class="post-time">${esc(timeAgo(post.createdAt))}</span></div>
      </div>
      <span class="spacer"></span>
      ${badge(status)}
    </div>
    <p class="post-body">${linkify(post.text)}</p>
    <div class="post-foot">
      <button class="star-button ${star ? 'is-starred' : ''}" data-star="${esc(postKey(post))}" aria-pressed="${star}">${star ? '★' : '☆'}</button>
      ${post.tags?.length ? post.tags.map(t => `<a href="#" class="pill" data-tag="#${esc(t)}">#${esc(t)}</a>`).join('') : ''}
    </div>
  </article>`
}

function renderFeed() {
  if (page !== 'feed') return
  let posts = [...state.posts].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
  if (state.onlyStarred) posts = posts.filter(p => state.stars.has(postKey(p)))
  if (state.verifiedOnly) posts = posts.filter(p => state.verification.get(postKey(p)) === 'verified')
  if (state.tag) posts = posts.filter(p => p.tags?.some(t => `#${t.toLowerCase()}` === state.tag.toLowerCase()) || p.text.toLowerCase().includes(state.tag.toLowerCase()))

  const banner = $('#tag-banner')
  banner.hidden = !state.tag
  if (state.tag) banner.innerHTML = `${esc(state.tag)} <button class="button button-ghost button-small" data-clear-tag>clear</button>`

  setStatus('#timeline-status', `${posts.length} posts · ${state.connections.size} connected`)
  $('#timeline').innerHTML = posts.length ? posts.map(renderPost).join('') : '<div class="empty"><strong>empty</strong>write a post or connect a peer</div>'

  $('#side-peer-count').textContent = String(state.connections.size)
  $('#side-post-count').textContent = String(state.posts.length)
  const hasKey = !!state.identity.fingerprint
  $('#start-title').textContent = hasKey ? 'you' : 'start here'
  $('#side-identity').textContent = hasKey ? shortFingerprint(myId()) : 'make your key first'
  $('#start-action').textContent = hasKey ? 'settings →' : 'make account'
  $('#start-action').href = hasKey ? 'settings.html' : 'settings.html#key'
}

function renderPeers() {
  if (page !== 'peers') return
  $('#onboarding').hidden = !!state.identity.fingerprint
  const peers = Object.values(state.peers)
  $('#peer-list').innerHTML = peers.length ? peers.map(peer => {
    const stateText = state.connections.has(peer.fingerprint) ? 'connected' : 'offline'
    return `<div class="peer-row">
      ${avatar(peer)}
      <div class="peer-info">
        <span class="peer-name">${esc(peer.name || shortFingerprint(peer.fingerprint))}</span>
        <span class="peer-url">${esc(shortFingerprint(peer.fingerprint))}</span>
      </div>
      <span class="pill ${stateText === 'connected' ? 'is-verified' : ''}">${stateText}</span>
      ${stateText === 'connected' ? `<button class="button button-danger button-small" data-disconnect="${esc(peer.fingerprint)}">drop</button>` : ''}
      <a class="button button-ghost button-small" href="peer.html?id=${encodeURIComponent(peer.fingerprint)}">view</a>
    </div>`
  }).join('') : '<div class="empty">no peers</div>'

  const hints = Object.values(state.peerHints).filter(h => !state.peers[h.id])
  $('#peer-hints').innerHTML = hints.length ? hints.map(h => `<div class="peer-row">
    ${avatar(h)}<div class="peer-info"><span class="peer-name">${esc(h.name || shortFingerprint(h.id))}</span>
    <span class="peer-url">${esc(shortFingerprint(h.id))}</span></div></div>`).join('') : '<p class="small muted">none</p>'
  $('#my-fingerprint').textContent = shortFingerprint(myId())
}

function renderPeerPage() {
  if (page !== 'peer') return
  const id = new URLSearchParams(location.search).get('id') || ''
  const peer = state.peers[id]
  if (!peer) {
    $('#peer-header').innerHTML = '<div class="empty">unknown peer</div>'
    $('#peer-feed').innerHTML = ''
    return
  }
  $('#peer-header').innerHTML = `<div class="card profile-card">
    ${avatar(peer, true)}
    <div>
      <h1>${esc(peer.name || shortFingerprint(peer.fingerprint))}</h1>
      <div class="handle">${peer.handle ? `@${esc(peer.handle)} · ` : ''}${esc(shortFingerprint(peer.fingerprint))}</div>
      ${peer.bio ? `<p class="bio">${esc(peer.bio)}</p>` : ''}
    </div>
  </div>`
  const posts = state.posts.filter(p => p.author === id).sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
  setStatus('#peer-status', `${posts.length} posts`)
  $('#peer-feed').innerHTML = posts.length ? posts.map(renderPost).join('') : '<div class="empty">no posts</div>'
}

function renderSettings() {
  if (page !== 'settings') return
  const form = $('#identity-form')
  for (const field of ['handle', 'name', 'bio', 'avatar']) form.elements[field].value = state.identity[field] || ''
  $('#stun-enabled').checked = state.network.stun !== false
  for (const field of ['turnUrl', 'turnUser', 'turnCredential']) $('#network-form').elements[field].value = state.network[field] || ''
  $('#key-status').textContent = state.identity.fingerprint ? shortFingerprint(state.identity.fingerprint) : 'no key'
}

function renderAll() {
  renderFeed()
  renderPeers()
  renderPeerPage()
  renderSettings()
}

/* transport */

const handlers = {
  onChannel: (conn, dc) => {
    dc.onopen = async () => {
      registerPeer(conn)
      state.halfOpen.delete(conn)
      if (state.pendingOffer?.conn === conn) {
        state.pendingOffer.channel.close()
        state.pendingOffer = null
      }
      state.connections.set(conn.info?.fingerprint, conn)
      if (page === 'peers' && location.search) {
        const clean = new URL(location.href)
        clean.search = ''
        clean.hash = ''
        history.replaceState(null, '', clean.href)
      }
      await send(conn, 'hello', { profile: await publicProfile(), posts: state.posts.filter(p => p.author === myId()) })
      await send(conn, 'peers', { peers: Object.values(state.peers).map(p => ({ id: p.fingerprint, name: p.name, handle: p.handle })) })
      renderAll()
    }
    dc.onmessage = event => handleMessage(conn, event.data)
    dc.onclose = () => { state.connections.delete(conn.info?.fingerprint); renderAll() }
  },
  onState: (conn, value) => {
    if (['failed', 'disconnected', 'closed'].includes(value)) {
      state.connections.delete(conn.info?.fingerprint)
      state.halfOpen.delete(conn)
      if (state.pendingOffer?.conn === conn) {
        state.pendingOffer.channel.close()
        state.pendingOffer = null
      }
      renderAll()
    }
  },
}

async function send(conn, type, payload) {
  if (!conn?.dc || conn.dc.readyState !== 'open') return false
  const envelope = { v: 1, t: type, from: myId(), payload }
  const sig = await signData(envelope, await key())
  conn.dc.send(JSON.stringify({ ...envelope, sig }))
  return true
}

async function publicProfile() {
  const profile = {
    name: state.identity.name || '', handle: state.identity.handle || '',
    bio: state.identity.bio || '', avatar: state.identity.avatar || '',
    publicKey: state.identity.publicKey, fingerprint: myId(),
  }
  if (state.privateJwk) profile.signature = await signProfile(profile, await key())
  return profile
}

function infoFrom(packet) {
  return { id: packet.fingerprint, fingerprint: packet.fingerprint, name: packet.name, handle: packet.handle, publicKey: packet.publicKey }
}

function registerPeer(conn) {
  const info = conn.info
  if (!info?.fingerprint || !info.publicKey) return
  const previous = state.peers[info.fingerprint] || {}
  const peer = { ...previous, ...info, lastSeen: new Date().toISOString(), history: previous.history || [] }
  if (previous.publicKey) peer.history = [...peer.history, previous.publicKey]
  state.peers[info.fingerprint] = peer
  state.keys[info.fingerprint] = info.publicKey
  save(KEYS.peers, state.peers)
  save(KEYS.keys, state.keys)
  verifyAll()
}

async function handleMessage(conn, raw) {
  let msg
  try { msg = JSON.parse(raw) } catch { return }
  const peer = state.peers[msg.from]
  if (!peer?.publicKey) return
  const { sig, ...envelope } = msg
  if (!(await verifyData(envelope, sig, peer.publicKey))) return

  if (msg.t === 'hello') {
    const profile = msg.payload?.profile || {}
    if (profile.publicKey) {
      const check = { ...profile, publicKey: peer.publicKey, fingerprint: peer.fingerprint }
      if (!profile.signature || await verifyProfile(check, peer.publicKey)) {
        Object.assign(peer, { name: profile.name || peer.name, handle: profile.handle || peer.handle, bio: profile.bio || '', avatar: profile.avatar || '' })
      }
    }
    save(KEYS.peers, state.peers)
    mergePosts(msg.payload?.posts, msg.from)
    renderAll()
  } else if (msg.t === 'post') mergePosts([msg.payload?.post], msg.from)
  else if (msg.t === 'posts') mergePosts(msg.payload?.posts, msg.from)
  else if (msg.t === 'peers') {
    let changed = false
    for (const hint of msg.payload?.peers || []) {
      if (!hint?.id || hint.id === myId() || state.peers[hint.id] || state.peerHints[hint.id]) continue
      state.peerHints[hint.id] = { id: hint.id, name: hint.name, handle: hint.handle }
      changed = true
    }
    if (changed) { save(KEYS.peerHints, state.peerHints); renderPeers() }
  }
}

function mergePosts(posts, expectedAuthor) {
  if (!Array.isArray(posts)) return
  const byKey = new Map(state.posts.map(p => [postKey(p), p]))
  let changed = false
  for (const post of posts) {
    if (!post || post.author !== expectedAuthor || !post.id || typeof post.text !== 'string' || !post.createdAt) continue
    if (byKey.has(postKey(post))) continue
    byKey.set(postKey(post), post)
    changed = true
  }
  if (changed) { state.posts = [...byKey.values()]; save(KEYS.posts, state.posts); verifyAll() }
}

/* links */

function linkFor(params) {
  const url = new URL(location.href)
  url.search = ''
  for (const [name, value] of Object.entries(params)) url.searchParams.set(name, value)
  return url.href
}

function showLink(url) {
  const box = $('#link-box')
  if (!box) return
  box.hidden = false
  $('#link-value').value = url
}

function requireIdentity() {
  if (!state.privateJwk || !state.identity.publicKey) throw new Error('make a key in settings first')
}

async function acceptReply(conn, code) {
  const answer = await readPacket(decodePacket(code))
  conn.info = infoFrom(answer)
  await acceptAnswer(conn, answer)
  state.halfOpen.add(conn)
  if (state.pendingOffer?.conn === conn) {
    state.pendingOffer.channel.close()
    state.pendingOffer = null
  }
  setStatus('#signal-status', 'connecting…')
}

async function makeConnect() {
  requireIdentity()
  if (state.pendingOffer) {
    closeConnection(state.pendingOffer.conn)
    state.pendingOffer.channel.close()
  }
  const { conn, packet } = await createInvite(state.network, state.identity, await key(), handlers)
  const token = uid()
  const channel = new BroadcastChannel('mirmir-handshake')
  channel.onmessage = async event => {
    const data = event.data
    if (data?.type !== 'reply' || data.token !== token) return
    try { await acceptReply(conn, data.code) } catch (err) { setStatus('#signal-status', err.message, true) }
  }
  state.pendingOffer = { conn, token, channel }
  state.halfOpen.add(conn)
  showLink(linkFor({ connect: encodePacket(packet), from: token }))
  setStatus('#signal-status', 'connect link ready')
}

async function answerConnectLink(code, to = '') {
  requireIdentity()
  const offer = await readPacket(decodePacket(code))
  const { conn, packet } = await answerInvite(offer, state.network, infoFrom(offer), state.identity, await key(), handlers)
  state.halfOpen.add(conn)
  const params = { reply: encodePacket(packet), offer: code }
  if (to) params.to = to
  showLink(linkFor(params))
  setStatus('#signal-status', 'reply link ready — send it back')
}

async function handleReplyLink(replyCode, offerCode = '', to = '') {
  requireIdentity()
  const answer = await readPacket(decodePacket(replyCode))
  if (state.pendingOffer && to && state.pendingOffer.token === to) {
    await acceptReply(state.pendingOffer.conn, replyCode)
    return
  }
  if (to && typeof BroadcastChannel !== 'undefined') {
    const channel = new BroadcastChannel('mirmir-handshake')
    channel.postMessage({ type: 'reply', token: to, code: replyCode })
    setTimeout(() => channel.close(), 500)
    setStatus('#signal-status', 'reply sent — switch back to the connect tab')
    return
  }
  if (!offerCode) throw new Error('open this link in the tab that made the connect link')
  const offer = await readPacket(decodePacket(offerCode))
  const conn = await completeInvite(offer, answer, state.network, infoFrom(answer), handlers)
  state.halfOpen.add(conn)
  setStatus('#signal-status', 'connecting…')
}

/* posts and keys */

async function addPost(text) {
  const body = text.trim()
  if (!body) return
  const post = {
    id: uid(), author: myId(), text: body, createdAt: new Date().toISOString(), replyTo: null,
    tags: [...new Set((body.match(/#[\p{L}\p{N}_-]+/gu) || []).map(t => t.slice(1)))].slice(0, 10),
  }
  post.sig = await signPost(post, await key())
  state.posts.push(post)
  save(KEYS.posts, state.posts)
  await verifyAll()
  let sent = 0
  for (const conn of state.connections.values()) if (await send(conn, 'post', { post })) sent++
  toast(sent ? `sent to ${sent} peer${sent === 1 ? '' : 's'}` : 'saved locally')
}

async function reSignOwnPosts() {
  const k = await key()
  for (const post of state.posts) if (post.author === myId()) post.sig = await signPost(post, k)
  save(KEYS.posts, state.posts)
  await verifyAll()
}

async function setNewKey(jwk) {
  const oldPublic = state.identity.publicKey
  const oldId = state.identity.fingerprint
  if (oldPublic && oldId) state.keys[oldId] = oldPublic
  state.privateJwk = jwk
  state.identity.publicKey = publicFromPrivate(jwk)
  state.identity.fingerprint = await fingerprint(state.identity.publicKey)
  if (state.pendingOffer) { state.pendingOffer.channel.close(); state.pendingOffer = null }
  for (const conn of [...state.halfOpen, ...state.connections.values()]) closeConnection(conn)
  state.halfOpen.clear()
  state.connections.clear()
  cachedKey = null
  save(KEYS.privateKey, state.privateJwk)
  save(KEYS.keys, state.keys)
  save(KEYS.identity, state.identity)
  await reSignOwnPosts()
  renderSettings()
}

/* events */

function bindPageEvents() {
  on('#theme-toggle', 'click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
    document.documentElement.dataset.theme = next
    save(KEYS.theme, next)
  })

  const dialog = $('#compose-dialog')
  const openCompose = () => { dialog?.showModal(); $('#compose-text')?.focus() }
  on('#compose-open', 'click', openCompose)
  on('#compose-prompt-button', 'click', openCompose)
  on('#compose-close', 'click', () => dialog?.close())
  on('#compose-text', 'input', event => {
    $('#char-count').textContent = `${280 - event.target.value.length} left`
  })
  on('#compose-form', 'submit', async event => {
    event.preventDefault()
    const text = $('#compose-text').value
    dialog.close()
    $('#compose-text').value = ''
    $('#char-count').textContent = '280 left'
    try { await addPost(text) } catch (err) { toast(err.message) }
  })

  on('#make-connect', 'click', async () => {
    try { await makeConnect() } catch (err) { setStatus('#signal-status', err.message, true) }
  })
  on('#open-link', 'click', () => {
    const url = $('#link-value').value
    if (url) window.open(url, '_blank', 'noopener')
  })
  on('#copy-link', 'click', () => copy($('#link-value').value, 'link'))
  on('#copy-my-id', 'click', () => copy(state.identity.fingerprint, 'id'))
  on('#use-reply', 'click', async () => {
    const raw = $('#reply-url').value.trim()
    try {
      const url = new URL(raw, location.href)
      const params = url.searchParams
      const reply = params.get('reply') || params.get('answer')
      const connect = params.get('connect') || params.get('invite')
      if (reply) {
        await handleReplyLink(reply, params.get('offer') || '', params.get('to') || params.get('from') || '')
      } else if (connect) {
        if (url.origin !== location.origin) throw new Error('link must be for this site')
        window.open(url.href, '_blank', 'noopener')
      } else {
        throw new Error('not a mirmir link')
      }
    } catch (err) { setStatus('#signal-status', err.message, true) }
  })

  on('#identity-form', 'submit', async event => {
    event.preventDefault()
    for (const field of ['handle', 'name', 'bio', 'avatar']) {
      state.identity[field] = event.target.elements[field].value.trim()
    }
    save(KEYS.identity, state.identity)
    renderAll()
    toast('saved')
  })
  on('#broadcast-profile', 'click', async () => {
    try {
      const profile = await publicProfile()
      let sent = 0
      for (const conn of state.connections.values()) if (await send(conn, 'hello', { profile, posts: [] })) sent++
      toast(sent ? `shared with ${sent}` : 'no peers connected')
    } catch (err) { toast(err.message) }
  })

  on('#network-form', 'submit', event => {
    event.preventDefault()
    state.network.stun = $('#stun-enabled').checked
    for (const field of ['turnUrl', 'turnUser', 'turnCredential']) state.network[field] = event.target.elements[field].value.trim()
    save(KEYS.network, state.network)
    toast('saved')
  })

  on('#generate-key', 'click', async () => {
    if (state.privateJwk && !confirm('replace key? current connections close.')) return
    try {
      const material = await createKey()
      await setNewKey(material.privateJwk)
      toast('new key')
    } catch (err) { toast(err.message) }
  })

  on('#download-key', 'click', async () => {
    try {
      const text = JSON.stringify(await encryptKey(state.privateJwk, $('#key-passphrase').value), null, 2)
      download('mirmir-key-backup.json', text)
      toast('key backup downloaded')
    } catch (err) { toast(err.message) }
  })

  on('#restore-key', 'change', async event => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
      const jwk = await decryptKey(JSON.parse(await file.text()), $('#key-passphrase').value)
      await setNewKey(jwk)
      toast('key restored')
    } catch (err) { toast(err.message) }
    event.target.value = ''
  })

  on('#resign-posts', 'click', async () => {
    try { await reSignOwnPosts(); toast('re-signed') } catch (err) { toast(err.message) }
  })

  on('#export-data', 'click', () => {
    download('mirmir-backup.json', JSON.stringify({
      version: 2, identity: state.identity, network: state.network, posts: state.posts,
      peers: state.peers, peerHints: state.peerHints, keys: state.keys,
      stars: [...state.stars], privateKey: state.privateJwk,
    }, null, 2))
  })

  on('#import-data', 'change', async event => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
      const data = JSON.parse(await file.text())
      if (data.version !== 2) throw new Error('old backup')
      if (!confirm('replace local data?')) return
      if (state.pendingOffer) { state.pendingOffer.channel.close(); state.pendingOffer = null }
      for (const conn of [...state.halfOpen, ...state.connections.values()]) closeConnection(conn)
      state.halfOpen.clear()
      state.connections.clear()
      state.identity = { ...DEFAULT_IDENTITY, ...data.identity }
      state.network = { ...DEFAULT_NETWORK, ...data.network }
      state.posts = Array.isArray(data.posts) ? data.posts : []
      state.peers = data.peers || {}
      state.peerHints = data.peerHints || {}
      state.keys = data.keys || {}
      state.stars = new Set(Array.isArray(data.stars) ? data.stars : [])
      state.privateJwk = data.privateKey || null
      cachedKey = null
      const values = {
        [KEYS.identity]: state.identity, [KEYS.network]: state.network, [KEYS.posts]: state.posts,
        [KEYS.peers]: state.peers, [KEYS.peerHints]: state.peerHints, [KEYS.keys]: state.keys,
        [KEYS.stars]: [...state.stars], [KEYS.privateKey]: state.privateJwk,
      }
      for (const [k, v] of Object.entries(values)) save(k, v)
      await verifyAll()
      renderSettings()
      toast('restored')
    } catch (err) { toast(err.message) }
    event.target.value = ''
  })

  on('#clear-data', 'click', () => {
    if (!confirm('clear everything in this browser?')) return
    Object.values(KEYS).forEach(k => localStorage.removeItem(k))
    location.reload()
  })

}

function download(filename, text) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.append(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

/* routing: swap pages without reloading so live connections survive */

function isRoutableLink(link) {
  if (!link || link.target === '_blank' || link.hasAttribute('download') || link.dataset.noRouter !== undefined) return false
  const href = link.getAttribute('href') || ''
  if (!href || href.startsWith('#') || href.startsWith('mailto:') || href.startsWith('tel:')) return false
  const url = new URL(href, location.href)
  return url.origin === location.origin && /\.(?:html?|php)$/.test(url.pathname)
}

async function navigate(target, push = true) {
  const url = new URL(target, location.href)
  if (url.origin !== location.origin) {
    window.open(url.href, '_blank', 'noopener')
    return
  }
  try {
    const response = await fetch(url.href, { cache: 'no-store' })
    if (!response.ok) throw new Error('page not found')
    const doc = new DOMParser().parseFromString(await response.text(), 'text/html')
    document.title = doc.title
    document.body.innerHTML = doc.body.innerHTML
    page = doc.body.dataset.page || 'feed'
    if (push) history.pushState({ page }, '', url.href)
    bindPageEvents()
    renderAll()
    const anchor = decodeURIComponent(url.hash.slice(1))
    if (anchor) document.getElementById(anchor)?.scrollIntoView()
    await processLinks()
  } catch (err) {
    toast(err.message)
  }
}

function bindGlobal() {
  window.addEventListener('beforeunload', event => {
    if (state.connections.size || state.halfOpen.size || state.pendingOffer) {
      event.preventDefault()
      event.returnValue = ''
    }
  })
  window.addEventListener('popstate', () => navigate(location.href, false))

  document.addEventListener('click', async event => {
    const link = event.target.closest('a')
    if (isRoutableLink(link)) {
      event.preventDefault()
      await navigate(link.href)
      return
    }
    const target = event.target.closest('button, a')
    if (!target) return
    if (target.dataset.disconnect) {
      closeConnection(state.connections.get(target.dataset.disconnect))
      state.connections.delete(target.dataset.disconnect)
      renderAll()
    } else if (target.dataset.clearTag !== undefined) {
      state.tag = null
      renderFeed()
    } else if (target.dataset.tag) {
      event.preventDefault()
      state.tag = target.dataset.tag
      renderFeed()
    } else if (target.dataset.filter) {
      state.verifiedOnly = target.dataset.filter === 'verified'
      state.onlyStarred = target.dataset.filter === 'starred'
      $$('[data-filter]').forEach(el => el.classList.toggle('is-active', el.dataset.filter === target.dataset.filter))
      renderFeed()
    } else if (target.dataset.star) {
      const k = target.dataset.star
      if (state.stars.has(k)) state.stars.delete(k)
      else state.stars.add(k)
      save(KEYS.stars, [...state.stars])
      renderFeed()
    }
  })
}

async function processLinks() {
  if (page !== 'peers') return
  const params = new URLSearchParams(location.search)
  const connect = params.get('connect') || params.get('invite')
  const reply = params.get('reply') || params.get('answer')
  const offer = params.get('offer') || ''
  const to = params.get('to') || ''
  try {
    if (connect) await answerConnectLink(connect, params.get('from') || '')
    else if (reply) await handleReplyLink(reply, offer, to)
  } catch (err) {
    setStatus('#signal-status', err.message, true)
  }
}

/* boot */

async function init() {
  document.documentElement.dataset.theme = load(KEYS.theme, 'light')
  bindGlobal()
  bindPageEvents()
  renderAll()
  await verifyAll()
  await processLinks()
}

init()
