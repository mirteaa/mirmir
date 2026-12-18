import { KEYS, DEFAULT_IDENTITY, DEFAULT_NETWORK, load, save, uid } from './store.js'
import {
  createKey, fingerprint, shortFingerprint, publicFromPrivate, importPrivate,
  signPost, signProfile, signData, verifyData, verifyPost as verifyPostSig,
  verifyProfile, encryptKey, decryptKey,
} from './crypto.js'
import {
  createConnection, openInitiatorChannel, finishOffer, finishAnswer, completeOffer,
  makePacket, readPacket, encodePacket, decodePacket, closeConnection,
} from './net.js'

const $ = selector => document.querySelector(selector)
const $$ = selector => [...document.querySelectorAll(selector)]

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
  pending: null,
  onlyStarred: false,
  verifiedOnly: false,
  tag: null,
  peerView: null,
  view: 'timeline',
}

const myId = () => state.identity.fingerprint || 'local'
const postKey = post => `${post.author}|${post.id}`
let cachedKeyPromise = null

async function key() {
  if (!state.privateJwk) throw new Error('Generate a signing key in Settings first.')
  if (!cachedKeyPromise) cachedKeyPromise = importPrivate(state.privateJwk)
  return cachedKeyPromise
}

/* ---------- small helpers ---------- */

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, char => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;',
  })[char])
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
  return 'just now'
}

function toast(message) {
  const el = $('#toast')
  el.textContent = message
  el.hidden = false
  clearTimeout(toast.timer)
  toast.timer = setTimeout(() => { el.hidden = true }, 4500)
}

function setStatus(selector, message, isError = false) {
  const el = $(selector)
  if (!el) return
  el.textContent = message
  el.classList.toggle('has-error', isError)
}

function setSignalStatus(message, isError = false) {
  setStatus('#signal-status', message, isError)
}

async function copy(text, label) {
  try {
    await navigator.clipboard.writeText(text)
    toast(`${label} copied.`)
  } catch {
    toast('Clipboard unavailable — select and copy it manually.')
  }
}

function initials(name) {
  return String(name || '?').trim().slice(0, 2).toUpperCase() || '?'
}

function avatar(profile, large = false) {
  const cls = `avatar${large ? ' avatar-large' : ''}`
  if (profile?.avatar && /^https?:\/\//.test(profile.avatar)) {
    return `<img class="${cls}" src="${esc(profile.avatar)}" alt="" loading="lazy">`
  }
  return `<span class="${cls}" aria-hidden="true">${esc(initials(profile?.name || profile?.handle))}</span>`
}

function shortId(author) {
  if (author === myId()) return state.identity.handle ? `@${state.identity.handle}` : 'you'
  const peer = state.peers[author]
  if (peer?.handle) return `@${peer.handle}`
  return shortFingerprint(author)
}

/* ---------- verification ---------- */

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
  for (const jwk of keys) {
    if (await verifyPostSig(post, jwk)) return 'verified'
  }
  return 'invalid'
}

async function verifyAll() {
  await Promise.all(state.posts.map(async post => {
    state.verification.set(postKey(post), await verifyOne(post))
  }))
  renderAll()
}

const BADGES = {
  verified: ['✓ Verified', 'is-verified'],
  unsigned: ['Unsigned', ''],
  invalid: ['⚠ Bad signature', 'is-warning'],
  nokey: ['No key', ''],
  error: ['Not checked', ''],
}

function badge(status) {
  const [label, cls] = BADGES[status] || BADGES.error
  return `<span class="verify-badge ${cls}">${label}</span>`
}

/* ---------- rendering ---------- */

function renderPost(post) {
  const mine = post.author === myId()
  const profile = mine ? state.identity : state.peers[post.author]
  const name = mine ? (state.identity.name || 'You') : (profile?.name || shortId(post.author))
  const handle = mine ? (state.identity.handle ? `@${state.identity.handle}` : 'you') : shortId(post.author)
  const status = state.verification.get(postKey(post)) || 'error'
  const key = postKey(post)
  const isStarred = state.stars.has(key)
  const reply = post.replyTo
    ? `<div class="reply-to">↳ replying to <a href="#post-${esc(post.replyTo)}">${esc(String(post.replyTo).slice(0, 24))}</a></div>`
    : ''

  return `<article class="post" id="post-${esc(post.id)}">
    <div class="post-head">
      ${avatar(profile)}
      <div class="post-author">
        <a class="author-link" href="#/peer/${encodeURIComponent(post.author)}">
          <span class="author-name">${esc(name)}</span>
        </a>
        <div><span class="author-handle">${esc(handle)}</span><span class="post-time">${esc(timeAgo(post.createdAt))}</span></div>
      </div>
      <span class="spacer"></span>
      ${badge(status)}
    </div>
    ${reply}
    <p class="post-body">${linkify(post.text)}</p>
    <div class="post-foot">
      <button class="star-button ${isStarred ? 'is-starred' : ''}" type="button" data-star="${esc(key)}"
        aria-pressed="${isStarred}" title="Star locally">${isStarred ? '★' : '☆'} <span>${isStarred ? 'Starred' : 'Star'}</span></button>
      ${post.tags?.length ? post.tags.map(tag => `<a href="#" class="pill pill-outline" data-tag="#${esc(tag)}">#${esc(tag)}</a>`).join('') : ''}
      <span class="spacer"></span>
      <span class="small muted">${mine ? 'on this device' : 'received via WebRTC'}</span>
    </div>
  </article>`
}

function visiblePosts() {
  let posts = [...state.posts].sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
  if (state.onlyStarred) posts = posts.filter(post => state.stars.has(postKey(post)))
  if (state.verifiedOnly) posts = posts.filter(post => state.verification.get(postKey(post)) === 'verified')
  if (state.tag) posts = posts.filter(post =>
    post.tags?.some(tag => `#${tag.toLowerCase()}` === state.tag.toLowerCase()) ||
    post.text.toLowerCase().includes(state.tag.toLowerCase()))
  return posts
}

function renderTimeline() {
  const banner = $('#tag-banner')
  if (state.tag) {
    banner.hidden = false
    banner.innerHTML = `Showing <strong>${esc(state.tag)}</strong> <button class="button button-ghost button-small" type="button" data-clear-tag>Clear</button>`
  } else {
    banner.hidden = true
  }

  const posts = visiblePosts()
  $('#timeline-status').textContent =
    `${posts.length} murmur${posts.length === 1 ? '' : 's'} stored · ${state.connections.size} live connection${state.connections.size === 1 ? '' : 's'}`

  $('#timeline').innerHTML = posts.length
    ? posts.map(renderPost).join('')
    : `<div class="empty"><strong>Nothing here yet</strong>Write a murmur, or connect to a peer and exchange invites.</div>`
}

function renderSide() {
  $('#side-peer-count').textContent = String(state.connections.size)
  $('#side-post-count').textContent = String(state.posts.length)
  const name = state.identity.name || state.identity.handle
  $('#side-identity').innerHTML = state.identity.fingerprint
    ? `Posting as <strong>${esc(name || shortFingerprint(myId()))}</strong>.`
    : 'Generate a key in Settings to get started.'
  $('#my-fingerprint').textContent = shortFingerprint(myId())
}

function connectionState(id) {
  const conn = state.connections.get(id)
  if (!conn) return 'Offline'
  if (conn.dc?.readyState === 'open') return 'Connected'
  return conn.pc.connectionState || 'Connecting'
}

function peerRow(peer, connected) {
  return `<div class="peer-row">
    ${avatar(peer)}
    <div class="peer-info">
      <span class="peer-name">${esc(peer.name || shortFingerprint(peer.fingerprint))} ${peer.handle ? `<span class="muted">@${esc(peer.handle)}</span>` : ''}</span>
      <span class="peer-url">${esc(shortFingerprint(peer.fingerprint))}</span>
    </div>
    <div class="peer-actions">
      <span class="pill ${connected ? 'is-verified' : 'pill-outline'}">${esc(connectionState(peer.fingerprint))}</span>
      ${connected ? `<button class="button button-danger button-small" type="button" data-disconnect="${esc(peer.fingerprint)}">Disconnect</button>` : ''}
      <a class="button button-ghost button-small" href="#/peer/${encodeURIComponent(peer.fingerprint)}">View</a>
    </div>
  </div>`
}

function renderPeers() {
  const peers = Object.values(state.peers)
  $('#peer-list').innerHTML = peers.length
    ? peers.map(peer => peerRow(peer, state.connections.has(peer.fingerprint))).join('')
    : '<div class="empty"><strong>No peers yet</strong>Create an invite above and share the code.</div>'

  const hints = Object.values(state.peerHints).filter(hint => !state.peers[hint.id])
  $('#peer-hints').innerHTML = hints.length
    ? hints.map(hint => `<div class="peer-row">
        ${avatar(hint)}
        <div class="peer-info">
          <span class="peer-name">${esc(hint.name || shortFingerprint(hint.id))}</span>
          <span class="peer-url">${esc(shortFingerprint(hint.id))}</span>
        </div>
        <span class="small muted">Ask for an invite</span>
      </div>`).join('')
    : '<p class="small muted">No introductions yet.</p>'
}

function renderPeerView() {
  const peer = state.peers[state.peerView]
  if (!peer) {
    $('#peer-header').innerHTML = '<div class="empty"><strong>Unknown peer</strong>You have not connected with this fingerprint.</div>'
    $('#peer-feed').innerHTML = ''
    setStatus('#peer-status', '', true)
    return
  }
  const connected = state.connections.has(peer.fingerprint)
  $('#peer-header').innerHTML = `<div class="card profile-card">
    ${avatar(peer, true)}
    <div class="profile-info">
      <h1>${esc(peer.name || shortFingerprint(peer.fingerprint))}</h1>
      <div class="handle">${peer.handle ? `@${esc(peer.handle)} · ` : ''}<span class="muted">${esc(shortFingerprint(peer.fingerprint))}</span></div>
      ${peer.bio ? `<p class="bio">${esc(peer.bio)}</p>` : ''}
      <p class="small muted">Key: <code>${esc(shortFingerprint(peer.fingerprint))}</code></p>
      <p class="small">${connected ? 'Connected right now' : 'Offline — messages are stored locally'}</p>
    </div>
  </div>`
  const posts = state.posts
    .filter(post => post.author === peer.fingerprint)
    .sort((a, b) => String(b.createdAt).localeCompare(String(a.createdAt)))
  setStatus('#peer-status', `${posts.length} murmurs from this peer`)
  $('#peer-feed').innerHTML = posts.length ? posts.map(renderPost).join('') : '<div class="empty">No murmurs received yet.</div>'
}

function renderSettings() {
  const form = $('#identity-form')
  for (const field of ['handle', 'name', 'bio', 'avatar']) {
    form.elements[field].value = state.identity[field] || ''
  }
  const net = $('#network-form')
  $('#stun-enabled').checked = state.network.stun !== false
  for (const field of ['turnUrl', 'turnUser', 'turnCredential']) {
    net.elements[field].value = state.network[field] || ''
  }
  $('#key-status').innerHTML = state.privateJwk && state.identity.fingerprint
    ? `<strong>Your signing key is ready.</strong><br><span class="muted">Fingerprint:</span>
       <code>${esc(shortFingerprint(state.identity.fingerprint))}</code>`
    : '<strong>No signing key yet.</strong> Generate one so peers can verify your murmurs.'
}

function renderAll() {
  renderTimeline()
  renderSide()
  renderPeers()
  if (state.view === 'peer') renderPeerView()
  if (state.view === 'settings') renderSettings()
}

/* ---------- transport ---------- */

const handlers = {
  onChannel: (conn, dc) => {
    dc.onopen = async () => {
      registerPeer(conn)
      setSignalStatus(`Connected to ${conn.info?.name || shortFingerprint(conn.info?.fingerprint)}.`)
      await send(conn, 'hello', {
        profile: await publicProfile(),
        posts: state.posts.filter(post => post.author === myId()),
      })
      await send(conn, 'peers', { peers: Object.values(state.peers).map(peer => ({
        id: peer.fingerprint, name: peer.name, handle: peer.handle,
      })) })
    }
    dc.onmessage = event => handleMessage(conn, event.data)
    dc.onclose = () => {
      if (conn.info) state.connections.delete(conn.info.fingerprint)
      renderAll()
    }
  },
  onState: (conn, value) => {
    if (['failed', 'disconnected', 'closed'].includes(value) && conn.info) {
      state.connections.delete(conn.info.fingerprint)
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
    name: state.identity.name || '',
    handle: state.identity.handle || '',
    bio: state.identity.bio || '',
    avatar: state.identity.avatar || '',
    publicKey: state.identity.publicKey,
    fingerprint: myId(),
  }
  if (state.privateJwk) profile.signature = await signProfile(profile, await key())
  return profile
}

function infoFrom(packet) {
  return {
    id: packet.fingerprint,
    fingerprint: packet.fingerprint,
    name: packet.name,
    handle: packet.handle,
    publicKey: packet.publicKey,
  }
}

function registerPeer(conn) {
  const info = conn.info
  if (!info?.fingerprint || !info.publicKey) return
  const previous = state.peers[info.fingerprint] || {}
  const peer = { ...previous, ...info, lastSeen: new Date().toISOString(), history: previous.history || [] }
  if (previous.publicKey && previous.fingerprint === info.fingerprint) {
    peer.history = [...peer.history, previous.publicKey]
  }
  state.peers[info.fingerprint] = peer
  state.keys[info.fingerprint] = info.publicKey
  state.connections.set(info.fingerprint, conn)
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
        Object.assign(peer, {
          name: profile.name || peer.name,
          handle: profile.handle || peer.handle,
          bio: profile.bio || '',
          avatar: profile.avatar || '',
        })
      }
    }
    save(KEYS.peers, state.peers)
    mergePosts(msg.payload?.posts, msg.from)
    renderAll()
  } else if (msg.t === 'post') {
    mergePosts([msg.payload?.post], msg.from)
  } else if (msg.t === 'posts') {
    mergePosts(msg.payload?.posts, msg.from)
  } else if (msg.t === 'peers') {
    let changed = false
    for (const hint of msg.payload?.peers || []) {
      if (!hint?.id || hint.id === myId() || state.peers[hint.id] || state.peerHints[hint.id]) continue
      state.peerHints[hint.id] = { id: hint.id, name: hint.name, handle: hint.handle }
      changed = true
    }
    if (changed) {
      save(KEYS.peerHints, state.peerHints)
      renderPeers()
    }
  }
}

function mergePosts(posts, expectedAuthor) {
  if (!Array.isArray(posts)) return
  const byKey = new Map(state.posts.map(post => [postKey(post), post]))
  let changed = false
  for (const post of posts) {
    if (!post || typeof post !== 'object' || post.author !== expectedAuthor) continue
    if (!post.id || typeof post.text !== 'string' || !post.createdAt) continue
    const key = postKey(post)
    if (byKey.has(key)) continue
    byKey.set(key, post)
    changed = true
  }
  if (!changed) return
  state.posts = [...byKey.values()]
  save(KEYS.posts, state.posts)
  verifyAll()
}

/* ---------- signaling flow ---------- */

function closePending() {
  if (!state.pending) return
  closeConnection(state.pending.conn)
  state.pending = null
}

function requireIdentity() {
  if (!state.privateJwk || !state.identity.publicKey) {
    throw new Error('Generate a signing key in Settings before connecting.')
  }
}

async function startOffer() {
  requireIdentity()
  closePending()
  setSignalStatus('Creating invite…')
  const conn = createConnection(state.network, handlers)
  openInitiatorChannel(conn, handlers)
  state.pending = { role: 'initiator', conn }
  const sdp = await finishOffer(conn)
  const packet = await makePacket('offer', sdp, state.identity, await key())
  $('#signal-output').value = encodePacket(packet)
  setSignalStatus('Invite ready. Send this code to a friend, paste their answer, then click Complete connection.')
}

async function answerOffer() {
  requireIdentity()
  const offer = await readPacket(decodePacket($('#signal-input').value))
  closePending()
  setSignalStatus('Preparing answer…')
  const conn = createConnection(state.network, handlers)
  conn.info = infoFrom(offer)
  state.pending = { role: 'answerer', conn }
  const sdp = await finishAnswer(conn, offer.sdp)
  const packet = await makePacket('answer', sdp, state.identity, await key())
  $('#signal-output').value = encodePacket(packet)
  setSignalStatus('Answer ready. Send this code back to the person who invited you.')
}

async function completeAnswer() {
  requireIdentity()
  if (state.pending?.role !== 'initiator') throw new Error('Create an invite first, then paste the answer here.')
  const answer = await readPacket(decodePacket($('#signal-input').value))
  state.pending.conn.info = infoFrom(answer)
  setSignalStatus('Connecting…')
  await completeOffer(state.pending.conn, answer.sdp)
}

/* ---------- posts and keys ---------- */

async function addPost(text) {
  const body = text.trim()
  if (!body) return
  const post = {
    id: uid(),
    author: myId(),
    text: body,
    createdAt: new Date().toISOString(),
    replyTo: null,
    tags: [...new Set((body.match(/#[\p{L}\p{N}_-]+/gu) || []).map(tag => tag.slice(1)))].slice(0, 10),
  }
  post.sig = await signPost(post, await key())
  state.posts.push(post)
  save(KEYS.posts, state.posts)
  await verifyAll()

  let sent = 0
  for (const conn of state.connections.values()) {
    if (await send(conn, 'post', { post })) sent++
  }
  toast(sent ? `Murmur saved and sent to ${sent} peer${sent === 1 ? '' : 's'}.` : 'Murmur saved locally. It will sync when you connect.')
}

async function reSignOwnPosts() {
  const k = await key()
  for (const post of state.posts) {
    if (post.author === myId()) post.sig = await signPost(post, k)
  }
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
  if (oldId && oldId !== state.identity.fingerprint) {
    closePending()
    for (const conn of state.connections.values()) closeConnection(conn)
    state.connections.clear()
  }
  save(KEYS.privateKey, state.privateJwk)
  save(KEYS.keys, state.keys)
  save(KEYS.identity, state.identity)
  cachedKeyPromise = null
  await reSignOwnPosts()
  renderSettings()
}

/* ---------- routing ---------- */

function route() {
  const hash = location.hash.replace(/^#\/?/, '')
  let active = 'timeline'
  if (hash.startsWith('peer/')) {
    active = 'peer'
    try { state.peerView = decodeURIComponent(hash.slice(5)) } catch { state.peerView = '' }
  } else if (hash === 'discover') active = 'discover'
  else if (hash === 'settings') active = 'settings'
  state.view = active

  $$('.view').forEach(view => { view.hidden = view.id !== `view-${active}` })
  $$('[data-nav]').forEach(link => link.classList.toggle('is-active', link.dataset.nav === active))
  if (active === 'peer') renderPeerView()
  if (active === 'settings') renderSettings()
  if (active === 'discover') renderPeers()
}

/* ---------- events ---------- */

function bindEvents() {
  window.addEventListener('hashchange', route)

  $('#theme-toggle').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark'
    document.documentElement.dataset.theme = next
    save(KEYS.theme, next)
  })

  const dialog = $('#compose-dialog')
  const openCompose = () => { dialog.showModal(); $('#compose-text').focus() }
  $('#compose-open').addEventListener('click', openCompose)
  $('#compose-prompt-button').addEventListener('click', openCompose)
  $('#compose-close').addEventListener('click', () => dialog.close())
  $('#compose-text').addEventListener('input', event => {
    $('#char-count').textContent = `${280 - event.target.value.length} left`
  })
  $('#compose-form').addEventListener('submit', async event => {
    event.preventDefault()
    const text = $('#compose-text').value
    dialog.close()
    $('#compose-text').value = ''
    $('#char-count').textContent = '280 left'
    try { await addPost(text) } catch (err) { toast(err.message) }
  })

  for (const [id, fn] of [['start-offer', startOffer], ['answer-offer', answerOffer], ['complete-answer', completeAnswer]]) {
    $(`#${id}`).addEventListener('click', async () => {
      try { await fn() } catch (err) { setSignalStatus(err.message || String(err), true) }
    })
  }
  $('#copy-signal').addEventListener('click', () => copy($('#signal-output').value, 'Code'))
  $('#copy-my-id').addEventListener('click', () => copy(state.identity.fingerprint, 'Fingerprint'))

  $('#identity-form').addEventListener('submit', async event => {
    event.preventDefault()
    const form = event.target
    for (const field of ['handle', 'name', 'bio', 'avatar']) {
      state.identity[field] = form.elements[field].value.trim()
    }
    save(KEYS.identity, state.identity)
    renderAll()
    toast('Identity saved. Use “Share update with peers” to send it.')
  })

  $('#broadcast-profile').addEventListener('click', async () => {
    try {
      const profile = await publicProfile()
      let sent = 0
      for (const conn of state.connections.values()) if (await send(conn, 'hello', { profile, posts: [] })) sent++
      toast(sent ? `Profile shared with ${sent} peer${sent === 1 ? '' : 's'}.` : 'No connected peers to share with.')
    } catch (err) { toast(err.message) }
  })

  $('#network-form').addEventListener('submit', event => {
    event.preventDefault()
    const form = event.target
    state.network.stun = $('#stun-enabled').checked
    for (const field of ['turnUrl', 'turnUser', 'turnCredential']) {
      state.network[field] = form.elements[field].value.trim()
    }
    save(KEYS.network, state.network)
    toast('Connection settings saved. New invites will use them.')
  })

  $('#generate-key').addEventListener('click', async () => {
    if (state.privateJwk && !confirm('Replace your key? Your fingerprint changes and current connections will close.')) return
    try {
      const material = await createKey()
      await setNewKey(material.privateJwk)
      toast('New key created. Share your new fingerprint with your friends.')
    } catch (err) { toast(err.message) }
  })

  $('#download-key').addEventListener('click', async () => {
    try {
      const blob = await encryptKey(state.privateJwk, $('#key-passphrase').value)
      const text = JSON.stringify(blob, null, 2)
      const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
      const link = document.createElement('a')
      link.href = url
      link.download = 'murmur-key-backup.json'
      document.body.append(link)
      link.click()
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 1000)
      toast('Encrypted key backup downloaded. Keep the passphrase separate.')
    } catch (err) { toast(err.message) }
  })

  $('#restore-key').addEventListener('change', async event => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
      const jwk = await decryptKey(JSON.parse(await file.text()), $('#key-passphrase').value)
      await setNewKey(jwk)
      toast('Key restored. Share your fingerprint again so peers can verify it.')
    } catch (err) { toast(err.message || String(err)) }
    event.target.value = ''
  })

  $('#resign-posts').addEventListener('click', async () => {
    try {
      await reSignOwnPosts()
      toast('Your local murmurs were re-signed.')
    } catch (err) { toast(err.message) }
  })

  $('#export-data').addEventListener('click', () => {
    const backup = {
      version: 2,
      exportedAt: new Date().toISOString(),
      identity: state.identity,
      network: state.network,
      posts: state.posts,
      peers: state.peers,
      peerHints: state.peerHints,
      keys: state.keys,
      stars: [...state.stars],
      privateKey: state.privateJwk,
      note: 'privateKey can sign as you. Keep this backup encrypted at rest.',
    }
    const text = JSON.stringify(backup, null, 2)
    const url = URL.createObjectURL(new Blob([text], { type: 'application/json' }))
    const link = document.createElement('a')
    link.href = url
    link.download = 'murmur-backup.json'
    document.body.append(link)
    link.click()
    link.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  })

  $('#import-data').addEventListener('change', async event => {
    const file = event.target.files?.[0]
    if (!file) return
    try {
      const data = JSON.parse(await file.text())
      if (data.version !== 2) throw new Error('This backup is from an older version.')
      if (!confirm('Replace local posts, peers, stars and signing key with this backup?')) return
      for (const conn of state.connections.values()) closeConnection(conn)
      state.connections.clear()
      state.identity = { ...DEFAULT_IDENTITY, ...data.identity }
      state.network = { ...DEFAULT_NETWORK, ...data.network }
      state.posts = Array.isArray(data.posts) ? data.posts : []
      state.peers = data.peers && typeof data.peers === 'object' ? data.peers : {}
      state.peerHints = data.peerHints && typeof data.peerHints === 'object' ? data.peerHints : {}
      state.keys = data.keys && typeof data.keys === 'object' ? data.keys : {}
      state.stars = new Set(Array.isArray(data.stars) ? data.stars : [])
      state.privateJwk = data.privateKey || null
      cachedKeyPromise = null
      const values = {
        [KEYS.identity]: state.identity,
        [KEYS.network]: state.network,
        [KEYS.posts]: state.posts,
        [KEYS.peers]: state.peers,
        [KEYS.peerHints]: state.peerHints,
        [KEYS.keys]: state.keys,
        [KEYS.stars]: [...state.stars],
        [KEYS.privateKey]: state.privateJwk,
      }
      for (const [key, value] of Object.entries(values)) save(key, value)
      await verifyAll()
      renderSettings()
      toast('Backup restored.')
    } catch (err) {
      toast(err.message || String(err))
    }
    event.target.value = ''
  })

  $('#clear-data').addEventListener('click', () => {
    if (!confirm('Delete all local Murmur data from this browser? Peers keep whatever you already sent them.')) return
    Object.values(KEYS).forEach(key => localStorage.removeItem(key))
    location.reload()
  })

  document.addEventListener('click', async event => {
    const target = event.target.closest('button, a')
    if (!target) return
    if (target.dataset.disconnect) {
      const id = target.dataset.disconnect
      closeConnection(state.connections.get(id))
      state.connections.delete(id)
      renderAll()
      toast('Disconnected.')
    } else if (target.dataset.clearTag !== undefined) {
      state.tag = null
      renderTimeline()
    } else if (target.dataset.tag) {
      event.preventDefault()
      state.tag = target.dataset.tag
      renderTimeline()
    } else if (target.dataset.filter) {
      state.verifiedOnly = target.dataset.filter === 'verified'
      state.onlyStarred = target.dataset.filter === 'starred'
      $$('[data-filter]').forEach(el => el.classList.toggle('is-active', el.dataset.filter === target.dataset.filter))
      renderTimeline()
    } else if (target.dataset.star) {
      const key = target.dataset.star
      if (state.stars.has(key)) state.stars.delete(key)
      else state.stars.add(key)
      save(KEYS.stars, [...state.stars])
      renderTimeline()
    }
  })
}

/* ---------- boot ---------- */

async function init() {
  document.documentElement.dataset.theme = load(KEYS.theme, 'light')
  bindEvents()
  route()
  await verifyAll()
}

init()
