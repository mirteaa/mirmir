/* WebRTC transport with link-based, refresh-safe signaling.
 * An invite link carries the offer; an answer link carries both packets. */

import { base64url, b64ToBytes, fingerprint, signData, verifyData } from './crypto.js'

const STUN = [
  'stun:stun.l.google.com:19302',
  'stun:stun1.l.google.com:19302',
  'stun:stun.cloudflare.com:3478',
]

function config(network) {
  const servers = []
  if (network.stun !== false) servers.push({ urls: STUN })
  if (network.turnUrl) {
    const turn = { urls: [network.turnUrl] }
    if (network.turnUser) turn.username = network.turnUser
    if (network.turnCredential) turn.credential = network.turnCredential
    servers.push(turn)
  }
  return { iceServers: servers }
}

export function createConnection(network, handlers = {}, info = null) {
  if (typeof RTCPeerConnection === 'undefined') {
    throw new Error('WebRTC needs https:// or localhost.')
  }
  const pc = new RTCPeerConnection(config(network))
  const conn = { pc, dc: null, info }
  pc.ondatachannel = event => {
    conn.dc = event.channel
    handlers.onChannel?.(conn, event.channel)
  }
  pc.onconnectionstatechange = () => handlers.onState?.(conn, pc.connectionState)
  return conn
}

function initiatorChannel(conn, handlers) {
  const dc = conn.pc.createDataChannel('mirmir', { ordered: true })
  conn.dc = dc
  handlers.onChannel?.(conn, dc)
}

async function waitForIce(pc, timeout = 9000) {
  if (pc.iceGatheringState === 'complete') return
  await new Promise(resolve => {
    const check = () => { if (pc.iceGatheringState === 'complete') finish() }
    const timer = setTimeout(finish, timeout)
    function finish() {
      clearTimeout(timer)
      pc.removeEventListener('icegatheringstatechange', check)
      resolve()
    }
    pc.addEventListener('icegatheringstatechange', check)
  })
}

export async function createInvite(network, identity, privateKey, handlers) {
  const conn = createConnection(network, handlers)
  initiatorChannel(conn, handlers)
  await conn.pc.setLocalDescription(await conn.pc.createOffer())
  await waitForIce(conn.pc)
  const packet = await makePacket('offer', conn.pc.localDescription.sdp, identity, privateKey)
  return { conn, packet }
}

export async function answerInvite(offer, network, info, identity, privateKey, handlers) {
  const conn = createConnection(network, handlers, info)
  await conn.pc.setRemoteDescription({ type: 'offer', sdp: offer.sdp })
  await conn.pc.setLocalDescription(await conn.pc.createAnswer())
  await waitForIce(conn.pc)
  const packet = await makePacket('answer', conn.pc.localDescription.sdp, identity, privateKey)
  return { conn, packet }
}

export async function acceptAnswer(conn, answer) {
  await conn.pc.setRemoteDescription({ type: 'answer', sdp: answer.sdp })
}

export async function completeInvite(offer, answer, network, info, handlers) {
  const conn = createConnection(network, handlers, info)
  initiatorChannel(conn, handlers)
  await conn.pc.setLocalDescription({ type: 'offer', sdp: offer.sdp })
  await conn.pc.setRemoteDescription({ type: 'answer', sdp: answer.sdp })
  return conn
}

export async function makePacket(kind, sdp, identity, privateKey) {
  const payload = {
    v: 1,
    kind,
    from: identity.fingerprint,
    name: identity.name || '',
    handle: identity.handle || '',
    publicKey: identity.publicKey,
    sdp,
  }
  return { ...payload, sig: await signData(payload, privateKey) }
}

export async function readPacket(packet) {
  if (!packet || packet.v !== 1 || !['offer', 'answer'].includes(packet.kind)) {
    throw new Error('Not a mirmir link.')
  }
  const fp = await fingerprint(packet.publicKey)
  if (!fp || fp !== packet.from) throw new Error('Key and sender ID do not match.')
  const { sig, ...payload } = packet
  if (!(await verifyData(payload, sig, packet.publicKey))) throw new Error('Link signature is invalid.')
  return { ...packet, fingerprint: fp }
}

export function encodePacket(packet) {
  return base64url(new TextEncoder().encode(JSON.stringify(packet)))
}

export function decodePacket(text) {
  const clean = String(text || '').replace(/\s/g, '')
  if (!clean) throw new Error('No link code found.')
  try {
    const b64 = clean.replace(/-/g, '+').replace(/_/g, '/')
    return JSON.parse(new TextDecoder().decode(b64ToBytes(b64.padEnd(Math.ceil(b64.length / 4) * 4, '='))))
  } catch {
    throw new Error('Link is damaged.')
  }
}

export function closeConnection(conn) {
  try { conn?.dc?.close() } catch { /* already closed */ }
  try { conn?.pc?.close() } catch { /* already closed */ }
}
