# Murmur

A microblog that is entirely peer-to-peer. The page is static (GitHub Pages is a fine host), but **nothing you write or read goes through GitHub or any other platform**. Browsers connect directly over WebRTC data channels and exchange signed murmurs.

There is no account, no server-side feed, no database, and no relay.

```
Alice's browser  ◀── encrypted WebRTC DataChannel ──▶  Bob's browser
        │                                                   │
   localStorage                                        localStorage
```

## Why signaling is manual

WebRTC needs an initial exchange of connection details (SDP). Doing that automatically requires a signaling server — a middleman. Murmur avoids it: one person creates an invite code, the other pastes it and returns an answer code, and the first person pastes that back. You send those codes through whatever channel you already trust.

The invite code contains the sender's public key. Its signature is checked when you paste it, and the fingerprint is shown so you can compare it out of band.

## STUN and TURN

- **STUN** servers (Google's and Cloudflare's public ones are configured by default) only help each browser discover its public address. They never see your messages, your posts, or even who you're talking to.
- If both networks allow a direct path, no third party carries any data. WebRTC encrypts the data channel with DTLS.
- Some symmetric NATs and restrictive networks need a **TURN** relay. You can enter your own TURN server in Settings. TURN *does* carry your traffic, so only use one you trust. Leave it empty for a pure direct connection.
- Public STUN can be switched off in Settings; direct/local connections still work without it.

## Get started

1. Put these files on any static host. For GitHub Pages: push to a repo, then **Settings → Pages → Deploy from a branch → main / root**.
2. Open the page over `https://` (or `localhost`). Crypto and WebRTC require a secure context.
3. In **Settings**, enter a name/handle and click **Generate new key**. Download an encrypted key backup with a passphrase.
4. Go to **Peers**:
   - Click **Create invite**, copy the code, and send it to a friend.
   - They paste it into the code box, click **Answer pasted invite**, and send the answer back.
   - Paste the answer and click **Complete connection**.
5. Write a murmur. It is signed, saved on your device, and sent to every connected peer immediately.
6. Share your fingerprint through a channel you trust so friends can confirm it's really you.

Connections last only while the page is open. After a reload, exchange invite codes again. Murmurs that were already received stay on your device.

## What each peer stores

Everything is in that browser's `localStorage`:

- your signing key (private JWK), your identity, and public keys of peers you've met;
- all murmurs you wrote or received, each with its signature;
- your connections' identities, peer hints shared by friends, and locally starred posts;
- theme and connection preferences.

**Download backup** produces one JSON file containing all of it, including the private key. Store it encrypted. **Import backup** restores it. **Clear local data** removes everything from this browser.

## Verification model

- Identity is an **ECDSA P-256** keypair generated in the browser. Your peer ID is the SHA-256 fingerprint of your canonical public JWK.
- Every murmur is signed over `id`, `author`, `text`, `createdAt`, `replyTo` and `tags`. The signature travels with the post and is verified against the public key received in the invite.
- Invite/answer codes and peer-list messages are signed too, so someone can't claim another peer's ID without its private key.
- Profiles are self-signed. Changing your name or avatar doesn't require a new key; changing your key gives you a new fingerprint, so friends need a fresh invite.
- The **Verified** timeline filter shows only posts with a valid signature from a known key.

This proves continuity of a key, not that a key belongs to a particular human. Compare fingerprints out of band for that. It cannot protect against someone who controls your browser or your device.

## Limitations, honestly

- **No offline delivery.** If your friend is offline, your murmur stays on your device; it syncs only when you establish a connection.
- **No global directory.** You build your network by exchanging invites. Connected peers share the names/fingerprints of people they know, but introductions still need a direct invite.
- **No automatic reconnect** after a reload. WebRTC sessions are in memory, not persisted.
- **Direct connections can fail** on some NATs without TURN. Murmur reports failed connections instead of silently routing through a service.
- **One pending invite at a time.** Complete or cancel it before starting another.
- **No moderation or account recovery.** Losing your private key means losing that identity. Starred posts are local-only.

## Local development

No build step:

```sh
python3 -m http.server 8765
```

Open `http://localhost:8765` in two browser profiles and connect them using the invite/answer flow. Swap `8765` for any free port. To test NAT behaviour, use two machines or two browsers on different networks.

## Files

- `index.html` — the whole app shell
- `styles.css` — light/dark styling
- `js/app.js` — UI, storage, verification, signing flow
- `js/net.js` — WebRTC connection setup and invite codes
- `js/crypto.js` — Web Crypto signing, fingerprints, encrypted backups
- `js/store.js` — localStorage helpers and defaults
