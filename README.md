# mirmir

Peer-to-peer microblog. The static page is hosted on GitHub Pages; posts and identities stay in browsers and move over WebRTC data channels. No server, no feed, no middleman.

## pages

- `index.html` — feed
- `peers.html` — connect
- `settings.html` — identity, key, connection, data
- `peer.html?id=<fingerprint>` — one peer

## use

1. Open the site → settings → **new key**.
2. peers → **create invite link** → send the link.
3. Friend opens it → gets an answer link → sends it back.
4. Open the answer link. Connected.

Keep the answer tab open until the other side connects. Refreshing a connected page drops the link; `beforeunload` warns you. Handshake links are self-contained, so a refresh during setup just regenerates them.

## notes

- STUN is on by default (address discovery only). Add your own TURN in settings if direct connections fail.
- Every post is signed with ECDSA P-256 and checked against the public key from the invite link.
- Links carry the public key and signature, so they can't be forged.
- Data lives in localStorage. Download backups before clearing.
- No offline delivery, no directory, no account recovery.

## local

```sh
python3 -m http.server 8765
```

Open `http://localhost:8765` in two browser profiles.
