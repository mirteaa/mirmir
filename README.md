# mirmir

Peer-to-peer microblog. The static page is hosted on GitHub Pages; posts and identities stay in browsers and move over WebRTC data channels. No server, no feed, no middleman.

## pages

- `index.html` — feed
- `peers.html` — connect
- `settings.html` — identity, key, connection, data
- `peer.html?id=<fingerprint>` — one peer

## use

1. Open the site → **make account** (settings → make account).
2. peers → **create connect link** → post it anywhere.
3. Friend opens it → gets a reply link → sends it back.
4. Paste the reply link on your peers page (or open it in the same browser). Connected.

Pages swap without a reload, so connections stay live while you move between feed, peers and settings. Refreshing drops active links; `beforeunload` warns you.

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
