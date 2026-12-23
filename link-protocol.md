# Link protocol

Link lets the Tarrasmart AI Code Android app and the desktop connector `tarra-link` find each other, pair, authenticate
and talk end to end. A server in the middle can route bytes. It cannot read or change them.

This document is the full wire specification. It is written so that an outsider can build an interoperable app or
connector. Test vectors live in the `tarra-link` repository under `internal/linknoise/testdata/`. Both the Kotlin and
the Go implementation must produce identical bytes for every vector.

Protocol version: **1.0**. All names, labels and strings below are fixed.

Parts:

| Part | Role |
|---|---|
| The app | Android client. Runs Link on the phone or tablet |
| The connector | `tarra-link`, a Go program on a computer |
| The control plane | A Cloudflare Worker with HTTP routes and Durable Objects. Authenticates devices, keeps the signed device list, hosts signalling rooms and the relay |
| The signalling room | A Durable Object room where devices exchange signed, encrypted envelopes (section 3) |
| The relay | A Durable Object that forwards Noise ciphertext when no direct path works (section 4) |

Contents: 1 Conventions, 2 Control plane routes used, 3 Signalling, 4 Relay, 5 Keys and IDs, 6 The device list,
7 Pairing, 8 Session handshake and path order, 9 Transport and the mux frame, 10 Control messages, 11 Shares,
12 Terminal streams, 13 File transfer, 14 Port forward, 15 Rotation, revocation and recovery, 16 Error codes,
17 Limits.

---

## 1. Conventions

### 1.1 Encodings

| Thing | Encoding | Example |
|---|---|---|
| Binary in JSON (keys, signatures, ciphertext, hashes) | base64url without padding (RFC 4648 section 5) | `"MCowBQYDK2VwAyEA..."` |
| Account ID, device ID, share ID, request IDs | 16 random bytes, Crockford base32, lowercase, 26 characters. Accepted only in this canonical lowercase form | `"01jd8x4m2q7c9v3k5t6w8y0zab"` |
| Times in JSON | Unix milliseconds, integer | `1795400000000` |
| Ed25519 public key, signature | 32 bytes, 64 bytes (RFC 8032) | |
| X25519 public key | 32 bytes (RFC 7748) | |
| Hash | SHA-256, 32 bytes | |
| Canonical JSON for signing | RFC 8785 (JCS). Signed documents use only strings, integers, booleans, arrays and objects. No floats | |

Byte layouts are big-endian unless a field says otherwise. Where a raw device ID is needed in a byte string, it is the
16 bytes behind the 26-character form. JSON examples use realistic but fake values. Clients ignore unknown JSON
fields unless a rule says to refuse them.

### 1.2 Signing rule

For every signed JSON document:

```
sig = Ed25519(sk, context || 0x00 || JCS(document without "sig"))
```

`context` is the ASCII label named with the document. There is one label per document type, so a signature cannot be
replayed as another type. Unless a rule says otherwise, a signed document signs all received fields except `sig` (and
`oldSig` where it exists).

Labels used in this document:

| Label | Document |
|---|---|
| `tarra-link/envelope/v1` | Signalling envelope (3.4), and the HPKE `info` prefix |
| `tarra-link/noise-binding/v1` | Noise-key binding (5.2) |
| `tarra-link/device-list/v1` | Device-list entry (6) |
| `tarra-link/recovery-key/v1` | Recovery-key signature (6) |
| `tarra-link/grant/v1` | Share grant (11.1) |

### 1.3 Control plane base and authentication

The app reads the control plane base address from its signed configuration. The connector takes it from its settings.
Routes are under the path prefix `/v1`. Request and answer bodies are JSON (`Content-Type: application/json;
charset=utf-8`). Over HTTPS only (TLS 1.2 or later).

A device authenticates to the control plane with a **device token**: a bearer token (`Authorization: Bearer <token>`)
valid for 1 hour, issued after the device signs a one-time challenge with its identity key. Its claims name the account,
the device, the plan (`free` or `pro`) and whether the device is in the signed device list. The token is opaque to
clients. A device whose token expires asks for a new one. After a plan change the device asks for a new token.

Link needs the Pro plan for the account room, pairing rooms, relay and TURN. Share rooms admit Free members.

### 1.4 Control plane errors

Every error answer has this body:

```json
{
  "error": {
    "code": "rate_limited",
    "message": "Too many requests. Try again later.",
    "retryAfterMs": 60000,
    "requestId": "01jd8x9a3m5c0v1k2t3w4y5zqr"
  }
}
```

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `bad_request` | Body fails the schema, or a field is out of range |
| 401 | `unauthenticated` | Missing, expired or invalid token |
| 403 | `plan_required` | The route needs Pro |
| 403 | `not_member` | The device or account is not allowed in this room, share or list |
| 403 | `device_removed` | The device is removed or blocked |
| 403 | `different_account` | Pairing room created by another account |
| 404 | `not_found` | No such share, ticket, room or device |
| 409 | `conflict` | The request clashes with stored state, for example a device ID already registered under another account |
| 409 | `list_conflict` | Device-list version is not the next one |
| 409 | `device_limit` | The account list already holds 10 devices |
| 410 | `expired` | Pairing room, share, ticket or challenge expired |
| 410 | `account_deleted` | The account was deleted |
| 413 | `too_large` | Body over the cap |
| 422 | `bad_signature` | A signature or a device-list chain does not verify |
| 429 | `rate_limited` | A limit was hit; `retryAfterMs` is set |
| 429 | `relay_cap` | The account used today's relay allowance |
| 429 | `relay_busy` | The global daily relay budget passed 80 % of its limit, so no new relay session is created. Signalling, pairing and wakes still work |
| 503 | `capacity` | The service sheds load; `retryAfterMs` is set |
| 500 | `internal` | Anything else |

`Retry-After` (seconds) is also sent on 429 and 503. Errors never echo input.

### 1.5 Limits that apply to every device

| Scope | Limit |
|---|---|
| Control plane request body | 16 KB, except 64 KB for appending a device-list entry |
| Signalling messages | 60 per minute per socket, 16 KB each |
| Pairing rooms | 10 per hour per account; each room lives 5 min |
| Wake pushes | 30 per hour per target device |
| Relay | 60 min and 1 GB per account per UTC day; a trial account gets 30 min and 500 MB |
| Other authenticated routes | 120 per minute per account |

---

## 2. Control plane routes used

Link calls these routes. Their full request and answer shapes are the control plane's own interface; this document
specifies what the Link side needs from them.

| Route | Auth | Use |
|---|---|---|
| `POST /v1/devices/register` | Account session | Registers a device's public keys: `deviceId`, `kind` (`phone`, `tablet`, `computer`), `identityKey`, the whole signed `binding` (5.2), `protocol` `{major, minor}`, `client` (`app` or `connector`). A device that is registered but not in the signed list is `guest`; pairing makes it `listed`. Errors: `409 conflict`, `422 bad_signature` |
| `POST /v1/device/challenge`, `POST /v1/device/token` | Identity-key signature | The device token (1.3) |
| `GET /v1/devices?from=<version>` | Device token | The account's signed device-list chain from a version (section 6) |
| `POST /v1/devices` | Device token (listed) | Append a device-list entry (section 6). Errors: `409 list_conflict`, `409 device_limit`, `403 plan_required`, `422 bad_signature` |
| `POST /v1/devices/revoke` | Device token (listed) | Remove a device with a signed `remove` entry |
| `POST /v1/devices/reset`, `DELETE /v1/devices/reset` | Account session; device token | Start over (15) and cancel it |
| `GET /v1/signal` (WebSocket) | Device token | Join a signalling room (section 3) |
| `POST /v1/wake` | Device token | Ask for a wake push to a device of the same account or share |
| `POST /v1/relay`, `GET /v1/relay/{ticket}` (WebSocket) | Device token, Pro | Relay tickets and sessions (section 4) |
| `POST /v1/shares`, `.../join`, `.../approve`, `.../revoke` | Device token | Share records (section 11) |

The device-list upload uses compare-and-swap: it names `expectedVersion`, and anything but the current version + 1 is
`409 list_conflict`.

---

## 3. Signalling

### 3.1 Rooms

| Room | Name | Who may join | Lifetime |
|---|---|---|---|
| Account room | `account:<accountId>` | Listed devices of the account | While the account exists; hibernates when idle |
| Share room | `share:<shareId>` | The sharing device; member devices after approval; requesters for their own request only | Until the share ends or expires |
| Pairing room | `pair:<roomHash>` where `roomHash = hex(SHA-256("tarra-link/pair-room/v1" \|\| secret))[0..32]` (the first 32 hex characters) | Devices of the account that created it (first joiner); at most two sockets | 5 min, one use |

All three are served by one Durable Object class. It uses the WebSocket Hibernation API and an automatic ping answer,
so idle rooms cost nothing.

### 3.2 Connecting

```
GET /v1/signal?room=account            Authorization: Bearer <deviceToken>
GET /v1/signal?room=share:<shareId>
GET /v1/signal?room=pair:<roomHash>&create=1    (the device that shows the code)
GET /v1/signal?room=pair:<roomHash>             (the device that scans or types it)
```

1. The control plane verifies the device token, resolves the room, checks membership and plan, and forwards the upgrade
   to the room with a verified `{accountId, deviceId, listed}` attachment. The room trusts only that attachment.
2. Phones hold the account room only while at least one Link screen is open, a Link session is live, or after a wake.
   Connectors stay connected.
3. Text frames carry JSON, at most 16 KB each, at most 60 per minute per socket. Over the limit: `error rate_limited`,
   then close `4429`.
4. Ping: the client sends the text `ping` every 30 s; the room answers `pong` without waking.
5. Reconnect after 1, 2, 5, 15, 30, then 60 s. On `4401` the client drops the cached token and joins again at once. On
   `4403` and `4410` it stops holding the room and reads the device list, which tells a removed device it was removed.
   A device outside the verified list never joins. The `welcome.members` list and `presence` mark devices online;
   `list_changed`, `device_removed`, `reset_pending` and each join make a device read the list.

Close codes:

| Code | Meaning |
|---|---|
| `4401` | Token expired |
| `4403` | Not a member, or device removed |
| `4410` | Room expired or account deleted |
| `4429` | Rate limited |
| `1001` | Server going away (reconnect with backoff) |

### 3.3 Messages

Client to room:

| `type` | Fields | Meaning |
|---|---|---|
| `send` | `to` (device ID), `env` (signed envelope, 3.4), `wake` (bool) | Deliver an envelope to one device in the room. If the device is not connected, keep it at most 10 minutes and, when `wake` is true, ask the control plane for a wake push with a fresh `wakeId` |
| `fetch` | `wakeId` (optional) | After a wake: deliver every pending envelope for this device |
| `ack` | `ids` | Envelopes received; the room deletes them |
| `presence` | | Ask which member devices are connected now |
| `bye` | | Leaving; same as closing the socket |

Room to client:

| `type` | Fields | Meaning |
|---|---|---|
| `welcome` | `room`, `you` (device ID), `members` (connected device IDs), `pending` (count) | Sent on join |
| `presence` | `online` (device IDs) | Answer to `presence`, and on every join and leave |
| `deliver` | `id`, `from`, `env` | An envelope from another device |
| `list_changed` | `head` | The device list has a new version; fetch `GET /v1/devices?from=` |
| `join_request` | `shareId`, `accountId`, `deviceId`, `name`, `email`, `lapsesAt`, `identityKey`, `binding` | Share rooms, to the sharing device only. Kept in the room at most 2 min |
| `member_removed`, `share_ended` | `shareId`, `accountId` | Share rooms; the room then closes the affected sockets |
| `device_removed` | `deviceId` | The room closes that device's socket at once |
| `reset_pending` | `resetAt`, `by?` | Start over requested; with `resetAt: null` and `by` (the cancelling device ID) it is the cancel message |
| `peer_key` | `deviceId`, `identityKey`, `binding` (5.2) | Pairing rooms, typed-code path: the public keys of the device that created the room. Share rooms: the sharing device's keys, sent to a requester or member right after `welcome` |
| `error` | `code`, `message` | Same codes as 1.4 |

The room stores only undelivered envelopes (at most 10 minutes) and its member sockets. No connection log is kept.

### 3.4 Signed, encrypted envelope

Every message one device sends another through a room is an envelope:

```json
{
  "v": 1,
  "kind": "offer",
  "room": "account:01jd8x4m2q7c9v3k5t6w8y0zab",
  "from": "01jd8x6q0n3b5c7d9f1g3h5j7k",
  "to": "01jd8x7r1p4c6d8f0g2h4j6k8m",
  "ts": 1795400000000,
  "nonce": "kq3Vb9Xw1o2Lr7Tn5sYc8A",
  "enc": "BJ4m...HPKE encapsulated key (32 bytes)",
  "ct": "p0Xr...HPKE ciphertext",
  "sig": "Y8f2...64 bytes"
}
```

| `kind` | Plaintext inside `ct` (JSON) |
|---|---|
| `offer` | `{ "sdp": "<full SDP with a=fingerprint>", "candidates": [ ... ], "session": "<connection ID>", "caps": { "relay": true, "turn": false } }` |
| `answer` | Same fields |
| `candidates` | `{ "session": "...", "candidates": [ ... ] }`. Used only for late VPN candidates; normal offers carry the full candidate set, no trickle |
| `relay` | `{ "session": "...", "ticket": "<relay ticket>" }` (section 4) |
| `bye` | `{ "session": "...", "reason": "closed" }`; `reason` is `closed`, `verify_failed` (rule 5) or `clock` (rule 6); a `clock` bye also carries `now`, the sender's time in Unix ms |
| `noise` | `{ "msg": "<base64url Noise handshake message>" }`. In pairing rooms: the Noise XX handshake plus the secret confirmation (section 7) |
| `attention` | `{ "session": "..." }`. A pointer only; the event itself is fetched over Link (10.3) |
| `share_hello` | `{ "shareId": "...", "proof": "<HMAC of the invite secret>", "binding": {...} }` (11.3; `binding` is the sender's current binding: the receiver keeps it as the sender's Noise key when it verifies under the identity key already pinned for that device, the grant's for a member, the invite's for the sharing device; otherwise it changes nothing) |

Rules:

1. Encryption: HPKE (RFC 9180) base mode, `DHKEM(X25519, HKDF-SHA256)`, `HKDF-SHA256`, `ChaCha20Poly1305`, to the
   receiver's Noise static key from the signed device list (or the share grant, or the pairing payload).
   `info = "tarra-link/envelope/v1" || 0x00 || JCS(header)` with the header fields `v, kind, room, from, to, ts,
   nonce`. The associated data is empty, so the header is bound through `info`: a moved header does not decrypt.
   The control plane therefore never sees SDP, candidates or LAN addresses.
2. Signature: `sig` by the sender's Ed25519 identity key, context `tarra-link/envelope/v1`, over the whole envelope
   without `sig` (1.2).
3. The receiver accepts an envelope only if: `to` is itself; `from` is listed in its verified device list (or holds a
   live share grant, or is the pairing peer); the signature verifies; `ts` is within 2 minutes of its clock; the
   `nonce` is new in a 10-minute replay window. Checks run in this order: format, recipient, sender known, signature,
   time, nonce (per sender), decryption. `from` and `to` are compared as text. The signed `room` must equal the room
   the envelope arrived in; otherwise it is refused as `verify_failed`.
4. After an `offer` or `answer`, the WebRTC stack checks that the DTLS certificate matches the `a=fingerprint` inside
   the signed SDP, so a hostile server cannot sit in the middle.
5. A refused envelope (any rule 3 check failed, including decryption) from a sender that is listed (or holds a live
   share grant) is answered with `bye {"session": "", "reason": "verify_failed"}`, at most once per sender in 10 s,
   because the receiver cannot read the session of an altered envelope. The sender ends its pending offer to that
   device with a verify error. A side that refuses a decrypted offer or answer (fingerprint, or the checks in section 8)
   sends the same `bye` with that offer's `session`.
6. An envelope from a listed sender whose only failed check is the time (`ts` more than 2 minutes from the receiver's
   clock) is answered with `bye {"session": "", "reason": "clock", "now": <receiver time, Unix ms>}`, dated with the
   refused envelope's own `ts` so the sender accepts it, at most once per sender in 10 s. The sender stops its pending
   offer and tells the user how far apart the two clocks are; it never shifts its own clock. Stale copies, replays and
   envelopes for another device get no `verify_failed` answer.

---

## 4. Relay

The relay is the last path, used when ICE has not connected within 10 s. It sees only Noise ciphertext. There is no
DTLS on this path, so Noise is the only end-to-end layer.

### 4.1 Tickets

```json
// POST /v1/relay   (device token, Pro; for a share, the sharing device)
{ "peer": "01jd8x7r1p4c6d8f0g2h4j6k8m", "room": "account" }
// 201
{
  "ticket": "01jd8xe6f7g8h9j0k1m2n3p4q5",
  "url": "wss://<control-plane-host>/v1/relay/01jd8xe6f7g8h9j0k1m2n3p4q5",
  "expiresAt": 1795400060000,
  "todayLeft": { "seconds": 2220, "bytes": 880000000 }
}
```

For a share, `room` is `share:<shareId>`. The ticket is created by the sharing device. The Pro check and the daily cap
use the **sharing account's** plan and allowance, not the recipient's, so a Free recipient can be the named peer. The
recipient's device token only has to be a member of the share. A ticket for a share whose sharing account is no longer
Pro answers `403 plan_required`. A requester whose request is not yet allowed gets `403 not_member`; the sharing device
then creates the ticket for it and sends it in the `relay` envelope.

The creating device sends the ticket to the peer inside a signed, encrypted `relay` envelope (3.4). Both open the
WebSocket with their device tokens within 60 s.

### 4.2 Relay session rules

| Rule | Value |
|---|---|
| Sockets | Exactly two, the creator and the named peer, both members of the room the ticket names |
| Frames | Binary only, forwarded unchanged and in order. Text frames other than `ping` close the socket |
| Frame size | At most 65,535 bytes (one Noise transport message, section 9) |
| Batching | The sender batches terminal output to at most 10 frames per second on this path |
| Storage | Nothing; byte and minute counters only. The ticket lives in memory until the first socket joins; if it was evicted, the join is `404 not_found` and the client asks for a new ticket |
| Session caps | At most 100,000 frames per session, besides the account's remaining minutes and bytes. At a cap: close `4429` with reason `relay_cap`. An oversize frame: close `1009` |
| Idle | Closes after 2 min without a frame |
| Daily cap | 60 min of connection time and 1 GB per account per UTC day; a trial account gets 30 min and 500 MB. At the cap: close `4429`, reason `relay_cap`; new tickets answer `429 relay_cap` |
| Global budget | From 80 % of the day's free limit, new tickets answer `429 relay_busy` with `retryAfterMs` to 00:00 UTC. Sockets already open continue until 90 %, then close `4429` with reason `relay_busy` |
| Revocation | A device removal or share end closes its relay sockets within one 60 s tick, and is refused at once at join |
| Sync frames | See below |

Sync frames. The relay drops frames sent before both sockets joined. Before the Noise handshake, the two sides agree
that both are present with one-byte binary frames: the side that is the Noise initiator (section 8) sends `0x01` every
250 ms until it receives `0x02`. The other side answers every `0x01` with `0x02`. Every Noise message is at least 32
bytes, so a one-byte frame is never part of the Noise stream. A receiver drops one-byte frames before Noise and ignores
other one-byte values.

Every 60 s on a relay path the devices retry ICE and move the Noise session to a direct path when one works, without
dropping the session. The Noise state is kept; only the carrier changes. The opener sends a new `offer` with the live
session's `session`; the answering side treats an offer for its live session as that retry. Retries run from the relay
path only, not from TURN. The move itself is the control op `path.switch` (9, rule 8).

---

## 5. Keys and IDs

### 5.1 Keys

| Key | Algorithm | Where the private half lives | Public form |
|---|---|---|---|
| Identity key | Ed25519 (RFC 8032) | The app's protected key store, or a hardware-backed key where the phone supports it; on computers a file in the connector's config folder with mode 0600, or the OS keychain | 32 bytes |
| Noise static key | X25519 (RFC 7748) | A software key (raw 32 bytes), never a hardware key store: the Noise and HPKE libraries used do not accept one | 32 bytes |
| Recovery key | Ed25519, seed derived from the recovery code (section 15) | Nowhere: re-derived from the code when used | 32 bytes, in the device list as `recovery` |
| Noise session keys | ChaCha20-Poly1305, from the handshake | Memory only | |

Device ID: 16 random bytes made with the identity key, written as in 1.1.

### 5.2 Noise-key binding

One identity key signs one binding per Noise key:

```json
{ "v": 1, "deviceId": "01jd8x6q0n3b5c7d9f1g3h5j7k", "noiseKey": "a9VtQ2...", "notAfter": 1797992000000, "sig": "M2cZ..." }
```

`sig` by the identity key, context `tarra-link/noise-binding/v1`. The signature covers exactly `{v, deviceId,
noiseKey, notAfter}`, rebuilt from the parsed fields (the QR carries only those).

`notAfter` = issue time + 30 days. Noise static keys rotate every 30 days through a new binding, without pairing again.
The binding travels in the handshake payload (8.2) and in device-list entries. A listed device appends a `rebind` entry
(new Noise key, same identity key) when its binding ends within 7 days, at its next list read or pairing, and keeps its
keys past `notAfter` instead of making new ones. Only an unlisted device with an ended binding starts over.

Fingerprint shown to users in Advanced mode: the first 16 bytes of SHA-256(identity key), as 8 groups of 4 lowercase
hex digits joined by spaces.

---

## 6. The device list

An append-only chain, one entry per change, stored by the control plane and verified by every device.

```json
{
  "v": 1,
  "accountId": "01jd8x4m2q7c9v3k5t6w8y0zab",
  "version": 8,
  "prev": "3qT9...SHA-256 of entry 7's JCS bytes including its sig",
  "op": "add",
  "createdAt": 1795400000000,
  "signer": "01jd8x6q0n3b5c7d9f1g3h5j7k",
  "device": {
    "deviceId": "01jd8x7r1p4c6d8f0g2h4j6k8m",
    "kind": "phone",
    "nameSealed": "b64 ciphertext of \"Pixel 8\", sealed to each listed device's Noise key",
    "identityKey": "Hk2...",
    "binding": { "v": 1, "deviceId": "01jd8x7r1p4c6d8f0g2h4j6k8m", "noiseKey": "Zr8...", "notAfter": 1797992000000, "sig": "..." }
  },
  "sig": "..."
}
```

Signing context for every entry: `tarra-link/device-list/v1` (1.2).

| `op` | Body | Signed by | Notes |
|---|---|---|---|
| `genesis` | `device` (the first device), optional `recovery` (an object `{recoveryKey, codeId}`, with `recoverySig` as for `recovery`) | The first device itself, which must be a device registered by the app; a connector or guest session gets `403 not_member` | Version 1. Also the first entry after a completed Start over |
| `add` | `device` | A device listed at `version - 1` | After both screens confirmed the safety code (7). Pro |
| `rename` | `deviceId`, `nameSealed` (the 1 to 40 character rule applies to the plaintext) | Any listed device | |
| `remove` | `deviceId`, `reason` (`removed`, `left`, `lost`) | Any listed device, itself included | A tombstone |
| `rotate` | `deviceId`, new `identityKey`, new `binding`, `oldSig` | `signer` is the rotated device. The **new** identity key in `sig`, the **old** one in `oldSig`, both over `context \|\| 0x00 \|\| JCS(entry without sig and oldSig)` | Identity-key renewal |
| `rebind` | `deviceId`, new `binding` | That device's identity key | The 30-day Noise-key rotation, sent 7 days before `notAfter` |
| `recovery` | `recoveryKey` (Ed25519 public), `codeId` (8 random bytes), `recoverySig` | Any listed device | Sets or replaces the recovery key. `recoverySig`: the recovery key itself signs the entry, context `tarra-link/recovery-key/v1`, over JCS(entry without `sig` and `recoverySig`). The signer's `sig` covers `recoverySig` |
| `recover` | `device` (the new device), `remove` (device IDs), new `recoveryKey` and its `codeId`, `recoverySig` by the new key (as `recovery`) | `signer` is `"recovery"`, signed by the recovery key | Joins the new device, removes the lost ones and replaces the code in one step |
| `block` | `deviceId` | None. Written by the control plane from the web: no `signer`, no `sig`, chained by `prev` | Accepted only because it removes access. Blocking a device that is not listed changes nothing |
| `checkpoint` | `devices` (the full current set, sorted by ID: each device's ID, kind, `nameSealed`, identity key and binding), `recovery` (kept, or compaction would drop the recovery key), `entries` (the hashes of entries max(1, v - 50) to v - 1, in order, for continuity), `prev` as usual | A listed device | Compacts the chain. A device that holds the chain up to the checkpoint's `prev` links to it; a new device starts from the newest checkpoint plus every entry after it. The control plane then deletes entries older than the newest checkpoint minus the last 50 |

Verification rules (each device, before trusting a key):

1. Entry 1 is `genesis` signed by its own device (or the chain starts at a `checkpoint` the device can link to what it
   holds). Each later `prev` equals SHA-256 of the previous entry's JCS bytes, including its `sig`.
2. The signer of entry n is listed after entry n - 1 (or is the recovery key for `recover`). A removed device never
   signs again.
3. A chain that does not extend the chain the device already holds (a different entry at a known version) is refused:
   hard warning, pair again by QR. Versions only grow: rollback is refused.
4. At most 10 listed devices at any version.
5. Device names are stored in each entry as `nameSealed`: ciphertext sealed to the X25519 Noise keys of the account's
   devices, so the control plane cannot read them. Names are short and user-chosen.
6. A removed device is never listed again: adding a removed device ID is refused (`duplicate_device`). A device ID is
   never reused.
7. Rollback and fork: when a device holds version v, a server `head` below v is `rollback`. A different entry at a held
   version, or a first new entry whose `prev` is not the held head, is `fork`. A wrong `prev` further on is `bad_prev`.
   A device holding a checkpoint checks the devices, the recovery key and every hash it knows (`fork` on a mismatch).
8. Where a chain may start: a device holding nothing trusts a `genesis` or a `checkpoint`, and starts from a checkpoint
   only for the chain received inside the Noise channel at pairing (7, step 7).

---

## 7. Pairing

### 7.1 Secret

The device that already has Link makes a one-time secret `S` of 10 random bytes (80 bits). It is shown in both forms at
once, so either works:

| Form | Content | Used by |
|---|---|---|
| QR | `TCP1:` + base64url of the binary payload below | A phone with a camera |
| Typed code | `S` in Crockford base32: 16 characters in 4 groups of 4, for example `7KQ2-M9XD-4TFH-0RWP`. Shown uppercase, read case-insensitively with `-` and spaces ignored, `I` and `L` as `1`, `O` as `0` | `tarra-link pair` and phones without a camera |

QR binary payload (version 1, 163 bytes):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `version` = 1 |
| 1 | 16 | Device ID of the showing device |
| 17 | 32 | Identity public key |
| 49 | 32 | Noise static public key |
| 81 | 64 | Binding signature over the Noise key (the binding's `notAfter` follows) |
| 145 | 8 | `notAfter` of the binding, Unix ms |
| 153 | 10 | `S`, the one-time secret |

Expiry: the room and `S` live 5 min and work once. The QR carries no clock, so a wrong phone clock cannot extend it.

### 7.2 Room and key

`roomHash` comes from `S` (3.1). The pre-shared key is

```
psk = HKDF-SHA256(ikm = S, salt = empty, info = "tarra-link/pair-psk/v1", L = 32)
```

The control plane never sees `S`.

### 7.3 Steps

Device A shows the code. Device N is the new device.

1. A: `GET /v1/signal?room=pair:<roomHash>&create=1`. The room records A's account.
2. N joins the same room. A device token of another account gets `403 different_account`. On the typed-code path the
   room sends N a `peer_key` message with A's public keys; they are confirmed by the handshake and the safety code.
3. Handshake `Noise_XX_25519_ChaChaPoly_SHA256`, messages carried in `noise` envelopes (3.4). Until N is known to A,
   N's envelope is signed but encrypted only to A.

   Prologue, byte for byte. Each field is a 2-byte big-endian length, then the bytes:
   `0x0011 "tarra-link/1/pair"` (17 ASCII bytes), `0x0010 roomHash` (the 16 raw bytes behind the 32 hex characters),
   `0x0010 deviceId(A)`, `0x0010 deviceId(N)` (each the 16 raw bytes of the device ID). Total 73 bytes.

   - `-> e` (N)
   - `<- e, ee, s, es` (A); payload: A's handshake payload (8.2)
   - `-> s, se` (N); payload: N's handshake payload

   Handshake payloads are written as JCS. `share` is `null` when absent. A `pair` object carries `commit` (A, message 2)
   or `nonce` (N, message 3). `listVersion` is 0 on a device with no chain.

   Proof of the secret. The final handshake hash `h` covers message 3, so N's proof cannot sit inside it. With `h` the
   final hash, N sends

   ```
   confirmN = HMAC-SHA256(psk, "tarra-link/pair-confirm/v1" || "N" || h)
   ```

   as its first transport message, right after message 3 (`{"op":"pair.confirm","confirm":...}` on stream 0). A
   answers `confirmA`, the same with `"A"`, together with the reveal of `nA`, in its first transport message. Each side
   compares in constant time and closes on a mismatch before accepting any other frame. `S` is 80 random bits, single
   use and 5 minutes, so it cannot be guessed offline.

   Commit and reveal. Before either side reveals anything the code depends on, A commits. A picks `nA` (16 random
   bytes) and puts `cA = SHA-256("tarra-link/pair-commit/v1" || nA)` in its message-2 payload. N, having seen `cA` and
   not `nA`, picks `nN` (16 random bytes) and sends it in its message-3 payload. A then reveals `nA` in the first
   transport message (with `confirmA`). N checks it against `cA`; a mismatch aborts with `pair_abort`.
4. N checks that A's static key equals the Noise key from the QR (or the `peer_key`) and that A's binding verifies. A
   checks N's binding. A wrong `S` fails the confirmation.
5. Safety code, derived only after the reveal:

   ```
   code = uint64(HKDF-SHA256(ikm = h || nA || nN, salt = empty, info = "tarra-link/safety-code/v1", L = 8)) mod 10^6
   ```

   `h` is the final Noise handshake hash. `uint64` is read big-endian. The code is shown as two groups of 3 digits
   ("482 913"). It covers both static keys. Neither side can see the other's nonce before fixing its own keys, so
   grinding keys until two codes match costs about 10^6 handshakes per attempt.
6. Both users confirm. "Codes don't match" on either side sends `pair_abort` and adds nothing.
7. After both confirm, A appends the `add` entry for N (`POST /v1/devices`), then sends N the whole chain inside the
   Noise channel, so a lying control plane cannot hand N a false list. N verifies it and asks for its own device
   token. `S` is discarded.

### 7.4 Pairing channel ops

Control messages on stream 0 of the pairing channel (section 10), each sealed by the Noise channel and carried in a
`noise` envelope `{"msg"}`:

| Op | Sender | Fields | Meaning |
|---|---|---|---|
| `pair.confirm` | N, then A | `confirm`; A adds `reveal` | The proofs of the secret and the reveal of `nA` (step 3) |
| `pair.match` | N | `name` (N's device name, 1 to 40 characters), `kind` (optional: `phone`, `tablet` or `computer`; when absent, `computer` for a handshake payload with `client.kind` `connector`, else `phone`) | N's user confirmed equal codes. A appends `add` only after its own user confirmed and `pair.match` arrived. A seals `name` into the entry (6, rule 5) |
| `pair.list` | A | `part` (from 0), `parts` (1 to 1024), `data` (base64url of at most 4,096 bytes) | The JCS of `{head, entries, names}` cut into parts and sent in order, so each `noise` envelope stays inside the 16 KB room frame. `entries` is the whole chain; `names` maps device IDs to the names A can read. N verifies the chain (6, rule 8) and that it lists both devices with the keys of the handshake |
| `pair_abort` | Either | `reason` (optional: `mismatch`, `expired`, `used`, `different_account`, `device_limit`, `plan_required`, `add_failed`; absent, or a reason the receiver does not know, means `mismatch`) | Stops pairing on both sides; nothing is added. A sends it when its `add` fails: the control plane's refusal as its own reason (`device_limit`, `plan_required`, `different_account`), else `add_failed` (A could not add N for a cause of its own; A shows the cause) |

The first `noise` envelope of a pairing carries N's `identityKey` and `binding` in its header, so A can verify N's
signature and encrypt message 2 to N. A accepts it only in a `pair:` room it created, for the room's lifetime. The
handshake and the pairing-secret proof still decide whether N is trusted.

---

## 8. Session handshake and path order

### 8.1 Handshake

Every Link connection, on every path, runs `Noise_XX_25519_ChaChaPoly_SHA256` inside the WebRTC data channel or over
the relay.

Prologue: fields each with a 2-byte big-endian length: `0x0014 "tarra-link/1/session"` (20 ASCII bytes), `room` (the
room name as UTF-8, length-prefixed), then the two raw 16-byte device IDs, `min` first and `max` second (sorted
bytewise). It binds version, room and both devices.

The session initiator is the side that opened the channel. It also owns the odd stream IDs (9, rule 3).

### 8.2 Handshake payload

Messages 2 and 3 carry a JSON payload of at most 4 KB:

```json
{
  "proto": { "major": 1, "minor": 0, "minMajor": 1 },
  "deviceId": "01jd8x6q0n3b5c7d9f1g3h5j7k",
  "identityKey": "Fq3...",
  "binding": { "v": 1, "deviceId": "01jd8x6q0n3b5c7d9f1g3h5j7k", "noiseKey": "a9V...", "notAfter": 1797992000000, "sig": "..." },
  "listVersion": 8,
  "client": { "kind": "app", "version": "1.0.0" },
  "caps": ["deflate", "files", "forward", "exec", "attention"],
  "share": null
}
```

Checks: the Noise static key received equals `binding.noiseKey`; the binding verifies under `identityKey` and is not
past `notAfter`; the device is listed in the verifier's chain (fetching newer entries if `listVersion` is ahead) or
holds a live share grant (11). Any failure ends the connection with a verify error.

### 8.3 Version negotiation

Both sides use the highest common `major.minor`. When the majors do not overlap, the connection closes with
`version_unsupported` and the app tells the user to update the connector. App and connector support the current and
previous major.

### 8.4 Path order

Direct first (host and server-reflexive candidates via `stun:stun.cloudflare.com:3478`), then TURN (when the control
plane offers it), then the relay when ICE has not connected within 10 s. One reliable, ordered data channel named
`tarra-link/1`. A VPN address entered for a device is an extra remote candidate. The path indicator reads the selected
candidate pair.

---

## 9. Transport and the mux frame

After the handshake every message is a Noise transport message (at most 65,535 bytes including the 16-byte tag). Each
carries exactly one mux frame:

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `type` |
| 1 | 1 | `flags` (bit 0 `FIN`, bit 1 `COMPRESSED`) |
| 2 | 4 | `stream` (0 = control) |
| 6 | 2 | `length` of the payload |
| 8 | n | payload (at most 65,511 bytes; file data at most 16 KB) |

| `type` | Name | Payload |
|---|---|---|
| 0x00 | `DATA` | Stream bytes |
| 0x01 | `OPEN` | JSON: `{ "kind": "terminal" \| "file" \| "forward" \| "exec", ... }` (sections 12 to 14) |
| 0x02 | `CLOSE` | Optional JSON reason |
| 0x03 | `RESET` | JSON `{ "code": "..." }` (section 16) |
| 0x04 | `CREDIT` | u32: bytes the receiver adds to the sender's window for this stream |
| 0x05 | `PING` | u64 time |
| 0x06 | `PONG` | Echo of the `PING` payload |
| 0x07 | reserved | Was `REKEY`; never reused |
| 0x08 | `GOAWAY` | JSON `{ "code": "..." }`, then the channel closes |

Rules:

1. Flow control: each stream starts with a 256 KB window; stream 0 is not flow-controlled. Senders never exceed the
   window (credit-based).
2. Priority when frames wait: control, then terminal, then forward, then file. File frames are cut to 16 KB so
   keystrokes stay quick during transfers.
3. Stream IDs: odd from the side that opened the channel, even from the other. Never reused in one connection. Remote
   stream IDs must grow.
4. Heartbeat: `PING` every 15 s. The transport is down after 3 missed (45 s) or when the OS reports the network gone.
5. New keys: after 1 GiB in either direction or 1 hour, whichever comes first, the peers run a new `XX` handshake
   (8.1) on the same channel and switch to the new keys. A decryption failure ends the connection. Nonces never repeat.
   There is no Noise rekey.
6. The new handshake travels as the control op `{"op":"handshake","msg":...}` on stream 0, sealed with the current keys.
   The opener starts it. The other side answers message 2 and pauses sending until message 3. Each side installs the
   new keys at its point in the sequence, so no message is sealed with keys the peer has not switched to. Same
   prologue as 8.1. The peer must be the same device and its binding is checked again. Bytes count ciphertext per
   direction. Either side closes a channel past 2 GiB or 1 h 5 min.
7. Strict decoding, the same on both sides: `PING` and `PONG` payloads are exactly 8 bytes. `CREDIT` is exactly 4 bytes
   and never on stream 0. `OPEN` is never on stream 0. Unknown flags and types are refused. Windows are capped at 2^31.
8. Carrier move: `{"op":"path.switch"}` on stream 0 is the last message a side seals on its old carrier. Everything it
   seals after it goes on the new carrier, so the implicit Noise nonces stay in order. The receiver reads the old
   carrier up to that op, then the new one; messages that arrive early on the new carrier wait there. A side that
   receives `path.switch` without a new carrier of its own within 10 s ends the session. The old carrier closes once
   both directions have left it. The transport consumes the op and never passes it up: it is not a section 10 op and is
   not role-checked. A `path.switch` may not arrive while a new handshake (rule 6) is pending; a side moves only when
   its sending is not paused.

---

## 10. Control messages (stream 0)

### 10.1 Format

JSON, one per `DATA` frame. Requests carry `id`; answers carry `re`.

```json
{ "id": 12, "op": "session.start", "project": "01jd8xf7...", "kind": "agent", "agent": "codex", "profile": "balanced", "cols": 96, "rows": 32 }
{ "re": 12, "ok": true, "session": "01jd8xg8...", "admission": { "decision": "allow" } }
{ "re": 13, "ok": false, "error": { "code": "admission_hold", "message": "Phone is hot", "reason": "heat_hot" } }
```

### 10.2 Ops

| `op` | Fields | Role needed |
|---|---|---|
| `hello` | `name`, `kind`, connector `version` | None |
| `session.list` | `project` (optional) | View only |
| `project.list` | none | View only. The connector refuses it with `internal` (computers start in the home folder) |
| `session.start` | `project`, `kind` (`shell`, `agent`), `agent`, `profile`, `cols`, `rows`, `startAnyway` (optional), `name` (optional) | Developer (own devices: Owner) |
| `session.stop` | `session`, `how` (`stop`, `force`) | Developer |
| `session.signal` | `session`, `signal` (`INT`, `TERM`) | Terminal input |
| `approval.list` | `session` | View only |
| `approval.answer` | `request`, `decision` (`approve`, `deny`) | Terminal input |
| `attention.fetch` | `wakeId`. Answer: the queued attention events of the running device for the asking device (10.3) | Own devices |
| `fs.list`, `fs.stat`, `fs.read` | `project`, `path`, `offset`, `length` | View only (project share) |
| `fs.write`, `fs.rename`, `fs.delete` | `project`, `path`, ... | Workspace |
| `vcs.status`, `vcs.diff`, `vcs.savepoint` | `project`, ... | View only, View only, Workspace |
| `vcs.sync`, `ship.deploy` | `project`, ... | Owner; the sharer approves on the sharing device every time |
| `transfer.offer` | `transferId`, `files` [`name`, `size`, `sha256`]. Answer per file `{name, confirmed}`, `{name, confirmed, done: true}` or `{name, refused: "excluded"}` (section 13) | Own devices only (transfers run between a person's own devices) |
| `preview.list` | none. Answer `{ "servers": [ { "port", "name"? } ] }`: the servers the running device's own detection found | Developer |
| `forward.open` | `port`. Answer `ok`, or `not_found` (nothing answers), `malformed` | Developer |
| `exec.run` | `argv`, `cwd`, `timeoutMs` | Own devices only |
| `role.changed` | `role`, `shareId`, `expiresAt`, `scope` (type), `name` (item name, masked), `by` (sharer's name) | Sent by the sharing device at approval and on every change |
| `state` | `session`, `state`, `at` | Sent by the running device, at least every 10 s per viewed session |
| `pair_abort` | none | Pairing only |

Role wire names are `view`, `input`, `workspace`, `developer`, `owner`. An account's own devices are `own`. Ops marked
"Own devices" (`attention.fetch`, `transfer.offer`, `exec.run`) need `own`. `transfer.progress` and file streams need
`own`. Forward streams need Developer. `role.changed` and `state` are never accepted from a recipient. An unknown op is
refused (fail closed).

### 10.3 Session layer

`session.*`, `project.list`, `approval.*`, `state` and `attention.fetch` are answered with `re` by one session layer
that the phone and the connector both speak. A request waits at most 30 s. A dropped channel answers `dropped`.

Attention is a pointer. The running device queues the event per other phone or tablet (never a computer, never a device
viewing that session, none for a muted session, nothing on Free or an unknown plan; at most 50 events, 10 min). It sends
one `attention` pointer with `wake: true` per session per 10 s, and the woken device asks for the event with
`attention.fetch`. Notifications never carry request text.

An agent started from another device keeps the running device's profile unless it is Cautious or Balanced. Autonomous
is never set from another device: `profile` of a remote `session.start` is `cautious` or `balanced` only, and a remote
start never becomes Autonomous on the running device (Balanced instead). The running device refuses a start into a
project it does not trust with `error.code` `untrusted`; it re-runs its project trust scan without writes at every
remote start and fails closed. A remote start uses the project with the same ID on the other device, else a pick from
its project list, else its home folder, and copies nothing.

### 10.4 Role checks and masking

Role checks run on the device that holds the data, for every frame. A frame outside the role is dropped and answered
`role_denied`.

Secret values are masked in everything a share recipient receives. Masking runs on the sharing device, before
encryption, in every control message (lists, approvals with their command and text, errors, `state`, the `role.changed`
item name), the terminal snapshot and every output byte. It uses `*` per byte, so output offsets and credit do not
change (a value's length is visible, never the value). A possible value start at the end of a chunk is held for at most
300 ms, then goes out masked, and the context still masks the rest of that value. A snapshot that cannot be read is not
sent, and the stream closes `internal`. Not masked: preview forward streams (section 14) and values the program prints
altered (encoded, split by escape sequences, reformatted). Developer and Owner shares accept that.

---

## 11. Shares

### 11.1 Grant

Kept only on the sharing device:

```json
{ "v": 1, "shareId": "01jd8xa1b2c3d4e5f6g7h8j9k0", "scope": { "type": "session", "id": "01jd8xg8..." }, "role": "view",
  "recipient": { "accountId": "01jd8xh9...", "deviceId": "01jd8xj0...", "identityKey": "..." },
  "expiresAt": 1795404000000, "createdAt": 1795400400000, "sig": "..." }
```

`scope.id` is a local session or project ID, never a name. `sig` by the sharing device, context `tarra-link/grant/v1`.
The recipient key is filled in at approval. A session grant takes only View only or Terminal input.

### 11.2 Invite link

`https://code.tarrasmart.com/s/{shareId}#{secret}.{fp}`

`secret` is 16 random bytes in base64url. `fp` is the first 8 bytes of the sharer's identity-key hash, in base64url.
Browsers never send the fragment, so the control plane sees only the share ID. The QR form carries the same URL.

### 11.3 Joining

1. The recipient's device joins `share:<id>`. The control plane sends the sharing device a `join_request` with the
   requester's `identityKey` and `binding`, and sends the requester the sharing device's `peer_key` right after
   `welcome`. The requester checks it against the invite's 8-byte `fp`.
2. The recipient sends `share_hello` with
   `proof = HMAC-SHA256(secret, "tarra-link/share-proof/v1" || recipientDeviceId)`, where `recipientDeviceId` is the
   raw 16-byte device ID.
3. The session handshake (8) runs as `Noise_XX_25519_ChaChaPoly_SHA256` with the section 8 prologue and the same
   confirmation as 7.3, using

   ```
   psk = HKDF-SHA256(ikm = secret, salt = empty, info = "tarra-link/share-psk/v1", L = 32)
   ```

   so only an invite holder can finish it. The recipient initiates and plays N; the sharer plays A. The confirmation
   uses the label `tarra-link/pair-confirm/v1` with the share `psk` and, as in 7.3, travels in the first transport
   messages. Commit and reveal always run. The handshake payload carries `"share": { "shareId": "..." }`.
4. Approve is offered only after the recipient's handshake has proved the invite secret and both screens show the
   safety code (7.3, step 5), for every role. The grant is signed and bound to the key that handshake used.

Roles are read from the grant on every frame; a missing role closes the connection.

A requester whose own relay ticket is refused (`403 not_member`, 4.1) does not fail. It waits, within the relay limit,
for a signed `relay` envelope from the sharing device, which creates the ticket itself when no data channel opened
within the ICE limit.

### 11.4 Ending

The sharing device sends `GOAWAY {"code": "share_ended"}` (also `share_denied`, `share_lapsed`) and closes the channel;
viewers close within 2 s. It then calls `POST /v1/shares/{id}/revoke`. Expiry is enforced by the sharing device's clock
and by the control plane deleting the record.

---

## 12. Terminal streams

`OPEN {"kind":"terminal","session":"...","mode":"input"|"view","cols":96,"rows":32,"seq":<offset>?,"snap":[...]}`

- `seq` is the absolute output offset a viewer has already received. After a reconnect the host sends only the bytes
  after it, or `resync` when its 1 MB ring no longer holds them.
- `snap` lists the snapshot versions the viewer decodes. The snapshot is a versioned encoding of the terminal screen;
  its internal format is not part of this document.
- A share recipient never chooses where its output starts. Its `seq` is ignored, and every view starts from a masked
  snapshot. The stream mask is seeded with the output bytes just before the start offset, so a value split across the
  snapshot and the stream stays masked. Snapshot masking joins a line that wraps from scrollback into the screen. Own
  devices keep resume by `seq`.

Payloads travel in `DATA`, each starting with a sub-type byte:

| Sub-type | Direction | Body |
|---|---|---|
| 0 `snapshot` | host to viewer | Chunks of the versioned snapshot, deflated; `FIN` on the last chunk |
| 1 `output` | host to viewer | `seq u64` (absolute byte offset) + bytes, raw deflate (RFC 1951) with sync flush when `deflate` was negotiated |
| 2 `input` | viewer to host | Key bytes; dropped by the host in `view` mode |
| 3 `resize` | viewer to host | `cols u16`, `rows u16`; the size follows the most recently focused view |
| 4 `resync` | host to viewer | The viewer fell behind; it re-opens the stream and gets a fresh snapshot |

The viewer keeps its copy in memory only, bounded like a session buffer, and drops it when the view closes. After a
reconnect the host sends the missed output from its buffer.

---

## 13. File transfer

The sender offers with `transfer.offer`. Names are relative, with `/` for folders. A name has no `..`, `.`, empty
segment, backslash, control character or absolute path. At most 4,096 bytes per name, 255 per segment, 10,000 files per
offer.

The answer names each file's resume point (`confirmed`, the bytes already on the receiver's disk), `done` for a file
that arrived and checked earlier, or `refused: "excluded"`. A whole refusal is `no_space` (bytes left plus 64 MB spare
over the free space), `role_denied`, `too_large` or `malformed`.

Then one stream per file. A folder is many streams, never a tar stream:

```
OPEN {"kind":"file","transferId":"...","name":"app.zip","size":524288000,"sha256":"...","offset":0}
```

followed by raw `DATA` (no sub-type byte) of at most 16 KB within the stream's 256 KB window. The receiver credits
after it writes. More bytes than offered end the stream with `RESET too_large`.

Progress and checking:

- The receiver confirms with `{"op":"transfer.progress","transferId":"...","name":"...","confirmed":<bytes>}` on stream
  0 (no `id`) after each synced 1 MB.
- `confirmed` = `size` with `done: true` after the SHA-256 matched and the file is in place.
- `confirmed: 0` with `damaged: true` after a mismatch. The part is deleted, then `CLOSE`. The sender sends it again
  from 0, up to 2 times.
- A drop keeps the part. The sender offers again under the same ID and re-opens with `offset` = the answered
  `confirmed`.
- The receiver keeps a part for 7 days and moves a file into place only after the hash matched. A name already taken
  gets " (2)".

Other rules:

- On a relayed path (the relay and TURN) a file may be at most 100 MB. Larger files wait for a direct path.
- The credential deny list, the vault, project secrets and the app's own project metadata folder are never offered. The
  sender leaves them out. A link inside a sent folder is resolved first and checked by its target as well as its own
  name, and links out of the folder are never followed. The receiver refuses them too, by guest path and by every
  trailing part of a name.
- A file stream exists only on an own device's connection. A share recipient's file `OPEN` is reset `role_denied`
  before any byte.

---

## 14. Port forward

`forward.open {port}` first checks the port (10.2). Then `OPEN {"kind":"forward","port":5173}` carries one TCP
connection to loopback on the host side (a computer tries `127.0.0.1`, then `::1`). The viewer listens on `127.0.0.1`
only.

Rules:

- The Developer role is checked per frame.
- Each side credits `DATA` only after it has written it to its socket. Frames are at most 16 KB within the 256 KB
  window. A peer that sends more than its window is reset `too_large`.
- Either end's EOF sends `CLOSE` after pending writes. There is no half-close.
- Every forward stream ends with the Noise session. The viewer's listener stays bound, so the page reloads on the same
  address.
- Data on a relayed path is counted per preview in both directions. The question "Keep going?" comes back every 100 MB,
  both directions holding meanwhile.
- Link previews need Pro. The running device enforces it (`plan_required`).
- A computer reports common development-server ports plus loopback addresses printed in its sessions (at most 32 more,
  each answering a 300 ms TCP connect; `name` is the session's agent ID). A phone reports the common ports only.

---

## 15. Rotation, revocation, recovery

| Event | What travels | Timing |
|---|---|---|
| Remove a device | A signed `remove` entry. The control plane refuses the device's token, sockets, relay and pushes; rooms send `device_removed`; peers close channels | Within 60 s while online |
| Renew keys | A `rotate` entry signed by both keys; peers switch on `list_changed`. New keys are staged next to the current ones and replace them only once the control plane holds the entry. Offline, the renewal waits and retries | At once while online |
| Noise-key rotation | A `rebind` entry every 30 days, appended 7 days before `notAfter` | Background, while connected to the control plane |
| Set a recovery code | A `recovery` entry with the public key. The code is 24 Crockford base32 characters in 6 groups of 4 (120 bits, 15 random bytes) | When Link is turned on |
| Recover | See below | |
| Start over | `POST /v1/devices/reset`, effective after 24 h unless cancelled (`reset_pending` in rooms) | |

Recover:

```
seed = HKDF-SHA256(ikm = the 15 code bytes, salt = empty, info = "tarra-link/recovery/v1", L = 32)
```

The seed is an Ed25519 private seed. A `recover` entry is signed with that key, and a new code is made at once. The new
device (signed in to the same account, registered as `guest`) reads and verifies the whole chain from genesis before it
trusts the list. A code that matches an older recovery key of the chain is "replaced"; any other is "doesn't match". The
list is trusted only when the entry that published the current recovery key carries a valid `recoverySig` and the chain
read from its start reaches it. A list that merely carries the public key (a server-made genesis, a checkpoint start)
is refused.

The code is high-entropy (120 bits), so HKDF without a password KDF is enough. The control plane holds only the
recovery public key and an 8-byte random `codeId`, never the code.

---

## 16. Error codes

Codes that cross the wire between devices (in answers, `RESET` and `GOAWAY`):

| Code | Meaning |
|---|---|
| `verify_failed` | Signature, binding, list or fingerprint check failed |
| `clock` | The two devices' clocks differ by more than 2 minutes |
| `not_listed` | Peer not in the device list and no live grant |
| `version_unsupported` | No common major version |
| `role_denied` | Action outside the share role |
| `admission_hold` | The running device's admission control held the start (with a `reason`) |
| `plan_required` | The running device's plan does not allow it |
| `share_ended` | Share ended or expired (also `share_denied`, `share_lapsed` in `GOAWAY`) |
| `busy` | Too many streams (limit 64 open streams per connection) |
| `too_large` | Frame or file over a limit |
| `excluded` | File on the credential deny list or app data |
| `no_space` | The receiver has too little free space for the offer |
| `damaged` | The SHA-256 of a received file differs from the offer; the receiver deleted it |
| `not_offered` | A file stream for a file that was not offered, or a resume point the receiver does not hold |
| `not_found` | `session.*`, `approval.*` or `forward.open` named something that does not exist |
| `answer_late` | An approval was already answered |
| `untrusted` | The running device does not trust the project (10.3) |
| `dropped` | The channel dropped while a request waited |
| `malformed` | The request does not fit its shape |
| `internal` | Anything else |

Implementations also use internal causes: `malformed`, `bad_signature`, `bad_prev`, `bad_version`, `fork`, `rollback`,
`signer_not_listed`, `device_limit`, `account_mismatch`, `duplicate_device`, `unknown_device`, `confirm_mismatch`,
`pair_abort`, `not_for_me`, `stale`, `replay`, `decrypt_failed`, `reserved_type`, `bad_stream`, `list_behind` and
`closed`. The negative test vectors compare these exact causes. They never cross the wire: the transport maps them to
the codes above (`verify_failed` for chain and signature failures).

---

## 17. Limits

| Limit | Value |
|---|---|
| Noise transport message | 65,535 bytes including the 16-byte tag |
| Mux frame payload | 65,511 bytes; file and forward `DATA` at most 16 KB |
| Stream window | 256 KB at start; capped at 2^31 |
| Open streams per connection | 64 |
| Handshake payload | 4 KB |
| Signalling frame | 16 KB; 60 per minute per socket |
| Envelope clock skew | 2 minutes; replay window 10 minutes |
| Undelivered envelope retention | 10 minutes |
| Pairing room and secret | 5 minutes, one use |
| `pair.list` part | 4,096 bytes of data, 1 to 1024 parts |
| Heartbeat | `PING` every 15 s; down after 3 missed |
| Re-handshake | After 1 GiB per direction or 1 hour; hard close past 2 GiB or 1 h 5 min |
| Relay frame | 65,535 bytes; 100,000 frames per session; idle 2 min |
| Relay file size | 100 MB |
| Device list | 10 devices; checkpoint keeps 50 entries before it |
| Noise-key binding | 30 days; rebind from 7 days before `notAfter` |
| Control request wait | 30 s |
| Terminal replay ring | 1 MB |
| File offer | 10,000 files; name 4,096 bytes; segment 255 bytes; 2 resend attempts after damage; part kept 7 days |
| Attention queue | 50 events, 10 minutes; one pointer per session per 10 s |
| Share | Joins lapse after 2 min |
