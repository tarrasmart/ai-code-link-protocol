# Threat model

Tarrasmart AI Code is an Android app. It runs a Linux workspace and command-line AI coding agents on the phone. It
links to the user's computers through the desktop connector `tarra-link`. A small control plane on Cloudflare Workers
helps devices find each other. It never reads work content.

This document says what the system protects, who might attack it, which controls answer each threat, and which risks
the design accepts. The Link wire format is in [link-protocol.md](link-protocol.md).

---

## 1. What the system protects

### 1.1 Promises

1. **Private by architecture.** Project files, terminal content, prompts, keys and tokens stay on the user's devices.
   The servers handle control data only and cannot read content.
2. **Standard cryptography only.** Tink, TLS, DTLS, Noise, Ed25519, X25519, AES-256-GCM and SSH. No custom
   cryptography.
3. **Outward actions always ask.** Push, deploy, changing a host, sharing and pairing need the user's tap.
4. **Recovery by design.** A save point is recorded before every agent turn. Backups go where the user chooses.
5. **Least data.** No analytics, crash, ads or attribution SDK. A diagnostics report is sent only by choice, and is
   shown in full first.
6. **Modes never change security.** Guided, Builder and Advanced change what is shown, not security or data.
7. **Honest limits.** Each limit is said where it matters (section 5).

The honest line: **Tarrasmart never sees your code. Your AI provider sees what you send it.**

### 1.2 What the servers hold and never hold

| The control plane holds | The control plane never holds |
|---|---|
| An account: a hash and a sealed copy of the Firebase user ID, dates. Name and email stay with Google sign-in | Project files, save points, backups |
| Devices: random device IDs, public keys, push tokens, signed device-list entries. Device names are encrypted to the account's own devices | Terminal content, prompts, agent replies |
| Shares: the two accounts, expiry, status | Provider keys, tokens, SSH keys, project secrets |
| Signalling messages, encrypted to the receiving device, deleted on delivery and within 10 minutes at most | Hosts, and what runs on them. Servers are never in the SSH path |
| Relay frames, in memory only, never stored | Anything sent over Link, file transfers and shared sessions included |
| Plan state and a sealed purchase token | Project, session or file names; which agent, provider or deploy target is used |
| Counters of milestones, without identifiers, only if the user opts in | |

The server schema and the Worker source are public, so this can be checked from outside. No server table has a field
for content.

### 1.3 Assets on the device

| Asset | Where it lives | Notes |
|---|---|---|
| Project files, `.git`, save point refs | App-private workspace storage | Readable by programs in the workspace; reach other apps only through the Files app with the user's picks |
| Terminal buffers and history | App memory (8 MB ring buffer per session) | Leave only over Link, end-to-end encrypted |
| Project secrets | Vault, keyset S | Sealed with Tink AES-256-GCM |
| SSH private keys | Vault, keyset H | Never leave the phone; the user copies only the public key |
| Git and deploy tokens | Vault, keyset G, under a key that needs the user's authentication for every use | Handed to one approved process at a time |
| Link identity key (Ed25519) and Noise static key (X25519) | Vault, keyset L, or Android Keystore where supported | Private halves never leave the phone |
| Two-factor setup keys | Vault, keyset T, opened with a strong biometric or the screen lock | Never leave the phone; only the codes are shown |
| Agent sign-ins | The agent's own files in the workspace | The app never reads them. They are as safe as the workspace (section 5) |
| Backups | A place the user picks | Encrypted with a passphrase if the user chooses |

---

## 2. Components and trust boundaries

### 2.1 Components

- **The app.** Two Android processes in one app sandbox: the UI, and a runtime that owns sessions, the guard, the
  credential broker, SSH and Link. Only the runtime opens the vault.
- **The workspace.** A Debian arm64 Linux environment started with PRoot. It holds vendor agent CLIs (Claude Code,
  Codex CLI, Gemini CLI, Mistral Vibe and others, unmodified), git, package managers and user programs. Small helper
  programs from the app package (`tarra-hook`, `tarra-mcp`, `tarra-open`, `git-credential-tarra`) connect agents to the
  runtime.
- **tarra-link.** The desktop connector. A second, readable implementation of the Link protocol.
- **The control plane.** Cloudflare Workers, D1, Durable Objects (signalling rooms and a relay), optional Cloudflare
  TURN, Firebase Auth, Firebase Cloud Messaging.
- **Outside parties.** AI providers, git hosts, deploy targets, package registries, hosts reached over SSH, Google
  Play, GitHub Releases (signed recipe bundles).

### 2.2 Data flow

```mermaid
flowchart LR
  USER(["Person holding the phone"])
  OTHER["Other apps on the phone"]
  subgraph APP["App sandbox: one Android user ID"]
    UI["UI process"]
    RT["Runtime process: sessions, guard, broker, SSH, Link"]
    VAULT[("Vault and app data")]
    subgraph WS["Linux workspace under PRoot: same user ID, no isolation"]
      AG["Vendor agent CLIs"]
      PR["git, package managers, user programs"]
      HX["Helpers from the app package"]
    end
  end
  PROV["AI providers"]
  REG["Package registries, vendor sources"]
  GIT["Git remotes and deploy targets"]
  HOST["Hosts over SSH"]
  PEER["Paired devices, tarra-link, share recipients"]
  subgraph CPL["Control plane"]
    API["Workers API and D1"]
    SIG["Signalling rooms"]
    REL["Relay or TURN"]
    FBA["Firebase Auth"]
  end
  FCM["Firebase Cloud Messaging"]
  PLAY["Google Play"]
  GH["GitHub Releases: signed recipes"]

  USER --> UI
  UI <--> RT
  UI --- VAULT
  RT --- VAULT
  RT <--> AG
  RT <--> PR
  HX --> RT
  AG --> PROV
  PR --> REG
  PR --> GIT
  RT --> HOST
  UI --> FBA
  RT <--> API
  RT <--> SIG
  RT <--> PEER
  RT <--> REL
  REL <--> PEER
  API --> FCM
  FCM --> RT
  PLAY --> UI
  API <--> PLAY
  GH --> RT
  OTHER --> UI
  OTHER -.-> PR
```

### 2.3 Trust boundaries

| Boundary | Between | Enforced by | Honest note |
|---|---|---|---|
| App sandbox | Other apps and this app | Android: user ID, SELinux, file-based encryption | Loopback ports, the clipboard and the Files app cross it by design |
| UI and runtime | The two app processes | Separate processes, not exported | Same user ID. A crash boundary, not a security boundary |
| App and workspace | App processes and every workspace program | App policy: helpers, app-private sockets, guard, broker | Same user ID. Not isolation |
| Workspace and internet | Agents and tools, and providers, registries, git remotes | TLS; each provider's own sign-in | The app is not in this traffic |
| SSH | App and hosts | Pinned host keys | The host's own security is the user's |
| Link data plane | A device and its paired devices or share recipients | DTLS plus Noise, pinned identity keys | A peer acts with the role it holds |
| Control plane | A device and the Workers, D1, Durable Objects, Firebase Auth | HTTPS and WSS, Firebase ID token, device signatures | Sees metadata, never content |
| Relay | A device and the relay or TURN | Noise on every path | Sees ciphertext, sizes and timing |
| Push | FCM and the device | Payload is only "wake up, room X" | Google sees that a push happened |
| Store | Google Play and the app | Play App Signing, Play delivery | |
| Recipes | GitHub Releases and the app | Ed25519 signature against keys pinned in the app | The download host is untrusted |
| The person | Whoever holds the phone | Phone lock, app lock, FLAG_SECURE | An unlocked phone in other hands is the main gap |

---

## 3. Threats

### 3.1 Attackers

| Attacker | Assumed ability | Wants |
|---|---|---|
| Malicious project or repository | Files the user imports: agent settings, hooks, `.git/config`, package scripts, planted text | Run code at import or at the first agent turn; steal secrets |
| Prompt injection | Text the agent reads: repository files, web pages, command output, Preview console errors, device-tool results, images | Steer the agent to leak, change, push or deploy |
| Malicious package | npm, pip or apt code inside the workspace, including an agent's own dependencies | Steal tokens and secrets; plant a backdoor |
| Malicious share recipient | A granted role on one session or project | Exceed the role, keep access, copy secrets |
| Stolen or unlocked phone | Physical access | Read work and keys; reach paired devices |
| Network attacker | Reads and changes traffic on Wi-Fi, carrier or ISP links | Read or alter traffic; impersonate servers or hosts |
| Compromised control plane or relay | Full control of Workers, D1, Durable Objects, TURN credentials, the Firebase project | Read content, add devices, sit in the middle, deny service |
| Hostile recipe or update | Publishes or substitutes a recipe bundle or base pack | Run commands in every user's workspace |
| Another device on the account | A device that was paired, or one an attacker tries to add | Join the account, keep access after removal |
| Other apps on the phone | Normal app rights; maybe an accessibility service the user enabled | Read files, clipboard or screens; reach loopback services; trigger components |
| Curious operator | Runs the servers as designed and would like to learn more | Read content; build profiles from metadata |

Out of scope: a rooted or compromised operating system; hardware attacks on Keystore; a malicious vendor agent the user
chose (it runs with the user's rights by design; "Verified" means tested behaviour, not vetted intent); Google or
Cloudflare compromised beyond the control-plane case above.

### 3.2 Threats per boundary

**Other apps and the phone**
- Read projects, vault files or keys.
- Read a copied secret from the clipboard.
- Connect to a loopback dev server or a sign-in callback.
- Screen capture or the Recents view shows a secret or a pairing code.
- Trigger actions through an exported component.
- Overlay or accessibility malware taps "Approve".
- A clone of the app from outside Play.

**The workspace**
- A program reads agent sign-ins or app-held secrets.
- A program forges an approval, impersonates the runtime on a helper socket, or asks the credential broker for a token.
- A program shows fake approval sheets.
- A program edits agent settings to disable the guard, or changes the base or tools.
- Native code from outside Play runs in the Play build; a package carries a native add-on or install script.
- An agent acts outside its project, or a fork bomb or memory runaway starts.

**The internet**
- The agent sends code or secrets to its provider, or anywhere, after injection.
- Downloads are altered in transit; a registry package is malicious.
- A push or deploy goes to an attacker's destination.

**SSH hosts**
- Man in the middle at the first connection; a changed host key.
- SSH key theft; hostile terminal escape sequences; a port forward reachable by others on the network; a kept host
  password.

**Link**
- An attacker pairs a device to the account; the server sits in the middle; traffic is read, changed or replayed.
- A recipient exceeds the role, floods input, or denies what they did.
- A QR code is passed on by screenshot or video call.

**Control plane, relay and push**
- Account takeover through the Google account; the server adds or swaps device keys.
- The server learns metadata; one account reads another's rows.
- Free quotas are exhausted by abuse; the relay is used as a free proxy.
- The relay reads, changes or drops frames; Google reads push content; push spam.

**Recipes, updates and Play**
- A malicious recipe bundle; rollback to an old valid bundle; updates withheld so a kill switch never arrives.
- A tampered app or base pack; a fake purchase; Play removes the app.

**The person holding the phone**
- Someone uses the unlocked phone, approves an agent request from the lock screen, weakens settings, or has a stolen
  locked phone.

**Curious operator**
- Reads content on the servers; builds profiles from metadata; ships a recipe or app update that steals.

---

## 4. Controls

### 4.1 Vault and keys

- Each vault record is sealed with Tink AES-256-GCM, the record kind as associated data. The Tink keyset sits in the
  app's no-backup directory, encrypted by an AES-256-GCM key in Android Keystore (StrongBox when present, TEE
  otherwise). Keys are non-exportable.
- Five keysets, so each class can be erased or rotated alone:
  - S: project secrets and deploy variables. No unlock, so sessions start in the background.
  - H: SSH private keys. No unlock, so host sessions reconnect while the phone is locked. Every use still needs an
    approval or a user action.
  - L: Link identity key (Ed25519) and Noise static key (X25519). No unlock, so paired devices connect while the phone
    is locked.
  - G: git and deploy tokens, under a Keystore key that needs the user's authentication for every use (timeout 0:
    strong biometric or device credential). The approval tap is that authentication. Where this key cannot be made,
    no token is stored; the app asks at each push or deploy and keeps the token in memory for that one operation.
    Enrolling a new biometric makes keyset G unreadable; the app says so and asks again.
  - T: two-factor setup keys. Opened to show codes with a strong biometric or the screen lock (on Android 10, a
    biometric only). Removing the screen lock makes it unreadable for good. Never in any backup and never sent over
    Link.
- On Android 13 and later with a TEE KeyMint of version 200 or higher, the Link identity and Noise keys are generated
  inside Keystore and never enter app memory.
- Secrets never sit in plain files, preferences, logs, saved UI state or Android backups. Android backup carries plain
  settings only: never the vault, Link keys, the host list, logs or the workspace. A device identity is never cloned
  to another phone.
- Decrypted secrets live in runtime memory as byte arrays wiped after use. Reveal and copy need the phone lock or the
  app lock, under FLAG_SECURE.
- A keyset that cannot be opened never crashes the app. It starts empty and lists what must be entered again or
  restored from a backup.
- Deleting workspace data crypto-erases all five keysets and their Keystore keys, then deletes the files. Keys go
  before files, and every step can run again after an interruption.
- Backups use age v1 with scrypt and a random salt per backup, from the user's passphrase. The
  passphrase is kept only when the user asks the app to remember it for a project's backups, sealed in keyset S on
  the phone, and is forgotten on request.
- Release builds are never debuggable and never profileable by the shell, so workspace programs cannot read the app's
  memory. The runtime and UI also clear the dumpable flag at start. CI checks the merged release manifest.
- The app never uses custom cryptography.

### 4.2 App lock, screens and clipboard

- Optional app lock with a timeout of immediate, 1 or 5 minutes (default 1). Approval sheets for push, deploy and host
  changes then also need the unlock. Wrong attempts follow the system lockout. The app never wipes data on failed
  attempts.
- Secret screens ask for the screen lock or a biometric even when app lock is off: revealing or copying a secret,
  exporting a private key, a backup with secrets, pairing a device. Turning app lock off, choosing Autonomous and
  creating a share with Terminal input or a higher role also need the unlock.
- FLAG_SECURE covers secret screens, passphrase screens and pairing or invite QR codes. They are hidden in Recents.
- A copied secret is marked sensitive and cleared after about 60 seconds. The app never reads the clipboard by itself.
  Programs may write the clipboard through OSC 52 only after confirmation; reads are always refused.
- Notifications show no content on the lock screen. Approving from a notification needs an unlocked phone.
- Approve buttons ignore obscured touches and are marked accessibility-sensitive.

### 4.3 App guard and credential broker

The guard asks, allows or denies each agent action by class. The rows marked "every profile" hold in all profiles.

| Class | Rule |
|---|---|
| Read inside the project | Allow |
| Change inside the project | Cautious asks; Balanced and Autonomous allow, with a save point first |
| Install packages | Ask, in every profile |
| Read `.env*` | Ask, in every profile |
| Read credential stores and SSH keys (`~/.ssh`, agent sign-in files, `~/.config/gh`, `.netrc`, `.git-credentials`, cloud CLI configs) | Deny, in every profile |
| Delete outside the project | Ask, in every profile |
| Destroy history (delete `.git`, `reset --hard`, `clean -fdx`, `push --force`, touch save point refs) | Ask, in every profile |
| Push, deploy, change a host | Ask, in every profile |
| Device tools (camera, share, clipboard write, notify, ask user) | Consent per tool; camera every time |

- Guard hooks are registered in the base's managed settings. A project file or `--settings` cannot override them,
  and a project's `disableAllHooks` has no effect on them. The managed settings file ships in the app package, is
  bound read-only into the workspace, and its SHA-256 is checked before every agent start. A mismatch refuses the
  start. Hook files for agents that keep them in the user's home are compared at every session start and rewritten
  when changed.
- A hook that is missing, crashes or times out denies. A question with no answer in 30 seconds is denied, never
  handed back to a terminal prompt.
- The guard fails closed. A command it cannot read with certainty (a pipe into a shell, `eval`, decoded strings, an
  expansion as the command word) counts as "ask". "Always allow" is not offered for guarded classes.
- The default profile is Balanced. Imported projects start in Cautious until trusted. Autonomous shows a red warning
  and ends with the session. An agent without a pre-action hook cannot carry the guard and is not offered Autonomous.
- Helpers reach the runtime over app-private Unix sockets, never loopback TCP. Each connection proves a session token
  and the peer UID. Sockets live outside every path the workspace can write. Every approval is a tap in the UI,
  matched by request ID.
- Credential broker: git over HTTPS calls `git-credential-tarra`. SSH uses an agent socket served by the runtime. A
  deploy tool gets its token as an environment variable of the one approved process. The broker answers only git's
  credential-helper protocol, only to a process whose ancestor is `git-remote-http` or `git-remote-https`. The
  approval sheet shows the action, the exact destination, the project, the branch or commit count and the process
  chain. One approval covers one operation. Deny or silence: nothing is stored.
- Tokens are never written to `.git/config`, `~/.git-credentials`, shell files or project files. The app's SSH agent
  is never forwarded to a host. SSH private keys never enter the workspace.
- A security events log records each action, destination and decision, never a token or content. It is kept 90 days.
- The guard reads command lines and the paths a tool names. It does not read what a script says. See section 5.

### 4.4 Project trust

- "Trust this project?" asks on import from a folder, zip or git URL, and again before the next agent session or git
  action when a watched file changed.
- It scans agent settings and hooks (such as `.claude/settings.json`, `.mcp.json`, `.gemini/settings.json`), git
  configuration that can run programs (`core.fsmonitor`, `core.hooksPath`, `core.sshCommand`, `credential.helper`,
  filters, merge drivers, includes, submodule configs, files in `.git/hooks`), package manager settings (`.npmrc`,
  `.yarnrc.yml`, `pip.conf`) and device tools switched on by the project.
- Choices: Trust, Open safely (project hooks off where the agent allows it, Cautious profile), Cancel. The decision
  and the hashes of the watched files are stored per project. Any change asks again.
- Hardened app git in every project: `core.fsmonitor=false`, an empty `core.hooksPath`, `--no-ext-diff`,
  `--no-textconv`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_TERMINAL_PROMPT=0`. In an untrusted project whose config defines
  filters or includes, the app runs no git until the user decides. A hostile test set of 15 configs ran nothing.
- Submodules are not fetched before the project is trusted. A config the scan cannot read (over 1 MiB, more than 32
  includes, an include outside the project) needs a decision. App git refuses a work tree outside the project.
- Vendor agents keep their own trust prompts; the app never answers them for the user.

### 4.5 Save points

- Before every agent turn the app records a save point through a private git index and a ref under
  `refs/tarrasmart/`. The user's branch and index stay untouched. New untracked files are included. Private refs are
  never pushed.
- Undo restores files without rewriting history and records a save point first.
- Ignored files, new secret files, files of 50 MB or more and unignored dependency folders stay out of save points.
- The guard asks before anything that deletes `.git` or the refs. Backups and remotes are the second net.

### 4.6 Redaction, diagnostics and logs

- No analytics, crash, ads or attribution SDK. CI fails if one appears. Firebase libraries are limited to Auth,
  Messaging and App Check.
- A diagnostics report is sent only on request, shown in full first, and sent through the user's own mail app.
- Redaction covers diagnostics, the security events log and copied error text: private key blocks, known token
  formats (Anthropic, OpenAI, GitHub, GitLab, Slack, Google, AWS and the gitleaks rule set), JWTs, authorization
  headers, credentials in URLs, project secret values, `NAME=value` secrets, email addresses, IP addresses, host
  names and project paths. A test corpus with canary secrets must produce zero hits.
- Release logs hold no user content.

### 4.7 Terminal, Preview and device tools

- Terminal: sequences that echo data back as input are off. OSC 8 links show their target; `javascript:` and
  `intent:` targets are refused. Notification sequences become plain, rate-limited notifications. Bracketed paste is
  always on, and a paste with line breaks or control characters into a shell is shown first. A corpus of hostile
  escape sequences runs in tests, for hosts and Link peers too.
- Preview WebView: cleartext only to loopback, HTTPS for everything else. File and content access off. No JavaScript
  bridge into the app. Navigation to another origin opens in the external browser. Camera, microphone and location
  requests denied unless allowed per project. Safe Browsing on, third-party cookies off, mixed content never. Web
  storage is cleared when another project takes the same port. LAN sharing is off by default, per server, and ends
  on a network change or after one hour.
- Device tools (`tarra-mcp`): off per project until enabled, consent on first use per tool, camera every time,
  clipboard write only. "Ask user" sheets show plain text and look unlike the app's own approval sheet.
- Exported components: a launcher activity, a verified App Link for invites (the secret sits in the URL fragment and
  nothing happens before the user confirms), a documents provider guarded by a system-only permission, and Google's
  messaging receiver. Everything else is not exported. All PendingIntents are immutable and explicit. Notification
  actions carry a random per-notification token held in runtime memory and act once. CI fails on an unlisted exported
  component or a mutable PendingIntent.
- Permissions: the release manifest must equal a fixed allow-list. Never requested: all-files access, storage or
  media reads, package listing, overlay, microphone, location, contacts, VPN, install packages, accessibility
  services, the advertising ID.

### 4.8 SSH hosts

- The host key fingerprint is shown before the first connection and then pinned. A changed key blocks the connection
  with a hard warning showing both fingerprints; the old key is removed only by hand.
- SSH keys sit in keyset H and are used only per approved action. A host password is used once to install the app's
  key, then forgotten.
- Port forwards bind to loopback only.
- Hook events from a host come back as files over the existing SSH connection. No port listens on the host or the
  phone, and nothing of the phone (token, key) is written to the host. Host installs run downloads only after the
  pinned SHA-256 matches. Host sessions have no app guard; the host's own account limits what the agent can do.

### 4.9 Link end-to-end encryption

Details are in [link-protocol.md](link-protocol.md). In short:

- **Identity.** Each device makes an Ed25519 identity key at first Link use. It also holds an X25519 Noise static key,
  signed by the identity key. The signature travels in the handshake and the Noise XX handshake checks it.
- **Signed device list.** The account's devices form an append-only chain of entries (add, remove, rotate, recover),
  each signed by a device already in the list. The server stores and serves the chain but cannot forge it. Every
  device checks the whole chain before it trusts a key. A server removal without a device signature is accepted,
  because it can only take access away. An unsigned addition is never accepted. A chain that does not extend the one
  a device holds (a reset) is never accepted silently: the device shows a hard warning and asks to pair again by QR.
- **Pairing.** Pairing starts on a device that already has Link. A QR carries the device ID, the identity key and a
  10-byte (80-bit) one-time secret; the room is named by a hash of the secret and lives 5 minutes. The connector has
  no camera and takes the typed 16-character code instead. Noise XX runs, then each side proves it holds the secret
  with an HMAC over the final handshake hash. Both screens then show a 6-digit safety code from the handshake hash
  and both nonces. A commit-reveal step comes first, so an attacker on the signalling path cannot grind keys until
  both codes match (about 2^20 handshakes without it; about 10^6 per attempt with it). Pairing is rate-limited and
  the room closes after one use. Sign-in alone never adds a device.
- **Connect.** A device sends an offer with its DTLS fingerprint, both device IDs, a random nonce and a timestamp,
  signed with its identity key. The offer and every ICE candidate are encrypted to the receiving device's X25519
  key, so the control plane never sees LAN addresses. The receiver checks the signature, that the sender is in the
  signed list or holds a live share grant, that the timestamp is within 2 minutes and the nonce is new, and that the
  signed room matches the room it arrived in. Each side checks the peer's DTLS fingerprint against the signed one.
  Then Noise XX runs inside the channel, on every path, including the relay, which has no DTLS.
- **Forward secrecy and rekey.** Every Noise session uses fresh ephemeral keys. After 1 GiB in either direction or 1
  hour, the peers run a new handshake on the same channel. A decryption failure ends the session. Nonces never repeat.
  Noise static keys rotate every 30 days through a new signed binding. Identity rotation is available on demand.
- **Relay.** It forwards opaque frames between the two authenticated members of one room and stores nothing. It sees
  the two devices, their IP addresses, timing and frame sizes. A relay ticket is minted only for a member of the
  room.
- **What is authenticated.** The peer device's identity, the link between signalling and transport, and freshness.
  The person behind the device is not. A stolen, unlocked device stays that device until revoked.
- **Revocation.** A signed "remove" entry is pushed through signalling. Online peers drop the key at once; the target
  is well under 60 seconds. Pushes carry only "wake up, room X" with a fresh random room each time.
- **Lost device.** Revoke it from another device. With no other device left, block it from the web (deny-only) and
  sign out everywhere. With every device lost, a saved recovery code lets a new phone read the chain from its first
  entry, remove the lost devices and join with one `recover` entry signed by the recovery key; the server never holds
  the code. "Start over" needs the app's account session and a Google sign-in at most 5 minutes old, waits 24 hours,
  and sends a security alert and a wake to every listed device, any of which can cancel. A first (genesis) entry is
  accepted only from a device registered by the app with App Check, never from a connector or guest session.
- **Shares.** The sharing device holds the data and enforces the role.
  - Roles: View only (watch one session), Terminal input (type into one session), Workspace (read and write the shared
    project's files), Developer (terminal, files and Preview inside the shared project), Owner (everything the sharer
    can do in that scope, including managing the share). Scope is one session or one project. Every share has an
    expiry.
  - Invite by link `https://<domain>/s/<share-id>#<secret>`: the secret sits after `#`, which browsers never send to a
    server. The recipient's handshake must prove the invite secret. The sharing device shows the recipient's account
    and the safety code and approves for every role; the grant binds to the key the handshake used. The role is read
    again on every frame.
  - The sharing device shows who is connected, the role and the time left, with one-tap Stop, and keeps an activity
    log (connections, role, file actions, the fact of input, not the text). Revoking closes channels at once and
    deletes the grant.
  - Secret values are masked on the sharing device, before encryption, in everything a recipient receives, one `*` per
    byte. Every recipient view starts from a masked snapshot.
  - A share recipient receives no file stream. File transfers run between a person's own devices only. The sender and
    receiver both check a deny list: agent credential files, app keys, the vault, secret files (`.env*` except
    example forms) and `.tarra/`. Links are resolved and never followed out of the folder. Names with `..`,
    backslashes, control characters or an absolute path are refused. The receiver moves a file into place only after
    its SHA-256 matched.

### 4.10 Server data minimisation and abuse control

- No content fields exist. CI checks the schema against a column allow-list and checks Durable Object storage keys.
- Every query is scoped to the verified user ID. Authorisation tests and OWASP ZAP run against the Worker API.
- Signalling is deleted on delivery, within 10 minutes at most. Relay frames are never stored. No connection log is
  kept: only quota counters. Tarrasmart code stores no IP addresses. Cloudflare keeps its own under its terms.
- Account deletion removes server rows at once on request, in the app and on the web.
- Rate limits are per account, device and IP, with a rate-limiting rule in front of the Worker. Limits count only
  after a request is authenticated, keyed by the verified identity; a caller-chosen value never keys a limit alone.
  Wake-ups and pairing rooms are rate-limited. The relay is capped at 60 minutes and 1 GB per account per day (half
  on a trial account). New relay sessions stop at 80 % of a global daily Durable Object budget, while signalling,
  pairing and wakes keep a reserved share. Local work continues when the servers are busy or down.
- The device-list chain is compacted into a signed checkpoint that keeps the last 50 entries. Entitlements are
  signed by the server and checked by the app.

### 4.11 Supply chain: signed recipes, bundles and builds

- **App.** Gradle dependency verification with SHA-256 for every artifact, one version catalog, CI actions pinned by
  commit, least-privilege tokens, Dependabot. Play App Signing, with a separate upload key kept offline.
- **Native helpers.** Built in CI from pinned source. They ship in the signed app package, in the native library
  folder, and are 16 KB aligned.
- **Play's code rule.** What AI Code installs by itself comes from Play or is interpreted: PRoot and helpers in the
  app package; the base, Node, Python with `uv`, git and permissively licensed agents in Play on-demand modules. Agent
  installs from vendors are interpreted packages only, with install scripts off; an agent install in which a native
  file appears is removed. `apt` installs only from the Play-delivered set. Agents whose terms forbid redistribution
  run through hosts or Link. A project's own dependencies are the user's install: installed only when the user taps
  Install dependencies, with the exact command and its source shown first, npm with install scripts off. The
  Next.js, Expo, FastAPI and Flask templates download native packages from npm or PyPI when the user installs or
  builds (the SWC compiler, Expo's build tools, compiled wheels such as pydantic-core and MarkupSafe); the React
  (Vite), VitePress, Express and Node script templates download only JavaScript and WebAssembly. The app never
  downloads or runs native code on its own. PRoot maps guest programs instead of executing files from app data.
- **Workspace base.** Debian 13 arm64, built from a pinned snapshot with a fixed build date. A base manifest (archive
  and per-file SHA-256) is signed with an offline Ed25519 key. Its hash is pinned in the app. It is checked before
  extraction and at repair.
- **Agent installs.** The exact command is shown first. The binary is never modified, and auto-update is turned off
  through the vendor's documented setting. Integrity per installer kind:
  - release archive: SHA-256 per version pinned in the recipe, vendor release host only;
  - vendor install script: script SHA-256 pinned per recipe version, a changed script stops the install;
  - apt repository: repository key fingerprint pinned in the recipe, apt verifies;
  - npm: exact version and `dist.integrity` pinned, the tree installed with `npm ci --ignore-scripts
    --omit=optional` from the recipe's lockfile, and a post-install scan must find no native file;
  - uv and PyPI: exact version and file hashes pinned;
  - custom agent (Advanced): none. The user owns the trust decision.
- **Recipes.** Signed JSON, never code. Install steps use only the installer kinds above, with parameters. Hook
  templates may call only helpers from the app package. Free-form shell exists only in Custom agent, typed by the
  user. The signing key is Ed25519, made and kept on an offline machine, encrypted at rest, in two copies in separate
  places, never on CI or GitHub. The app pins two public keys, current and next, so a stolen key is answered by
  rotation through the successor. A bundle carries a schema version, a sequence number and a creation date, and no
  expiry, so a wrong phone clock never breaks a check. A bad signature or a lower sequence than the one held is
  refused. The app keeps the last good bundle and shows its age.
- **Kill switch.** Blocked versions refuse to start and offer the last good one. The app checks at start and every 6
  hours while a session runs. Bundles are hosted on GitHub Releases and a free mirror. The hosts are untrusted; the
  signature carries the trust.
- **tarra-link.** Public source (source available under FSL-1.1-ALv2 from release 1.0.4; releases up to 1.0.3 stay
  Apache-2.0), reproducible Go build with a pinned toolchain and trimmed paths, checksums signed with the offline key.
- **Scanning and licences.** semgrep, gitleaks, trivy or grype, MobSF, Android Lint, ktlint, detekt and OWASP ZAP run
  in CI or before releases. An SBOM (CycloneDX for the app, syft for the base and connector) is published with each
  release. CI fails on an unknown licence. GPL components stay separate programs with a published source offer.
- **Published so others can check.** The Link protocol with test vectors, this threat model, the `tarra-link` source,
  recipes and the pinned public-key fingerprints, workspace build scripts, the server schema and the control-plane
  Worker source.

### 4.12 Control summary

| Threat | Main controls |
|---|---|
| Lost or stolen phone | File-based encryption, Keystore, app lock, secret screens behind the phone lock, no lock-screen content, revoke from another device or the web, recovery code |
| Malicious workspace program | Vault outside the workspace, non-dumpable release builds, per-use key for tokens, private keys never in the workspace, socket checks, broker rules |
| Malicious agent or injection | Guard, approvals for outward actions, save points, Cautious profile, honest limit on what is judged |
| Malicious project | Project trust, hardened app git, no submodules before trust, Open safely |
| Hostile network | TLS, DTLS plus Noise, pinned host keys, signed offers, pinned hashes for installs |
| Compromised or curious server | End-to-end encryption, signed device list, encrypted signalling, no content fields, no IP storage, minimisation |
| Malicious recipe or update | Offline Ed25519 key, two pinned keys, sequence numbers, structured steps, exact command shown, Play signing, signed base manifest |
| Another device on the account | QR pairing with one-time secret, safety code with commit-reveal, signed list, "new device" notices, revocation |
| Shares | Role enforced on the sharing device, host approval, expiry, masking, activity log, instant stop |
| Supply chain | Pinning, signatures, no install scripts, SBOMs, scanners, reproducible parts |

---

## 5. Accepted limits

The design accepts these on purpose. Each is shown to the user where it matters.

1. **An agent has your rights in the workspace.** It can read, change, delete and send anything the workspace
   reaches: every project, agent sign-ins and the network. Why: the agents are unmodified vendor CLIs. What to do:
   use save points, keep Cautious or Balanced, read approval sheets, back up projects.
2. **Safety profiles are approval policies, not isolation.** No vendor sandbox works under PRoot. What to do: treat
   Autonomous as unprotected and use it only for work you can undo.
3. **PRoot is not a security boundary.** Every workspace program runs as the app's Android user. It can read the
   app's files and use any Keystore key that needs no unlock. Keysets S, H and L therefore protect against other
   apps, backups and a stolen powered-off phone, not against the workspace. Git and deploy tokens sit under a key
   that needs your authentication for each use. What to do: do not run untrusted code in the workspace; trust
   projects only when you know them.
4. **The guard judges what an agent asks to do, not what a program does after it starts.** A script the agent wrote,
   a package's install script, a `Makefile`, `package.json` scripts, `.git/config` and shell start files run
   unjudged. The guard stops mistakes and plain or moderate prompt injection. The boundary against an agent steered on
   purpose is the workspace, save points and project trust. What to do: read what an agent wrote before running it.
5. **Prompt injection can steer an agent within allowed actions.** Approval fatigue is real. What to do: keep
   outward actions on ask, read the destination in each sheet.
6. **The workspace has open internet access.** The app cannot limit where a program sends data, because it has no
   VPN by design. What to do: see the Privacy screen; use provider-side controls.
7. **Agent sign-ins live in the workspace.** The app never reads them, so it cannot encrypt them. A deploy CLI you
   sign in to inside the workspace keeps its token there. They are excluded from every app read, backup,
   diagnostic and transfer. What to do: sign out on the provider's website after a loss; rotate tokens.
8. **Loopback is reachable by other apps.** Local previews and sign-in callbacks listen on the phone's loopback
   address. The app's own channels never use loopback TCP. What to do: put a password on a dev server that holds
   secrets; keep LAN sharing off.
9. **Terminal input or a Developer or Owner share gives wide control.** Anyone with Terminal input to a shell can do
   anything you can do in the workspace. Masking does not cover altered values a program prints, or Preview
   streams. What to do: share only with people you trust; use View only; set short expiries; Stop at once if in doubt.
10. **A paired device acts with your rights.** It can do in your workspace, or on your computer through the connector,
    what you can do there. What to do: pair only your own devices; turn on app lock; revoke at once when one is lost.
11. **You trust the app the team ships.** Servers cannot read your work, but a malicious app update could. Mitigations:
    the protocol, this threat model, the connector, the server schema and the Worker source are public; the app has
    no remote code; recipes are signed data. What to do: install only from Google Play.
12. **A rooted or compromised phone defeats every app-level control.** Out of scope. Keystore keys stay
    non-exportable where hardware allows.
13. **Metadata cannot be avoided.** The control plane sees which devices belong to an account, who connects to whom
    through a room, relay sizes and timing, and IP addresses in transit (Cloudflare and Google see these too). What
    to do: nothing for content; it is encrypted.
14. **An unlocked phone in other hands.** App lock is a gate, not encryption. It does not stop code already running in
    the workspace. App lock is off by default. What to do: turn on app lock; keep the phone lock on.
15. **The first entry of an account's device list can still be posted by someone with your Google sign-in and the
    real app on an attested phone,** when the account has no Link or after Start over. Defence: the 24-hour wait,
    the alert to every listed device and cancel from a listed device. What to do: keep a device paired; watch alerts.
16. **A device with an old key can be impersonated until revoked.** A stolen identity key allows impersonation until
    the device is revoked. Forward secrecy keeps earlier sessions safe.
17. **Agents without a pre-action hook cannot carry the guard.** The agent's card says so and Autonomous is not
    offered.
18. **Packages and registries.** A malicious package from npm, PyPI or Debian can run in the workspace. A transitive
    dependency of an npm agent resolves at install time unless lockfile pinning works. What to do: install only what
    you need; read the exact command shown.
19. **Hosts over SSH.** The host's own security is yours. Host sessions have no app guard.
20. **Single points of failure.** Play enforcement against Linux workspaces, free-tier quotas on the control plane
    (the relay may show "Relay is busy" until 00:00 UTC) and a small team holding the signing keys. Local work
    continues without the servers.
21. **Your AI provider, git host, deploy target and server provider see what you send them,** under their own terms.
22. **Sideloaded clones.** Only the Google Play build is supported.

---

## 6. Self-assessment

The team attacks these controls itself, in repeated test passes. This is a self-assessment, not an independent
assessment.

---

## 7. Reporting a vulnerability

Send reports to **code@tarrasmart.com** with the subject tag "[security]". The contact file is
`https://code.tarrasmart.com/.well-known/security.txt` (RFC 9116). English and Indonesian are accepted.

In scope: the Android app, `tarra-link`, the Worker API, recipes and their signatures, the base build, the website.

Out of scope: vendor agents (report to the vendor), the Google, Cloudflare and GitHub platforms, social engineering,
volume denial of service against free tiers, physical attacks, reports that need a rooted phone.

Please test only your own accounts and devices, avoid privacy violations, data loss and service disruption, keep any
data you see to the minimum needed to show the problem, and give reasonable time to fix before you disclose. Targets:
acknowledgement within 3 business days, triage within 10, fixes within 30 days for critical, 60 for high and 90 for
medium, with disclosure coordinated at the fix or after 90 days, whichever comes first.
