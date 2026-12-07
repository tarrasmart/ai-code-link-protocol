# ai-code-link-protocol

The Link protocol and the threat model of Tarrasmart AI Code. Link connects a phone with other phones and with
computers running `tarra-link` (`https://github.com/tarrasmart/tarra-link`), end to end encrypted: Noise XX inside
WebRTC data channels or a relay that carries only ciphertext. Tarrasmart's servers pass signed, encrypted signalling and
never see session content.

| File | Holds |
|---|---|
| `link-protocol.md` | Signalling WebSocket and the signed, encrypted envelope; relay framing; keys and the Noise-key binding; the device-list document; pairing; session handshake; path order; transport and mux frames; control messages; shares; terminal streams and file transfer; rotation, revocation and recovery; error codes and limits |
| `threat-model.md` | What the system protects, components and trust boundaries, threats, controls, accepted limits and how to report a vulnerability |

Both files are plain Markdown; read them here or in any Markdown viewer. There is nothing to build. Test vectors for
keys, IDs, the device list, the envelope, pairing, the session handshake and the mux frame are in `tarra-link` under
`internal/linknoise/testdata/`, used by the test suites of `tarra-link` and of the Android app.

## Licence

Source available under the Functional Source License 1.1 with the Apache 2.0 future licence (`FSL-1.1-ALv2`), full
text in `LICENSE`. Copyright 2026 PT Tarrasmart Teknologi Indonesia. In plain words:

- You may read, check, change and use the protocol and these documents yourself, for your own work, for teaching, for research, and in
  services you provide to someone who uses it under the same terms.
- For two years from each release you may not offer it, or a product built on it, as a competing commercial product
  or service.
- Two years after each release, that release is also available under the Apache License 2.0.
- The names "Tarrasmart" and "Tarrasmart AI Code", the Tarra character and the logos are not licensed by these files.

The `LICENSE` text governs; this summary does not change it.

## How this repository is kept

This is a read-only mirror of folders of the private AI Code repository, exported from its `main` branch by a script
that copies only the listed folders and refuses secrets, private paths and large files. Each mirror commit is one
release, named by its date. Pull requests and issues are read; an accepted change is applied in the source repository
and arrives here with the next mirror commit. Contributions are accepted under this repository's licence and must be
your own work or yours to license.

Security problems: write to `code@tarrasmart.com` with the subject "[security]" (disclosure policy at
`https://code.tarrasmart.com/security`). The other public parts of AI Code and their licences: `https://code.tarrasmart.com/open-source`.
