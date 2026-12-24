# Plan

A local MCP server for Tuta Mail. Security comes first: the password and the second
factor are needed once, to sign in, and are never stored.

## Decisions

| Question | Decision | Why |
| --- | --- | --- |
| Language | Rust | Tuta's own SDK is written in it |
| Access to Tuta | The [official SDK](https://github.com/tutao/tutanota/tree/master/tuta-sdk), unmodified and pinned to the commit of a release | No third party handles the password and the keys. What the SDK lacks (TOTP, mail bodies, search, drafts) is written here, without cryptography of our own |
| Sending | Not offered. The assistant saves drafts, and the user sends them in Tuta | A limitation of the official SDK: it encrypts a mail's key for a recipient, but keeps the result private, so the send request cannot be built. See [the details](ARCHITECTURE.md#why-it-cannot-send-mail) |
| MCP transport | stdio, and HTTP on a local address on request | No port by default. HTTP is for assistants in containers: a token to connect, approval in the server's terminal |
| Session storage | The system store: Keychain, Credential Manager, Secret Service; memory only on request | One library (`keyring`) for all systems, and no secrets in files |
| Second factor | TOTP first | Hardware keys come as a separate step |
| Moving to Trash | A person approves, through MCP elicitation or in the server's terminal | The model cannot approve its own actions. If nobody can be asked, the action is refused |
| Deletion | Only moving to Trash | The server has no permanent deletion at all |
| License | GPL-3.0-or-later | Required by the SDK |

## Stage 1: a working version

- [x] Structure, linters, CI
- [x] `login` (password and TOTP), `status`, `logout`
- [x] Folders, listing, reading, search
- [x] Marking as read and unread
- [x] Moving to Trash, with approval
- [x] `--read-only`
- [x] HTTP for assistants in containers
- [x] Trying sign-in, listing, reading and drafts with a live Tuta account
- [ ] Trying search, marking, Trash and restoring with a live account

## Stage 2: comfort and reliability

- [x] Saving drafts and draft replies
- [x] Restoring from Trash
- [x] Warnings about doubtful senders
- [x] Audit log
- [x] `--in-memory`
- [x] Docker Compose
- [ ] Changing and deleting drafts
- [ ] Reading a whole conversation
- [ ] Attachments: saving to a chosen folder
- [ ] Choosing an alias to write from
- [ ] Signed builds for macOS, so that Keychain does not ask again after each update

## Stage 3: sending

- [ ] TODO: open a pull request at [tutao/tutanota](https://github.com/tutao/tutanota) that
  makes the fields of `PubEncSymKey` in the Rust SDK readable: the encrypted key, the
  protocol version, and the key versions of sender and recipient
- [ ] Once a release has it: `send_message` and `reply_to_message`, with the user's
  approval of the exact text and recipients

## Stage 4: extensions

- [ ] Approval in the flow of MCP 2026-07-28 (the server speaks 2025-11-25 for now)
- [ ] Hardware keys (WebAuthn, CTAP2)
- [ ] An encrypted file (Argon2id) for machines without a system store
- [ ] Several accounts

## Known risks

- **Tuta's API is undocumented.** Third-party clients are unsupported and may conflict
  with the terms of service. The server may turn the client away at any time.
- **The SDK is made for Tuta's own apps.** It has no promise of stability. Tuta may turn
  away old versions, so the pinned commit has to follow its releases.
- **Newer encryption.** Tuta is moving accounts to a new format for stored data that the
  Rust SDK cannot read yet. Such mail is reported as unreadable.
- **The model sees the mail.** Whatever the MCP client reads goes to the provider of
  the model. End-to-end encryption does not cover that part.
- **Injection through mail.** A message can contain instructions for the model. That is
  why it cannot send, and why moving to Trash needs a person's approval.
