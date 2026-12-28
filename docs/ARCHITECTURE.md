# Architecture

```text
MCP client ──stdio or HTTP──> server ──> mail::Mailbox ──> mail::tuta ──> tuta ──HTTPS──> Tuta
                                │                              │          │
                                └─ asks the user               │          └─ official SDK
                                                               └─ session::SystemStore
```

| Module | Responsibility |
| --- | --- |
| `cli` | The command line, declared with `clap` |
| `commands` | `login`, `logout`, `status`, `serve`, `sign-in`, `token` |
| `handover` | Bringing a session from `sign-in` to a waiting server |
| `session` | The `SessionStore` trait and the system credential store |
| `mail` | The `Mailbox` trait, its data types and reply logic |
| `mail::tuta` | `Mailbox` for Tuta: listing, search and what the user gets to see |
| `tuta` | Tuta's official SDK and what it lacks: sign-in with a second factor, mail bodies, drafts |
| `server` | The MCP tools |
| `server::confirm` | Asking the user through the client, and wording the question |
| `server::audit` | The optional record of tool calls |
| `server::http` | The HTTP server and its access checks |
| `server::terminal` | Asking the user in the server's own terminal |
| `token` | The token for HTTP clients |

Two traits keep the parts apart. `Mailbox` lets the tests drive the whole server
with a mailbox in memory. `SessionStore` leaves room for other stores, such as an
encrypted file on machines without a system store.

## The official SDK

Mail access goes through [Tuta's own Rust SDK](https://github.com/tutao/tutanota),
unmodified and pinned to the commit of a release. All cryptography is the SDK's. The
module `tuta` adds the requests that the SDK does not make itself.

### Why it cannot send mail

This is a limitation of the SDK, not a choice of features. To send an end-to-end
encrypted mail, the client encrypts the mail's key with each recipient's public key and
passes the result to Tuta's `SendDraftService`. The SDK does have that encryption
(`AsymmetricCryptoFacade::asym_encrypt_sym_key`), and it is public. But the fields of what
it returns, `PubEncSymKey`, are private to the SDK: `pub_enc_sym_key_bytes`,
`crypto_protocol_version`, `sender_key_version` and `recipient_key_version`. So another
program can encrypt the key and then has no way to put it into the request.

The ways around it are worse than not sending:

- Writing that part of the cryptography here is ruled out: mistakes would be silent and
  would expose mail.
- A patched copy of the SDK, or a third party's, would handle the password and the keys
  without being Tuta's code.

So the assistant saves drafts, and the user sends them in Tuta. That is also the safest
form of approval.

TODO: open a pull request at [tutao/tutanota](https://github.com/tutao/tutanota) that makes
these fields readable. Once a release has it, sending can come back.

### Other gaps

- **Newer encryption.** Tuta's own apps can already store data in a newer format (AEAD),
  switched on account by account. The Rust SDK cannot read it yet. Such messages
  are still listed with what Tuta does not encrypt, such as the sender's address and the
  date. They are marked `unreadable`, and the result carries a `notice` that asks the
  assistant to tell the user. Search includes them unless that data rules them out.
- **Old passwords.** The SDK knows only Argon2id, not the older bcrypt.
- **Standard output.** Earlier releases of the SDK printed a line to it when loading the
  server's data types, which would break MCP over stdio. As a precaution, `tuta::rest`
  loads the types and hands them to the SDK as a file.
- **Panics.** The SDK panics on some unexpected answers. They are caught, for
  keys even separately for each message, so that one mail cannot hide the others. Only
  their place in the code is logged, since the panic's message can quote mail.

## Security model

**What is stored.** A session is the address, the account's id, an access token and
the passphrase key, wrapped by a key that Tuta's server hands out for that session. Whoever has a
working session can read the mailbox, so treat it like a password. Unlike a
password, it can be revoked: with `tutamcp logout`, or in Tuta's settings under
Login.

With `serve --in-memory` nothing is stored: the session and the HTTP token exist only in
the process, and the session is closed when the server stops. Other programs then cannot
get at the session through the credential store or by starting `tutamcp` themselves. If
the process is killed or crashes, the session stays open on Tuta's side, though its keys
are lost, until it is closed in the settings.

**In a container.** `compose.yaml` runs the server with `--in-container`, which lets it
listen on more than loopback, and publishes the port on the computer's `127.0.0.1` only.
Containers in its network can connect too, but need the token like everyone else. The
container has no shell, no privileges, a read-only file system and no Docker log, since
its terminal can show mail.

There the server runs in the background and waits for `tutamcp sign-in`, a second process
in the same container. That one asks for the password and the code, signs in, and passes
only the session on, through an abstract Unix socket: it is no file, and is visible only
within the container's network namespace. Both sides check that the other runs as the same
user. The server takes one session, closes the socket and never gives the session out.
`sign-in` shows the token in its own terminal, which Docker does not log. If the handover
fails halfway, the session is closed.

**Malicious mail.** A message can carry instructions aimed at the model. The server
tells the model to treat mail as data, but that is only a request. The real limits
are in code:

- There is no tool that sends mail.
- With `--trash-without-asking`, which `compose.yaml` sets, the next two points do not
  apply. A tricked
  assistant can then move mail to Trash unnoticed. It can be restored until Tuta
  empties Trash. `--audit-log` tells which messages were moved.
- Trashing waits for the user. If the user cannot be asked, does not
  answer or does not clearly approve, nothing happens.
- The question is built by the server. It shows the messages as they are in
  the mailbox, not as the model describes them. Invisible and text-reordering
  characters are removed from the question, and from drafts, so that the user sees
  everything a draft contains before sending it. Subjects and addresses are cut, so that
  a long one cannot push the question off the screen.
- Log records are written without control characters, since they share the terminal with
  the question and can quote what a client sent.
- Text that Tuta would not display is kept from the model where it can be recognised:
  invisible characters, and elements that their own style hides, shrinks or gives the
  colour of the background. Other tricks can still get through.
- Everything a sender chooses is limited in size: subjects, names, the number of
  recipients, and the body with its tags and attributes. So one mail cannot flood the
  model, crash the server or keep it busy.
- A reply goes where the sender's `Reply-To` says. The model gets the addresses, and has
  to tell the user if they are not the sender's.
- With `--hide-codes`, which `compose.yaml` sets, mail that seems to give access to an account is hidden from the
  model, against mail that makes it pass on a sign-in code. It goes by typical words
  (`mail::secrets`), so it reduces the risk and does not remove it. Searches always return
  hidden mail, so that they cannot be used to guess its content. The question before
  trashing shows the real subject, since it is for the user.
- A failed sender check (SPF, DKIM and DMARC, or the key of an encrypted mail) is
  reported to the model, and to the user before trashing the message.
- Drafts need no approval, since only the user can send them. Restoring from Trash needs
  none either, and works only for messages that are in Trash.

**Audit log.** `--audit-log` records every call that reaches a tool, including those the user refused. In
the container setup it is out of the assistant's reach. It is written after the call,
and a failure to write is logged but does not stop the server. The log takes at most
about 150 MB and then drops its oldest lines, so an assistant that makes very many calls
can push earlier ones out.

**Logs.** They go to stderr, and `TUTAMCP_LOG` sets their level. Whatever it says,
other libraries never log below `info`, because their detailed logs contain mail.

**HTTP.** With `--http` the server listens on a loopback address only, unless run
`--in-container`, and checks a
random 256-bit token, kept in the credential store, before looking at a request. It
also refuses browsers (any `Origin`) and unknown `Host` names. The client is not
trusted to ask the user, since whoever holds the token could answer its own question.
The server asks in its terminal instead, with a new code for each question, so that a
late answer cannot approve the next one. The token still allows reading all mail,
marking it, saving drafts and restoring from Trash. The connection is not encrypted, but stays on the computer.

**Not covered.**

- The model provider sees every message the assistant reads.
- Other MCP servers in the same client could be used to leak what was read.
- Other programs running as your user. Without `--in-memory`, they may be able to read the session from the
  credential store, or simply start `tutamcp serve --confirm client` themselves and
  then read and trash mail without asking you.
- `--confirm client` hands the approval step to the MCP client entirely.

**Dependencies.** The official SDK handles the password at sign-in and all keys, so it is
pinned to an exact commit. Review its changes before moving the pin.
