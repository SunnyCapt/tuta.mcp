# tuta.mcp

A local, security-first [MCP](https://modelcontextprotocol.io) server for
[Tuta Mail](https://tuta.com). It lets an AI assistant read and search
your mail and draft answers, without ever holding your password. You send the drafts
yourself, in Tuta. The command is called `tutamcp`.

> [!WARNING]
> This is an unofficial project, not affiliated with or endorsed by Tuta. Tuta's
> API is undocumented and third-party clients are unsupported, so using this may
> conflict with their terms of service. The project is at an early stage: try it
> with a test account first.

## Why it is safe by design

- **No stored password.** You sign in once, with your second factor. Only the
  resulting session is kept, and you can revoke it at any time.
- **Secrets stay in the system store**: Keychain on macOS, Credential Manager on
  Windows, the Secret Service on Linux. Never in a file.
- **Or nowhere at all.** With `serve --http --in-memory`, and always in Docker, the session
  is kept only in the server's memory and closed when the server stops.
- **No open port** unless you ask for one: by default the server talks to its client
  over stdin and stdout only.
- **It cannot send mail.** The assistant writes drafts; you review and send them in Tuta.
- **A human approves** every move to Trash, unless you turn that off. The Docker setup
  does.
- **No permanent delete.** The code for it does not exist here. Tuta itself may empty
  Trash after a while.
- **Tuta's own cryptography**, from its [official SDK](https://github.com/tutao/tutanota),
  used unmodified.

One thing it cannot protect: whatever the assistant reads is sent to the provider
of its model. Read [the security model](docs/ARCHITECTURE.md#security-model)
before you connect a real mailbox.

## Quick start

First get the code:

```sh
git clone https://github.com/SunnyCapt/tuta.mcp && cd tuta.mcp
```

The examples connect Claude Code; other MCP clients work too.

**1. All on your computer, over stdin and stdout.** Needs [Rust](https://rustup.rs).

```sh
cargo install --path . --locked
tutamcp login
claude mcp add tuta -- tutamcp serve --hide-codes
```

**2. Server on your computer, assistant in a container, over HTTP.** Needs Rust, and
Docker Desktop or OrbStack.

```sh
cargo install --path . --locked
tutamcp serve --http --in-memory --hide-codes   # asks you to sign in, then prints the token
```

**3. Server in Docker, over HTTP.** Needs only Docker.

```sh
docker compose up --detach --build
docker compose exec tutamcp tutamcp sign-in   # asks you to sign in, then prints the token
```

In 2, keep that terminal open: the server asks there before it moves mail to Trash. In 3,
it does so without asking, and runs in the background until `docker compose down`
([more](#in-docker)). Connect the assistant:

```sh
# In a container. On the computer itself, use 127.0.0.1 instead of host.docker.internal.
claude mcp add --transport http tuta http://host.docker.internal:8765/mcp \
  --header "Authorization: Bearer <token>"
```

`--hide-codes` keeps sign-in codes and password links from the assistant; the Docker setup
always sets it. Add `--read-only` at the end if the assistant should change nothing.
[All options](#options-of-serve).

## Install

You need [Rust](https://rustup.rs). In a checkout of this repository:

```sh
cargo install --path . --locked
```

## Use

Sign in, in a terminal:

```sh
tutamcp login
```

Then add the server to your MCP client. For Claude Code:

```sh
claude mcp add tuta -- tutamcp serve --hide-codes
```

For clients configured with JSON:

```json
{
  "mcpServers": {
    "tuta": { "command": "tutamcp", "args": ["serve", "--hide-codes"] }
  }
}
```

| Command | What it does |
| --- | --- |
| `tutamcp login [email]` | Sign in with password and authenticator code |
| `tutamcp status` | Check that the session still works |
| `tutamcp logout` | Close the session on the server and forget it |
| `tutamcp serve` | Run the MCP server |
| `tutamcp token` | Print a new token for `serve --http` |
| `tutamcp sign-in` | Sign in for a server that waits in the same container |

### Options of `serve`

- `--read-only` offers only the tools that change nothing.
- `--confirm ask` (default): the server asks you through MCP elicitation. If the
  client does not support that, trashing is refused.
- `--confirm client`: the server does not ask, and relies on the client's own
  approval prompt for tools. Use it only if your client shows one, and never
  auto-approve `trash_messages` there.
- `--trash-without-asking` moves mail to Trash without your approval, also with `--http`.
  A mail with hidden instructions could then make the assistant trash others. They can be
  restored until Tuta empties Trash.
- `--hide-codes` keeps the content of mail from the assistant that seems to give access
  to an account: sign-in codes, and links to reset a password, confirm an address or sign
  in. The assistant sees the sender and date, and is told to point you to Tuta. Such mail is
  recognised by typical words in several languages, so some is missed, and some harmless
  mail is hidden. A listing only knows the subject. Text searches also return hidden mail.
- `--audit-log <file>` appends a line of JSON for every tool call: the time, the tool,
  the message ids and the outcome, but no mail content or addresses. A file
  that reaches 10 MB is renamed to `<file>.1`; 14 of those are kept.
- `--http [address]` serves over HTTP instead, on `127.0.0.1:8765` unless you give
  another local address. See below. Stdin and stdout then no longer speak MCP: the
  terminal is where you approve actions.
- `--in-memory`, with `--http`, keeps the session in memory only. See below.
- `--wait-for-sign-in`, with `--in-memory`, waits for `tutamcp sign-in` instead of asking in
  this terminal. Only on Linux; the Docker setup uses it.

### An assistant in a container

An assistant in Docker cannot start `tutamcp` on your computer, and should not get
your session. Run the server on the computer itself and let the assistant connect:

```sh
tutamcp token          # once; prints the token for the client
tutamcp serve --http --hide-codes   # keep this terminal open
```

In the container, for example with Claude Code:

```sh
claude mcp add --transport http tuta http://host.docker.internal:8765/mcp \
  --header "Authorization: Bearer <token>"
```

Before anything is moved to Trash, the question appears **in the terminal of
the server**, and you approve it by typing the code shown there. The assistant cannot
answer it, even if it has a shell and the token. Allow for a long tool timeout in the
client: the server waits up to five minutes for you.

To keep the session out of the credential store, add `--in-memory`. The server then
asks for your address, password and code when it starts, prints a token that is valid
until it stops, and closes the session when you stop it or close the terminal. (On
Windows, stop it with Ctrl+C.) You need
neither `tutamcp login` nor `tutamcp token`, but have to give the client the new token
after every start.

### In Docker

The server can run in a container itself, in the background. You need no Rust then, only a
checkout of this repository:

```sh
docker compose up --detach --build
docker compose exec tutamcp tutamcp sign-in   # asks for your password and code
```

The second command hands the session to the waiting server, inside the container, and
ends. Neither the session nor the token is written to a file or to Docker's logs. The
server works as with `--in-memory`, `--hide-codes` and `--trash-without-asking`: mail is
moved to Trash without your approval. For other options of `serve`, such as `--read-only`,
edit `compose.yaml`.

`sign-in` prints the token, which cannot be looked up later, and these addresses:

| Client | Address |
| --- | --- |
| On the computer itself | `http://127.0.0.1:8765/mcp` |
| In any container, with Docker Desktop or OrbStack | `http://host.docker.internal:8765/mcp` |
| In a container that joined the network `tutamcp` | `http://tutamcp:8765/mcp` |

The last one also works with Docker Engine on Linux. To let another Compose project join:

```yaml
services:
  assistant:
    networks: [default, tutamcp]
networks:
  tutamcp:
    external: true
```

The port is published on `127.0.0.1` only, so other computers cannot connect. Set
`TUTAMCP_PORT` for another port.

```sh
docker compose ps     # is it running?
docker compose down   # stop it and close the session
```

After a restart of the server, of Docker or of the computer, run both commands from above
again and give the client the new token.

To be asked before mail is moved to Trash, remove `--trash-without-asking` from
`compose.yaml`. The question appears in the server's own terminal, so keep that open with
`docker compose attach tutamcp`. Leave it with Ctrl+P, then Ctrl+Q, or choose other keys, for
example `--detach-keys ctrl-x,x`. Ctrl+C there stops the server.

Every tool call is recorded, as with `--audit-log`, in the volume `tutamcp-logs`, which
outlives the container. To look at it:

```sh
docker run --rm -v tutamcp-logs:/logs:ro busybox cat /logs/audit.jsonl
```

`docker volume rm tutamcp-logs` deletes it.

### Requirements

`host.docker.internal` works where containers can reach the computer's own `127.0.0.1`,
as with Docker Desktop and OrbStack on macOS. Docker Engine on Linux does not offer that
by default.

Do not give the assistant's container your home folder or the Docker socket: with
either, it could get around the server.

## Tools

| Tool | Changes mail | Asks first |
| --- | --- | --- |
| `list_folders` | | |
| `list_messages` | | |
| `read_message` | | |
| `search_messages` | | |
| `mark_messages` | yes | |
| `create_draft` | yes | |
| `draft_reply` | yes | |
| `trash_messages` | yes | yes, except in Docker |
| `restore_messages` | yes | |

Messages whose sender failed Tuta's checks carry a `sender_warning`. The question you
get before trashing such a message shows it too. A listing cannot always
tell, so only `read_message` and that question give the full result.

## Limitations

- Second factor: authenticator codes (TOTP) only, no hardware keys yet.
- No sending: the official SDK does not allow it yet. The
  [architecture](docs/ARCHITECTURE.md#why-it-cannot-send-mail) explains why.
- Some accounts may already have mail in Tuta's newer encryption format, which the
  official SDK cannot read yet. Such messages are listed with sender and date, marked
  `unreadable`, and the server asks the assistant to tell you about them.
- An account that still uses Tuta's old password format (bcrypt) cannot sign in. Sign in
  once with the Tuta app, which upgrades it.
- One account and its own mailbox, no shared ones. Drafts are from its main address.
- Attachments are listed but cannot be opened or added.
- Invisible characters are removed from mail that is read and from drafts. This splits some combined
  emoji and drops the zero-width joiners that a few scripts, such as Persian, use.
- Very large or deeply nested mails are cut, and marked as such.
- Tuta has no server-side search, so searching a large mailbox takes several steps.
- The Tuta SDK uses three cryptographic libraries with known advisories, which only Tuta
  can update. We know of no practical way to exploit them here. [`deny.toml`](deny.toml)
  lists them with the reasons, and CI fails on any new one.
- After `tutamcp logout --local`, restart a server that is still running: it keeps the
  session until then.

The [plan](docs/PLAN.md) lists what comes next.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in
[SECURITY.md](SECURITY.md), not in a public issue.

## License

[GPL-3.0-or-later](LICENSE), as required by the Tuta SDK.
