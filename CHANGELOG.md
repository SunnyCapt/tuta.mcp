# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and
versions follow [Semantic Versioning](https://semver.org).

## [Unreleased]

### Added

- `login` with password and authenticator code, `status` and `logout`.
- Sessions kept in the system credential store.
- MCP tools to list folders and messages, read, search, mark and move to
  Trash.
- Saving drafts, which the user sends in Tuta.
- Restoring messages from Trash.
- Warnings about senders that failed Tuta's checks.
- Messages that cannot be decrypted are listed and pointed out to the user.
- `--audit-log` to record every tool call without mail content, with rotation. On by
  default in the Compose setup.
- `--hide-codes` to keep sign-in codes and password links from the assistant. On by
  default in the Compose setup.
- `serve --http` for assistants in containers, with a token and approval in the
  server's terminal.
- `--in-memory` to store neither the session nor the token.
- `sign-in` and `serve --wait-for-sign-in`, so that the server in Docker runs in the
  background.
- A Dockerfile and `compose.yaml`, which moves mail to Trash without asking.
- User approval before trashing, unless `--trash-without-asking` is given, and a `--read-only` mode.
