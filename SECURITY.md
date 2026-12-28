# Security

## Report a problem

Please do not open a public issue for a security problem. Use
[**Report a vulnerability**](https://github.com/ferixinder/termirust/security/advisories/new)
instead. Only the maintainers can see it.

Helpful are the version, the system, the steps, and what an attacker gains. Leave out real host
names, passwords and keys.

termirust is made in spare time. You get an answer as soon as possible, and you are named in the
release notes if you like.

## Supported versions

Only the newest release gets fixes.

## What counts

- Reading or changing the vault without its key, or secrets in logs and error messages
- Getting around the check of host keys
- Programs on a server that act on your computer through the terminal, such as reading the
  clipboard
- Anything that makes termirust install an update that is not signed with its key, or an older one
- Anything that lets the sync server, or a computer that was removed, read or change synced data
  in a way that [docs/SYNC.md](docs/SYNC.md) rules out

Known limits are in the [readme](README.md#how-your-secrets-are-protected). For example, whoever
controls your system account can open a vault without a master password.
