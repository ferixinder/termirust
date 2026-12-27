# Roadmap

| Phase | Content |
|---|---|
| **0. Foundation** | Workspace, CI and releases, themes, English and Turkish, terminal prototype |
| **1A. Core** | Encrypted vault, hosts, nested groups with inherited settings, tags, identities, keys and certificates, known hosts, SSH, command palette, reconnect |
| **1B. Daily use** | Two-pane SFTP, port forwarding (local, remote, dynamic), snippets and packages, startup snippets, jump hosts, proxies, agent forwarding, split view, broadcast input, session logs |
| **1C. Completion** | Serial, Telnet, Mosh, local autocomplete, imports, workspace templates, custom shortcuts, Windows Hello and Secure Enclave keys |
| **2. Sync** | Self-hosted server, end-to-end encryption, several devices, shared vaults and permissions |
| **3. Optional** | AI assistance, cloud provider imports, live session sharing |
| **Later** | Mobile |

Phase 1C now includes serial, Telnet, Mosh, autocomplete, encrypted backups, all four import sources, workspace templates and custom shortcuts in the app.

In phase 2, one person can sync several computers through a server of their own. Shared vaults
for teams come next.

## Principles

- **Local first.** Everything works without a server or an account. There is no telemetry.
- **Secrets stay encrypted.** Host names and addresses count as secrets too. Secrets never
  reach logs or error messages.
- **Unknown or changed host keys stop the connection.** Old algorithms are enabled per host.
- **The UI thread only draws.** Network, disk and parsing run elsewhere.
- **Permissive dependencies.** termirust is Apache-2.0, so GPL code cannot be used.

## Targets

Startup below 500 ms, below 100 MB of memory when idle, and 60 frames per second under
heavy output, all measured with a release build.
