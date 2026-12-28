<p align="center">
  <img src="docs/images/header.svg" alt="termirust, a local-first SSH client written in Rust" width="640">
</p>

<p align="center"><b>English</b> · <a href="README.tr.md">Türkçe</a></p>

termirust is an open-source SSH client for Windows, macOS and Linux, written in Rust with
[GPUI](https://gpui.rs). It keeps hosts, logins and keys in an encrypted vault on your own
computer. There is no cloud service and no telemetry. To keep
several computers the same, you can run a small sync server of your own. It asks GitHub at start
and once a day whether there is a new version; you can turn that off in the settings.

It is for people who work on several servers every day and want an alternative to
subscription SSH clients that stays entirely on their machine.

> [!WARNING]
> **Early development.** Things may still change or break. Keep a copy of important keys and
> passwords somewhere else.

![The hosts list with nested groups, next to the page of the host web-1](docs/images/hosts.png)

<sub>All screenshots show the real app with made-up hosts and a local test server.</sub>

## Contents

- [Principles](#principles)
- [Install](#install)
- [What works today](#what-works-today)
- [What is planned](#what-is-planned)
- [How your secrets are protected](#how-your-secrets-are-protected)
- [Build from source](#build-from-source)
- [Import from Termius](#import-from-termius)
- [Keyboard shortcuts](#keyboard-shortcuts)
- [Development](#development)
- [Contributing](#contributing)
- [License](#license)

## Principles

- **Local first.** Everything works without a server or an account. The app connects only
  to the hosts, proxies and the sync server that you set up. It also asks GitHub once a day for
  a new version, unless you turn that off.
- **Performance.** The UI is drawn on the GPU, and network, disk and parsing work stays off
  the UI thread. The [roadmap](docs/ROADMAP.md#targets) lists the targets.
- **Security.** Everything you save about a server is encrypted, including its name and
  address. An unknown or changed host key stops the connection until you decide.

## Install

Download the newest version from the [releases](https://github.com/ferixinder/termirust/releases/latest),
unpack it and start `termirust`. There is nothing to install.

| System | File |
|---|---|
| Windows, 64-bit | `termirust-…-x86_64-pc-windows-msvc.zip` |
| macOS, Apple silicon | `termirust-…-aarch64-apple-darwin.tar.gz` |
| macOS, Intel | `termirust-…-x86_64-apple-darwin.tar.gz` |
| Linux, 64-bit | `termirust-…-x86_64-unknown-linux-gnu.tar.gz` |

- **Windows and macOS do not know the maker of the programs yet**, so they may warn or refuse at
  the first start.
  On Windows choose **More info → Run anyway**. On macOS allow it under **System Settings →
  Privacy & Security**. `SHA256SUMS` on the release page has the checksums of the files.
  Since version 0.4.0 it is signed with [minisign](https://jedisct1.github.io/minisign/):
  `minisign -Vm SHA256SUMS -P RWTh46BAW2Q3VvHcy4glNJMuEmskcdyYfuMCSINvYoRHdTCRchI7A4o2`
- The Linux program is built on Ubuntu 24.04. On an older system it may not start;
  [build it from source](#build-from-source) there.
- termirust tells you when there is a new version. Since version 0.4.0, choose **Update** and it
  downloads the version, checks its signature and replaces itself. To get there from an older
  version, replace the program yourself. Your data is in [another folder](#build-from-source).

The files that start with `termirust-sync` are the [sync server](#sync-through-your-own-server). You
do not need it to use termirust.

## What works today

### Hosts and credentials

- Browse all hosts by group on **Home**. Search by name, address, group or tag. Double-click a
  card or press Enter to connect. Return Home from the rail or command palette without closing
  tabs. The last host you connected to comes first, including in search results.
- The host list shows the operating system detected after SSH login.
- Hosts in nested groups. A host inherits the login, port, proxy and other settings of its
  groups and can override each of them.
- Tags, notes and a search over names, addresses, groups and tags.
- Logins and keys that several hosts can share, including OpenSSH certificates.
- Generate Ed25519, RSA 4096 or ECDSA P-256 keys with an optional passphrase. Copy the
  public key or add it to one SSH server with a POSIX shell. After adding it, Termirust
  checks a fresh login with that key alone. You can then switch to a new login and keep
  the old one. The existing password and private key sync setting applies.
- A command palette to connect to a host, run a snippet or open a page.
- A right click in the side panel to connect, open files, edit or delete. Select several entries
  with Ctrl or Cmd and Shift to delete them together. A group can be deleted with everything in it.

![The menu of the host web-2 in the side panel](docs/images/menu.png)

### SSH and terminals

- Hold Ctrl (Cmd on macOS) to inspect and open HTTP(S) links. OSC 8 labels show their actual destination before opening.
- Search terminal history for literal text regardless of case. Enter and Shift+Enter cycle through matches, Escape closes search.
- Choose an installed terminal font and size in Settings, or zoom with Ctrl+wheel (Cmd+wheel on macOS).
- Login with a password, a key, a certificate, the SSH agent or questions from the server,
  such as one-time codes.
- Jump hosts, also several in a row, and SOCKS5, HTTP and command proxies.
- Agent forwarding, keepalive and environment variables per host or group. Outdated
  algorithms are off unless you allow them for a host or group.
- SSH and local terminals in tabs, with true color, selection and scrollback. A lost
  connection can be reopened with one click.
- Telnet hosts and devices on a serial port, with speed, parity and flow control. The command
  palette can send a break. Telnet is not encrypted.

![A terminal connected to web-1, with colored command output](docs/images/terminal.png)

- Mosh starts `mosh-server` over SSH and then uses UDP to the same address. Allow UDP
  ports 60000–61000 on the server. Mosh refuses proxies and jump hosts, including
  inherited ones. The pane warns after eight seconds without a reply.

### Split view and broadcast

Split a tab to the right or downwards as often as you like. Broadcast sends what you type
to all terminals of the tab. Yellow lines show that it is on.

To see two hosts side by side, drag the tab of one onto the terminal of the other. The
highlighted half shows where it goes: left, right, top or bottom. Dropping it on another tab
works too. A button in the title bar moves a terminal back to its own tab. The middle mouse
button closes a tab.

![One tab split into three terminals; the commands hostname and uptime were typed into all of them](docs/images/split.png)

### Workspace templates

Save your open tabs and split layouts under a name as an encrypted vault record.
Templates keep only host ids, never passwords or terminal contents. Reopen, rename or
delete templates from the **Templates** section or the command palette. Deleted hosts are
skipped with a notice when a template is opened.

### Files

- Two panes side by side, each with this computer or a host. Copy files and folders between
  them with buttons or by dragging, and drop files from your desktop.
- Rename, delete, create folders and change permissions. Small text files open in a built-in
  editor.
- Copies show their progress and can be cancelled. Before a file is replaced, termirust asks.

### Port forwards

Local, remote and dynamic (SOCKS) forwards run without an open terminal. The list shows
which of them are active.

![The list of port forwards with three active ones, next to the settings of a PostgreSQL forward](docs/images/forwards.png)

### Snippets and session logs

- Run a snippet on selected SSH hosts or groups, review the command once and inspect per-host
  results. Closing the tab or locking cancels the run.
- Preview snippets with `{{name}}` or `{{name=default}}` before running. Use `\{{` for literal
  braces. Startup skips snippets with missing defaults.
- Save commands as snippets, sort them into packages and run them in a terminal, or let one
  run automatically after connecting.
- Record sessions per host or group. Recording is off by default, and the logs are encrypted.

### Sync through your own server

Keep hosts, groups, logins, keys, proxies, port forwards and snippets the same on all your
computers. Serial connections, workspace templates, command history and session logs stay where
they are, and every computer checks the keys of servers itself.

You run the server yourself, on a VPS, at home or on a NAS, with or without a domain. It is off
until you set it up in the settings.

- Everything is encrypted before it leaves your computer. The server cannot read it.
- Passwords and private keys are synced too, unless you turn that off.
- A new computer signs in with the address of your server, a user name and a password, and has
  everything at once, also at the first start. It can also be added with a code from another
  computer.
- Sync all hosts or only the ones you choose. A right click keeps a host or group **Only on this
  computer**.
- When a record was changed on two computers at once, you choose which version stays.
- Remove a computer at any time. It gets nothing new and deletes the synced hosts, logins and
  snippets when it next reaches the server while termirust is unlocked. A thief can prevent that,
  so replace your passwords and SSH keys after a theft.
- A recovery code brings the synced data back when no computer is left.

![The first start page with the server address, user name and password](docs/images/signin.png)

The server has a page of its own. Open its address in a browser and sign in with the same user name
and password to see your computers and lock them. The admin also manages the accounts there. Nobody
can see hosts or passwords on it.

![The page of the server with two computers and one account](docs/images/panel.png)

The guide [Run your own sync server](docs/SELF-HOSTING.md) shows how to set it up.

### Local autocomplete

When a command is visibly echoed, suggestions come from local history, single-line
snippets and built-in commands. They open next to the cursor. Press Tab to insert
the first one, or click one. Ctrl+Shift+Space focuses the list, so that you can choose with the
arrows. Escape closes it, and then Tab goes to the shell again. Insertion never submits a command.

History is encrypted in the vault. In **Settings** you can clear it or turn autocomplete
and recording off. A leading space keeps a command out of history. Avoid typing secrets
on command lines. Echo checks and filtering cannot recognize every secret.

### Appearance and language

By default, the app follows the system theme. Choose Light, Dark, Dracula, Nord,
Tokyo Night, One Dark, Gruvbox Dark, Catppuccin Mocha, Catppuccin Latte, Solarized Dark
or Solarized Light in Settings. Open terminals change immediately.

The interface is available in English and Turkish.

![The light theme with a connected terminal](docs/images/light.png)

![The settings page with theme, language, shortcuts and updates](docs/images/settings.png)

<details>
<summary>The same app in Turkish</summary>

![The hosts list and a host page with the Turkish interface](docs/images/hosts.tr.png)

</details>

## What is planned

- Windows Hello and Secure Enclave keys
- Shared vaults with permissions

See the [roadmap](docs/ROADMAP.md) for all phases.

## How your secrets are protected

- **Every entry is encrypted on its own** with XChaCha20-Poly1305 and a random 256-bit key.
  This covers host names, addresses, notes and snippets as well as passwords and keys.
- **Without a master password** that key is protected by a second key in the Windows
  Credential Manager, the macOS keychain or the Secret Service on Linux.
- **With a master password** the protecting key is derived with Argon2id (64 MiB, 3 passes)
  and the keychain alone can no longer open the vault. You can lock the vault at any time.
  Changing the password also replaces the vault key and encrypts all entries again.
- **Session logs** are separate files, each with a key of its own that is stored in the vault.
- **Synced data** is encrypted and signed with keys that only your computers have. A changed or
  forged record is noticed. A server that withholds the newest changes from a computer may not
  be. The server sees device counts, sizes, times and IP
  addresses. [`docs/SYNC.md`](docs/SYNC.md) describes the protocol.
- **Terminal output is not trusted.** Programs on a server cannot read or write your
  clipboard, and control characters are removed from text you paste.

What this does not cover:

- A forgotten master password cannot be recovered.
- Without a master password, anyone who can use your system account can open the vault.
- Someone who can change the vault file can delete entries or put back an older copy of it,
  but cannot read or forge entries without the key.
- Theme, language, autocomplete preference and custom shortcuts are stored in a plain
  `settings.json`.

The details are in [`crates/vault`](crates/vault/src).

## Build from source

You need Git and [rustup](https://rustup.rs). The right Rust version is pinned in
[`rust-toolchain.toml`](rust-toolchain.toml); install it with `rustup toolchain install`
inside the repository if rustup does not do so by itself.

**1. Install what your system needs**

- **Windows:** the Visual Studio Build Tools with the “Desktop development with C++” workload.
- **macOS:** the Xcode command line tools: `xcode-select --install`
- **Linux:** the libraries below. CI uses Ubuntu 24.04; other distributions name the packages
  differently. You also need a C compiler, for example from `build-essential`.

  ```sh
  sudo apt-get install --no-install-recommends \
    libasound2-dev libfontconfig-dev libfreetype-dev libssl-dev libudev-dev \
    libvulkan1 libwayland-dev libx11-xcb-dev libxcb1-dev libxkbcommon-dev \
    libxkbcommon-x11-dev
  ```

  [`.github/linux-deps.sh`](.github/linux-deps.sh) installs the same list. To run, termirust
  needs a Secret Service, such as GNOME Keyring or KWallet, as long as no master password is
  set.

**2. Build and start**

```sh
git clone https://github.com/ferixinder/termirust.git
cd termirust
cargo run --release
```

The program is then at `target/release/termirust` (`termirust.exe` on Windows). The first
build takes a while.

**Where the data is**

| System | Folder |
|---|---|
| Windows | `%APPDATA%\termirust` |
| macOS | `~/Library/Application Support/termirust` |
| Linux | `$XDG_DATA_HOME/termirust` or `~/.local/share/termirust` |

Set `TERMIRUST_DIR` to another folder to try termirust with a separate, empty profile.
Launching termirust again brings that profile's existing window to the front.

## Encrypted backups

In **Settings**, export the vault to a file with its own password. To restore, select
the file and enter that password. Existing records are left unchanged. Keep the password
safe. Session log files are separate and must be copied separately.

## Other imports

In **Settings**, choose OpenSSH for the local config and known hosts, PuTTY for saved
sessions, or a UTF-8 CSV file. Use an `address` column and optionally `name`, `port`,
`username`, `password`, `group` and `tags`. Check the skipped counts after importing.
Keep CSV files with passwords private.

## Import from Termius

If the Termius desktop app is installed and signed in on the same computer, choose
**Settings → Import from Termius**.

- It brings over hosts, groups, tags, logins, keys, known hosts, port forwards, proxies and
  snippets.
- Termius is only read, never changed, and nothing leaves your computer. termirust reads the
  key for the Termius data from the system keychain, so your system may ask for permission.
- Importing again only adds what is new. Your changes in termirust stay as they are.
- Entries that cannot be read are left out. termirust shows how many there were, so check
  the result before you rely on it.

termirust is an independent project and has no connection to Termius.

## Keyboard shortcuts

Change any shortcut from the **Keyboard shortcuts** page in the side rail, **Settings** or
the command palette. Conflicts are highlighted, unusable keys such as plain letters are
refused so unassigned keys keep reaching the terminal, and you can reset one or all
shortcuts to their defaults.

| Action | Windows / Linux | macOS |
|---|---|---|
| Open web link | Ctrl+Click | Cmd+Click |
| Find in terminal | Ctrl+Shift+F | Cmd+F |
| Larger / smaller / reset | Ctrl+Plus / Ctrl+Minus / Ctrl+0 | Cmd+Plus / Cmd+Minus / Cmd+0 |
| Command palette | Ctrl+Shift+P | Cmd+K |
| New local terminal | Ctrl+Shift+T | Cmd+T |
| Close terminal | Ctrl+Shift+W | Cmd+W |
| Split right / down | Ctrl+Shift+D / Ctrl+Shift+S | Cmd+D / Cmd+Shift+D |
| Next terminal in the tab | Ctrl+Shift+N | Cmd+] |
| Broadcast on / off | Ctrl+Shift+I | Cmd+Shift+I |
| Show / hide the side panel | Ctrl+Shift+B | Cmd+B |
| Settings | Ctrl+, | Cmd+, |
| Copy / paste | Ctrl+C with a selection, Ctrl+Shift+C / Ctrl+Shift+V | Cmd+C / Cmd+V |
| Copy the selection or paste | Right click | Right click |
| Terminal menu | Shift+right click | Shift+right click |
| Focus autocomplete suggestions | Ctrl+Shift+Space | Ctrl+Shift+Space |
| Scroll a page | Shift+PageUp / Shift+PageDown | Shift+PageUp / Shift+PageDown |

A double click connects to a host, opens a template, runs a snippet, or starts and stops a
port forward.

## Development

### Project structure

| Crate | Purpose |
|---|---|
| [`crates/app`](crates/app) | The GPUI application |
| [`crates/ssh`](crates/ssh) | SSH connections, logins, jump hosts, proxies and port forwards |
| [`crates/files`](crates/files) | Local and SFTP file access and copying |
| [`crates/terminal`](crates/terminal) | Terminal emulation and local shells, without any UI |
| [`crates/vault`](crates/vault) | Encrypted storage, session logs and backups |
| [`crates/import`](crates/import) | Import from Termius, OpenSSH, PuTTY and CSV |
| [`crates/complete`](crates/complete) | Local suggestions and command history |
| [`crates/mosh`](crates/mosh) | Mosh over UDP |
| [`crates/console`](crates/console) | Serial and Telnet connections |
| [`crates/sync-protocol`](crates/sync-protocol) | Encryption, signatures and record formats of the sync |
| [`crates/sync-client`](crates/sync-client) | Merges the vault with what other computers changed |
| [`crates/sync-server`](crates/sync-server) | The sync server `termirust-sync` |
| [`crates/i18n`](crates/i18n) | English and Turkish texts |

### Tests and checks

CI runs these checks:

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

The last one needs [cargo-deny](https://github.com/EmbarkStudios/cargo-deny). It checks
dependencies for known vulnerabilities, licenses and sources.

### Releases

The [releases page](https://github.com/ferixinder/termirust/releases) has programs for Windows,
macOS and Linux. To make a release, set the version in `Cargo.toml`, run `cargo check --workspace`
so that `Cargo.lock` follows, add its section to `CHANGELOG.md`, merge, wait for CI on `main`, and
push the tag `vX.Y.Z`. When all platforms have built, the owner has to allow the signing on the
page of the workflow. Only then is it published.

The updates and `SHA256SUMS` are signed with minisign. The public key is in
[`crates/app/assets/release.pub`](crates/app/assets/release.pub), the secret one in the protected
environment `release` on GitHub. In a fork, replace both and the addresses in
[`updates.rs`](crates/app/src/updates.rs).

## Contributing

Bug reports, ideas and pull requests are welcome. Report security problems as described in
[SECURITY.md](SECURITY.md), not in a public issue.

- For larger changes, open an issue first so that we can agree on the direction. The
  [roadmap](docs/ROADMAP.md) shows what is coming.
- Run the checks above before you open a pull request.
- Interface texts belong in [`crates/i18n/locales`](crates/i18n/locales), in English and
  Turkish. A test fails when a language misses one.
- Dependencies need a permissive license. GPL code cannot be used.
- Never put real host names, addresses, keys or passwords into issues, tests or screenshots.
- Change `README.md` and `README.tr.md` together.

## License

[Apache-2.0](LICENSE). Notices for the work of others are in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).
