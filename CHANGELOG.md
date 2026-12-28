# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and versions
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.4.0] - 2026-12-28

Install this version by hand once. Later versions can install themselves.

### Added

- Generate Ed25519, RSA 4096 and ECDSA P-256 keys, copy public keys and check fingerprints.
- Add a public key to an SSH server with a POSIX shell, verify a fresh key-only login and
  optionally switch the host to it while keeping the previous login.
- Run a snippet on selected SSH hosts or groups, review the command once and inspect per-host
  results. Closing the tab or locking cancels the run.
- Suggest many more commands while typing, also whole ones such as `du -sh ./* | sort -h`, each
  with a short explanation.
- Preview snippet variables and fill in values before running.
- Home shows searchable host cards by group and keeps open sessions running. The host used last
  comes first.
- Open HTTP(S) links with Ctrl+click (Cmd+click on macOS). OSC 8 links show their destination first.
- Search terminal output and scrollback with Ctrl+Shift+F (Cmd+F on macOS).
- Choose a terminal font and size in Settings or zoom with Ctrl+wheel (Cmd+wheel on macOS).
- Nine new themes for the app and terminal.
- The host list shows operating system icons after SSH login.
- termirust can update itself: choose **Update** when it tells you about a new version. It
  installs only versions that are signed with the key of termirust.
- `SHA256SUMS` of a release is signed with minisign.

### Changed

- Launching termirust again brings the open window for that data folder to the front.
- Suggestions open next to the cursor, and Tab inserts the first one. Escape closes them, and
  then Tab goes to the shell.
- Ctrl+C in a terminal copies the selection. Without one, the program gets it as before.

### Fixed

- Selecting text in a terminal scrolls when the pointer goes above or below it.

## [0.3.0] - 2026-12-28

Update the sync server first, then termirust on every computer. If the server already has
accounts, `termirust-sync accounts` shows their IDs and `termirust-sync admin ACCOUNT` makes one
of them the admin on the new page.

### Added

- Sign in on a new computer with the address of your server, a user name and a password. Hosts,
  logins and passwords arrive at once, also at the first start. Set the password in the settings
  of a connected computer. The server has to be updated first.
- Decide which hosts are synced: all of them, or only the ones you choose. A right click on a
  host or group keeps it only on this computer or syncs it again.
- The sync server has a page of its own: open its address in a browser and sign in with the same
  user name and password to see your computers and lock them. The admin also manages the accounts
  there. The server now knows what your computers are called.
- Select several entries in the side panel with Ctrl or Cmd and Shift, and delete them together.
- A right click in the side panel opens a menu, for example to connect, edit or delete. A group
  can be deleted with everything inside it.

### Changed

- A computer that was removed from syncing deletes the synced hosts, logins and snippets itself.
  Update the server and the computers for this. What was never synced stays.
- Setting up syncing includes passwords and private keys, unless you turn that off.

## [0.2.0] - 2026-12-27

Sync is new: keep a backup of the vault as well. The programs are still not signed, so Windows
and macOS may warn when you start them.

### Added

- Import from OpenSSH, PuTTY and CSV files.
- Encrypted backups that can be restored without changing existing entries.
- Mosh connections, with a notice when the network is gone.
- Suggestions while typing, from an encrypted history that can be cleared or turned off.
- Workspace templates that open saved tabs and splits again.
- Custom keyboard shortcuts.
- The steps of a connection are shown until the host answers.
- A right click in the terminal copies the selection or pastes. Shift and a right click, or a
  setting, open a menu instead.
- Drag a tab onto a terminal or another tab to see both side by side, and move a terminal back
  to its own tab.
- The middle mouse button closes a tab.
- An icon for the Windows program.
- A first start page for language, theme, right click, suggestions and update checks.
- A check for new versions on GitHub, which can be turned off.
- Encrypted sync between computers through a server of your own, `termirust-sync`, with a
  recovery code and a choice about passwords and private keys.
- The sync server as a program for Windows, macOS and Linux, as a Docker image, and with a
  script that installs and updates it on Linux.

### Fixed

- Typing at the moment a session ends could make its tab hang.

## [0.1.0] - 2026-12-27

The first version. It is young: keep a copy of important keys and passwords elsewhere. The
programs are not signed, so Windows and macOS may warn when you start them.

### Added

- SSH with passwords, keys, agents, jump hosts and proxies; Telnet and serial ports.
- Split view, broadcast, snippets, port forwards and encrypted session logs.
- Two-pane file view for this computer and hosts.
- Encrypted vault with an optional master password, and import from Termius.
- Local terminal tabs with true color, selection, scrollback and safe pasting.
- Light, dark and system themes.
- English and Turkish interface.
