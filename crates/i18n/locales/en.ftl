nav-credentials = Credentials
nav-hosts = Hosts
nav-snippets = Snippets
nav-known-hosts = Known Hosts
nav-settings = Settings

tab-close = Close tab
tab-new-terminal = New local terminal
terminal = Local terminal
terminal-start-failed = The terminal could not be started
terminal-exited = The program ended with exit code { $code }
terminal-exited-unknown = The program ended

new = New
save = Save
saved = Saved
delete = Delete
delete-question = Delete this entry?
delete-hint = This cannot be undone.
delete-many-question = { $count ->
    [one] Delete { $count } entry?
   *[other] Delete { $count } entries?
}
delete-group-content = Delete with its content
delete-group-hint = Hosts and groups inside a deleted group that are not selected are kept and move out of it.
delete-synced-hint = They also go away on your other synced computers.
delete-kept = { $count ->
    [one] { $count } entry is still used by others and was kept.
   *[other] { $count } entries are still used by others and were kept.
}
delete-files-left = { $count ->
    [one] The file of { $count } session log could not be removed from the disk. Without its deleted key, it cannot be read.
   *[other] The files of { $count } session logs could not be removed from the disk. Without their deleted keys, they cannot be read.
}
selected = { $count } selected
edit = Edit
cancel = Cancel
connect = Connect
search = Search
search-empty = Nothing found
palette = Command palette
palette-placeholder = Connect to a host or run a command
home = Home
home-groups = Groups
none = None
on = On
off = Off
inherited = From group

hosts-empty-title = No hosts yet
hosts-empty-body = Add your first host with the plus button or bring everything over from Termius.
credentials-empty-title = No credentials yet
credentials-empty-body = Logins and keys saved here can be shared by several hosts.
snippets-empty-title = No snippets yet
snippets-empty-body = Save commands you use often and run them in any terminal.
known-hosts-empty-title = No known hosts yet
known-hosts-empty-body = The key of a server is saved here when you trust it.
identities = Logins
keys = Keys

host-new = New host
host-count = { $count ->
    [one] { $count } host
   *[other] { $count } hosts
}
group-new = New group
group-toggle = Show or hide the content
address = Address
port = Port
name = Name
group = Group
group-parent = Inside group
login = Login
login-hint = Leave fields empty to use what the group provides.
login-own = Entered here
identity = Saved login
identity-new = New login
username = Username
password = Password
key = Key
connection = Connection
jump-host = Jump host
startup-snippet = Run after connecting
agent-forwarding = Agent forwarding
legacy-algorithms = Outdated algorithms
keepalive = Keepalive (seconds)
environment = Environment variables, one NAME=value per line
organisation = Organisation
tags = Tags, separated by commas
notes = Notes
used-by-count = { $count ->
    [one] Used by { $count } host or group
   *[other] Used by { $count } hosts and groups
}

key-hint = Use Ed25519 for most servers. Leave both passphrase fields empty for no passphrase.
key-generate = Generate key
key-type = Key type
key-confirm = Repeat passphrase
key-mismatch = Passphrases do not match.
key-working = Generating key…
key-failed = Could not generate the key.
key-install = Add to a server…
key-host = Server
key-pick = Choose a server
key-install-hint = Adds the public key to ~/.ssh/authorized_keys on the server. The private key is not sent.
key-send = Add public key
key-sending = Adding public key…
key-present = The key was already on the server. Checking sign-in…
key-works = The key is on the server, and signing in with it works.
key-kept = If you use it for this host, your earlier login is kept.
key-stale = The host or the key was changed meanwhile. Check them and try again.
key-refused = The key is on the server, but the server refused sign-in with it.
key-use = Use this key for the host
key-shell = The server did not confirm the key. It needs a Unix shell (sh) and a writable home folder. Trying again is safe.
key-verify = Key added. Checking sign-in…
key-rsa = RSA 4096 (older servers)
key-ed = Ed25519
key-ec = ECDSA P-256
key-new = Add existing key
key-load-file = Load from file…
key-show = Show private key
key-private = Private key
key-public = Public key
key-passphrase = Passphrase
key-certificate = Certificate (optional)
snippet-new = New snippet
snippet-package = Package (optional)
snippet-script = Commands
known-host-hint = You trust this key. After deleting it you will be asked again.

error-address = Enter an address without spaces.
error-name = Enter a name.
error-port = The port must be a number from 1 to 65535.
error-changed = This entry was changed since you opened it, maybe on another computer. Open it again to see the new version, or save again to replace it with yours.
error-number = The keepalive must be a number of seconds.
error-environment = Every environment line needs the form NAME=value.
error-identity-in-use = This login is still used by hosts or groups.
error-key-in-use = This key is still used by a login.
error-key-file = The file could not be read as text.
error-key-format = This does not look like a private key.

settings-appearance = Appearance
settings-language = Language
settings-import = Import
theme-system = System
theme-light = Light
theme-dark = Dark
master-password = Master password
master-password-hint = Everything is always encrypted. Without a master password the key is kept in your system's keychain. A forgotten master password cannot be recovered.
password-current = Current password
password-new = New password
password-repeat = Repeat new password
password-add = Set password
password-change = Change password
password-remove = Remove password
password-set = The master password is active.
password-removed = The master password was removed.
password-empty = Enter a new password.
password-mismatch = The two passwords are different.
lock = Lock now
unlock = Unlock
unlock-title = termirust is locked

import-termius = Import from Termius
import-termius-hint = Add new entries from a local profile or CSV file. Existing entries stay unchanged.
import-running = Reading data…
import-done = Import finished
import-failed = Import failed
import-not-installed = No Termius data was found on this computer.
import-no-key = The key for the Termius data is not in the system keychain. Open Termius, sign in and try again.
imported-hosts = { $count ->
    [one] { $count } new host
   *[other] { $count } new hosts
}
imported-groups = { $count ->
    [one] { $count } new group
   *[other] { $count } new groups
}
imported-logins = New logins: { $count }
imported-snippets = { $count ->
    [one] { $count } new snippet
   *[other] { $count } new snippets
}
import-skipped = Unreadable entries skipped: { $count }

vault-failed = Your data could not be opened
vault-error-locked = termirust is locked.
vault-error-wrong-password = The password is wrong.
vault-error-key-missing = The key is missing from the system keychain. Your data is still there but cannot be read without it.
vault-error-damaged = The data file is damaged or was changed by another program.
vault-error-newer = The data file comes from a newer version of termirust.
vault-error-keychain = The system keychain is not available.
vault-error-other = Error: { $error }

continue = Continue
restart = Start again
reconnect = Reconnect
connecting-to = Connecting to { $host }…
signing-in-to = Signing in to { $host }…
step-connect = Reach the server
step-sign-in = Sign in
step-open = Open the terminal
select-all = Select all
right-click = Right click in the terminal
right-click-hint = Copies the selected text, or pastes the clipboard when nothing is selected. Hold Shift to open the menu.
right-click-copy-paste = Copy or paste
right-click-menu = Open the menu
updates = Updates
updates-hint = Asks GitHub at start and once a day whether there is a new version. Nothing about you is sent. A new version is installed only when you choose to, and only if its signature is valid.
update-installed = Installed version: { $version }
update-check = Check now
update-none = This is the newest version.
update-failed = Could not check for updates.
update-available = Version { $version } is available.
update-open = Open the download page
update-install = Update
update-installing = Installing version { $version }…
update-ready = Version { $version } is installed. Restarting closes open connections.
update-restart = Restart now
update-install-failed = Version { $version } could not be installed. You can download it yourself.
setup-title = Welcome to termirust
setup-hint = A few preferences to begin with. You can change them later in the settings, where you also set a master password and import from other programs.
setup-done = Start
login-to = Log in to { $host }
login-keep = Save in the encrypted vault
host-key-new = Do you trust this server?
host-key-new-hint = You are connecting for the first time. Compare the fingerprint with the one you got from the server’s administrator.
host-key-changed = The server’s key has changed
host-key-changed-hint = Someone may be intercepting this connection. Continue only if you know that the server was reinstalled or got a new key.
host-key-fingerprint = Fingerprint
host-key-old = Trusted until now
host-key-trust = Trust and connect
host-key-replace = Replace key and connect
error-host-missing = This host no longer exists.
error-jump-host-missing = The jump host no longer exists. Choose another one in the host or its group.
error-proxy-missing = The proxy of this host is missing or incomplete.
ssh-error-dns = The address could not be found.
ssh-error-connect = The server cannot be reached.
ssh-error-timeout = The server does not respond.
ssh-error-proxy = The proxy refused the connection.
ssh-error-host-key = The connection was stopped because the server’s key is not trusted.
ssh-error-auth = The server did not accept the login.
ssh-error-key = The private key or its certificate cannot be read.
ssh-error-passphrase = The passphrase of the key is wrong.
ssh-error-agent = The SSH agent is not available.
ssh-error-cancelled = Cancelled.
ssh-error-disconnected = The connection was lost.
ssh-error-protocol = The server and termirust could not agree on a connection.

nav-network = Forwards & Proxies
network-empty-title = No port forwards yet
network-empty-body = Reach services behind a server as if they ran on this computer.
forwards = Port forwards
proxies = Proxies
forward-new = New port forward
forward-host = Through host
forward-kind = Direction
forward-local = Local: opens a port here that leads to the server’s network
forward-remote = Remote: opens a port on the server that leads here
forward-dynamic = Dynamic: SOCKS proxy through the server
forward-bind = Listen on address
forward-target = Target address
forward-starting = Starting…
forward-clients = { $count ->
    [one] { $count } connection
   *[other] { $count } connections
}
forward-failed = The port could not be opened. It may be in use already.
start-action = Start
stop = Stop
run = Run
raw-values = Values are inserted exactly as typed, without shell quoting.
invalid-value = Remove line breaks and control characters.
skip-startup = Startup snippet skipped. Check variable defaults.
run-hosts = Run on hosts…
pick-snippet = Run a snippet…
only-ssh = Only SSH supports exec. Telnet and serial are unavailable.
batch-time = Timeout per host (seconds)
batch-waiting = Waiting
batch-connecting = Connecting
batch-running = Running
batch-exit = Exit code
batch-login = Needs a login first
batch-failed = Failed
batch-ok = OK
batch-cancel = Cancel all
batch-cancelled = Cancelled
batch-cut = Output truncated
batch-retry = Run again on failed hosts
batch-copy = Copy output
batch-state = State
batch-all = All
batch-run = Run on { $count } hosts
batch-run-one = Run on 1 host
batch-duration = Duration
snippet-preview = Command preview
batch-review = Review command
batch-timeout = Timed out
batch-stale = Host changed, choose it again
run-no-terminal = Open a terminal first.
proxy = Proxy
proxy-new = New proxy
proxy-kind = Type
proxy-command = Command
proxy-command-hint = %h stands for the server and %p for its port. The command runs without a shell.
proxy-login-hint = The login travels to the proxy without encryption.
error-forward-host = Choose the host the forward goes through.
error-bind-address = The listening address must be an IP address, or empty for this computer only.
error-command = Enter a command.
error-proxy-in-use = This proxy is still used by hosts or groups.
split-right = Split to the right
split-down = Split downwards
broadcast = Type into all terminals of this tab
detach-terminal = Move this terminal to its own tab

nav-logs = Session Logs
logs-empty-title = No session logs yet
logs-empty-body = Turn on recording in a host or a group. The logs are encrypted.
log-sessions = Record sessions (encrypted)
log-incomplete = The end of this log is missing. The session may still be running.
log-failed = The session cannot be recorded
log-full = The log has reached its size limit.
log-stopped = This session is no longer being recorded
missing-entry = Deleted entry

files = Files
this-computer = This computer
files-choose = Choose a host
open = Open
ok = OK
files-send = Copy to the other side
files-new-folder = New folder
files-rename = Rename
files-permissions = Permissions
files-invalid-permissions = Enter the permissions as an octal number, for example 644.
files-hidden = Show hidden files
files-up = Parent folder
files-refresh = Refresh
files-path = Path
files-size = Size
files-modified = Modified
files-empty = This folder is empty.
files-count = { $count ->
    [one] { $count } item
   *[other] { $count } items
}
files-delete-question = { $count ->
    [one] Delete { $count } item for good?
   *[other] Delete { $count } items for good?
}
files-disconnected = The connection was lost.
files-missing = The file or folder does not exist.
files-denied = Permission denied.
files-exists = Something with this name already exists.
files-invalid-name = This name cannot be used.
files-too-large = This is too large.
files-wrong-kind = This is not a regular file or folder.
files-changed = The file was changed by someone else in the meantime.
files-attributes = The time or the permissions could not be kept.
files-unsupported = The server or system does not support this.
files-failed = The file operation failed.
files-not-text = This is not a text file that can be edited here.
copy-done = { $count ->
    [one] { $count } file copied
   *[other] { $count } files copied
}
copy-skipped = { $count } skipped
copy-cancelled = Cancelled
copy-failed = Failed
copy-exists = This file already exists.
copy-partial = A part of this file is left from an earlier attempt.
copy-overwrite = Overwrite
copy-keep-both = Keep both
copy-skip = Skip
copy-resume = Resume
copy-for-all = For all
files-no-sftp = The server does not offer SFTP.

error-not-ssh = This only works with hosts that use SSH.
error-telnet-route = Telnet hosts cannot use a jump host or proxy. This one gets one from its group, so nothing was sent.
error-serial = The serial port cannot be opened with these settings. Another program may be using it.
error-baud = The baud rate must be a number.
protocol = Protocol
serial-line = Serial line
serial-port = Serial port
baud = Baud rate
data-bits = Data bits
stop-bits = Stop bits
parity = Parity
parity-even = Even
parity-odd = Odd
flow-control = Flow control
telnet-hint = Telnet encrypts nothing. Everything you type can be read on the way, passwords too.
send-break = Send break signal

import-openssh = Import from OpenSSH
import-putty = Import from PuTTY
import-csv = Choose CSV file…
import-missing = No data found for this source.
import-io = Could not read the data. Check its format and permissions.
import-large = The data is too large or too deeply nested.
import-encoding = Save the file as UTF-8 text and try again.
import-address = The CSV header needs an address, host, hostname or ip column.
file-picker-failed = Could not open the file picker.
imported-keys = New keys: { $count }
imported-known = New known hosts: { $count }
imported-proxies = New proxies: { $count }
imported-forwards = New port forwards: { $count }
skipped-known = Skipped known host keys: { $count }
skipped-protocols = Unsupported protocols skipped: { $count }
skipped-match = Skipped Match blocks: { $count }
skipped-proxies = Hosts skipped due to proxy or jump settings: { $count }

backups = Encrypted backups
backup-hint = Choose a file, then enter its backup password. Restoring adds missing records and leaves existing ones unchanged. Session log files stay on this computer.
backup-password = Backup password
backup-export = Export backup
backup-restore = Restore backup
backup-saved = Encrypted backup saved.
backup-added = Added: { $count }
backup-existing = Already present: { $count }
backup-empty = Enter a backup password.
backup-invalid = Choose a termirust backup file.
backup-unreadable = The password is wrong or the backup is damaged.
backup-newer = Open this backup with a newer version of termirust.
backup-large = The backup exceeds the size limit.
backup-io = Cannot read or write this file. Check permissions, free space and the file location.

mosh = Mosh
mosh-hint = Mosh starts over SSH, then uses UDP. Proxies and jump hosts are unsupported.
mosh-route = Mosh needs direct UDP. A proxy or jump host is configured here or in a parent group.
mosh-server = Cannot start mosh-server. Check that it is installed and a UTF-8 locale is available.
mosh-socket = Could not start the Mosh UDP connection.
mosh-silent = No reply from Mosh. Waiting for the connection to return…
mosh-no-reply = No reply from Mosh. Check UDP access to the server.

autocomplete = Autocomplete
completion-hint = Suggest commands from encrypted history, snippets and built-ins. Only visibly echoed input is eligible. A command can still contain secrets.
completion-focus = Tab to insert · Esc to close · { $shortcut } to choose
clear-history = Clear command history
history-cleared = History cleared.
from-history = History
from-snippet = Snippet

nav-templates = Templates
templates-empty-title = No workspace templates yet
templates-empty-body = Save the open tabs and splits under a name to reopen them later.
template-new = New workspace template
template-save = Save workspace as template
template-no-tabs = Open at least one terminal or file tab first.
template-tabs = Saved layout
template-tab-count = { $count ->
    [one] { $count } tab
   *[other] { $count } tabs
}
template-pane-count = { $count ->
    [one] { $count } pane
   *[other] { $count } panes
}
template-skipped-hosts = { $count ->
    [one] Skipped { $count } deleted host.
   *[other] Skipped { $count } deleted hosts.
}
template-all-missing = { $count ->
    [one] Nothing could be opened because { $count } host was deleted.
   *[other] Nothing could be opened because all { $count } hosts were deleted.
}
template-empty = This template has no tabs.
template-too-large = This layout is too large for a template. The limit is 64 terminals and tabs, split at most 16 levels deep.
template-split-horizontal = Side by side
template-split-vertical = Stacked
template-tab-heading = Tab { $index }

shortcuts = Keyboard shortcuts
shortcuts-hint = Click a shortcut and press a new key combination. Press Escape to cancel.
shortcuts-customize = Customize shortcuts
shortcuts-workspace = Workspace
shortcuts-terminal = Terminal
shortcut-press = Press keys…
shortcut-reset = Reset to default
shortcut-reset-all = Reset all
shortcut-unusable = That key combination cannot be used as a shortcut. Use Ctrl, Alt, Cmd, a function key, or Shift with a navigation key.
shortcut-conflicts = Some shortcuts use the same key combination.
shortcut-conflicts-with = Conflicts with: { $other }
shortcut-next-pane = Next terminal in the tab
shortcut-toggle-panel = Show or hide the side panel
shortcut-copy = Copy
font-larger = Increase font size
font-smaller = Decrease font size
font-reset = Reset font size
font-size = Font size
terminal-font = Terminal font
font-default = Default
find-terminal = Find in terminal
shortcut-paste = Paste
shortcut-focus-suggestions = Focus autocomplete suggestions
shortcut-page-up = Scroll up a page
shortcut-page-down = Scroll down a page

sync = Sync
sync-hint = Keeps your hosts, logins and snippets the same on all your computers, through a server of your own. Everything is encrypted before it leaves this computer, so the server cannot read it.
sync-create = Set up a new server
sync-join = Connect with a code
sync-recover = Use the recovery code
sync-create-hint = On your server, run “termirust-sync enroll” and enter the code it prints.
sync-setup-code = Setup code
sync-join-hint = On a computer that already syncs, open these settings and choose “Add a computer”. Enter the code from there.
sync-invitation = Code from the other computer
sync-recover-hint = For when none of your computers is left. If one still works, join that one instead.
sync-recovery-code = Recovery code
sync-recover-moved = Only if the address or key of the server has changed since you saved the recovery code. Run “termirust-sync endpoint” on the server and enter the code it prints.
sync-endpoint = Change server address
sync-endpoint-hint = Run “termirust-sync endpoint” on the server and enter the code it prints.
sync-endpoint-code = Address code
sync-secrets = Also sync passwords and private keys
sync-secrets-hint = They are encrypted like everything else. When this is off, they stay on the computer where you entered them.
sync-scope = Hosts on this computer
sync-scope-all = Sync all
sync-scope-picked = Let me choose
sync-scope-hint = What the server has comes here either way. If you choose, a host only goes out after a right click on it in the side panel and “Sync”. What it needs goes with it.
sync-scope-question = Sync all hosts?
sync-scope-all-hint = Hosts that you have not chosen so far go to your other computers too. What you marked as “Only on this computer” stays here.
sync-here = Only on this computer
sync-here-count = Only on this computer: { $count }
sync-here-question = Keep only on this computer?
sync-here-hint = The selected entries, and hosts that connect through them, are deleted on your other computers. Saved logins and keys that they use stay synced.
sync-share = Sync
sync-origin = Server: { $origin }
sync-last = last synced at { $time }
sync-recovery-hint = This recovery code is the only way back when all your computers are lost. Keep it in a password manager or print it. It is not shown again.
sync-recovery-repeat = Enter the recovery code from where you saved it
sync-start = Start syncing
sync-details = They differ in other details, such as a password or the notes.
sync-found = Records on the server: { $count }
sync-found-unreadable = The server has content for this account, but it cannot be read.
sync-found-replaced = If you go on, it is replaced with what is on this computer. What only the server has is lost.
sync-found-newer = Some of the content comes from a newer version of termirust. Update this computer first, otherwise it would be lost.
sync-found-part = A part of the content cannot be read and will be left out.
sync-found-old = Without another computer there is no way to tell whether the server shows the newest content. Your other computers will be removed from the account.
sync-restore = Restore
sync-restore-without = Start without passwords
sync-restore-with = Start with passwords
sync-devices = Computers
sync-this-device = this computer
sync-remove = Remove
sync-remove-question = Remove this computer?
sync-remove-hint = It gets no more changes, and deletes the synced hosts, logins and snippets the next time it reaches the server while termirust is unlocked. A thief can prevent that. If it was lost or stolen, also change the passwords and keys on your servers.
sync-invite = Add a computer
sync-now = Sync now
sync-turn-off = Turn off syncing
sync-turn-off-hint = Your records stay on this computer. To use syncing here again, you have to join another computer or use the recovery code.
sync-waiting = Waiting for the other computer…
sync-invitation-hint = On the new computer, choose “Connect with a code” in these settings and enter this code. It works once and for a few minutes.
sync-digits-hint = Does the other computer show the same code? If not, someone may be in between.
sync-digits-same = Yes, the same
sync-digits-different = No, different
sync-conflicts = Changed on two computers
sync-conflicts-hint = Until you choose, this computer keeps its own version.
sync-mine = This computer
sync-theirs = Other computer
sync-keep-mine = Keep mine
sync-keep-theirs = Take the other
sync-keep-both = Keep both
sync-deleted = Deleted
sync-problem-unusable = Syncing has stopped: { $name } sent something that cannot be read.
sync-problem-newer = Syncing has stopped: { $name } uses a newer version of termirust. Update this computer.
sync-problem-differs = Syncing has stopped: { $name } combined older changes, and the result is not what this computer has.
sync-skipped = Changes that would be left out: { $count }
sync-accept = Use their version
sync-repair = Go on without it
sync-repair-hint = What cannot be read is lost for all your computers.
sync-too-large = Records too large to sync: { $count }
sync-device-added = “{ $name }” was added to your synced computers.
sync-device-removed = “{ $name }” was removed from your synced computers.
sync-password-added = A password for new computers was set on another computer ({ $name }).
sync-password-removed = A password for new computers does not work any more ({ $name }).
sync-news-hint = If this was not you, remove the computer and change your passwords.
sync-news-seen = OK
sync-error-offline = The sync server cannot be reached: { $reason }
sync-error-refused = The sync server refused the request ({ $status }).
sync-error-busy = The sync server is busy. termirust tries again soon.
sync-error-full = There is no space left for this account on the server.
sync-error-removed = This computer was removed from the account or the account is turned off.
sync-error-left = This computer was removed by another one. The synced hosts, logins and snippets were deleted here.
sync-error-rollback = The server shows an older state than before. It may have been restored from a backup. Nothing was changed here.
sync-error-code = This code is not valid.
sync-error-expired = The code has expired. Start again.
sync-error-cancelled = Stopped. No computer was added.
sync-error-paused = Settle the problem below first.
sync-error-too-often = Too many attempts. Wait ten minutes.
sync-error-changed = One of the two versions has changed in the meantime. Look at them again before you choose.
sync-error-address = This is not the address of a server. It looks like sync.example.org or sync.example.org:8443.
sync-error-name = A user name has 3 to 32 characters: a to z, 0 to 9, dot, hyphen and underscore.
sync-error-weak = This password is too easy to guess. Use at least 12 characters, best several words that have nothing to do with each other.
sync-error-password = The user name or the password is wrong.
sync-error-taken = This user name is taken on this server. Choose another one.
sync-error-room = The account has no room for another computer. Remove one that you no longer use.
sync-error-locked = This computer is locked on the page of the server. It can be unlocked there.
sync-error-old-server = The server does not know sign-in with a password yet. Update it first.
sync-error-answer = The server sent something unexpected.

sign-in = Sign in
sign-in-hint = Enter the address of your server, and the user name and password that you chose on another computer. Everything arrives at once. What is already on this computer stays and is synced too, also its passwords if your account syncs them.
sign-in-address = Server address
sign-in-name = User name
sign-in-password = Password
sign-in-old = A new computer cannot tell whether the server shows the newest state. Compare it with another computer if you can.
sign-in-working = This takes a few seconds…
sign-in-elsewhere = The server says that its address is { $origin }. Is that your server?
sign-in-title = User name and password for new computers
sign-in-is-set = A new computer signs in as “{ $name }” and gets everything.
sign-in-is-not = Not set. With them a new computer needs only the address of the server, and none of your other computers.
sign-in-set = Set password
sign-in-change = Change password
sign-in-turn-off = Turn off sign-in
sign-in-turn-off-hint = Nobody can sign in with the password any more. Your computers stay connected. Do not use the same password again later.
sign-in-set-hint = With this user name and password a new computer gets everything from the server, also your passwords. You can change them on any computer that syncs.
sign-in-removed-hint = The computer that you remove may know the password so far. Set a new one, never one from before. Without it, a dishonest server could hide the removal from a new computer.
sign-in-warning = Whoever learns this password can read everything. Whoever has the data of the server can try to guess it, so it has to be long.
sign-in-suggest = Suggest a password
sign-in-suggested-hint = Keep it in a password manager or write it down. It is not shown again.
sign-in-later = Not now
sign-in-unfinished = Setting the password was interrupted. Set it again, or turn sign-in off.
sign-in-removing = Something still has to be removed on the server. Until then the password from before may still work.
sign-in-device = Sign-in with the password
setup-server = Already have a termirust server?
setup-server-hint = Sign in, and your hosts, logins and snippets are here right away. You can also do this later in the settings.
setup-server-done = Connected. Everything from your server is on this computer now.
