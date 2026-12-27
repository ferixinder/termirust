# Phase 2 — optional vault sync

Proposal for [phase 2](ROADMAP.md). Build the client protocol and relay from
scratch in safe Rust. Ship one Apache-2.0 server binary and a Docker image.
No account, network calls or background service until the user enables sync.
No telemetry, hosted directory, mail, push provider or external identity service.
Locking, disconnecting or losing the server must never block local work.

## Trust and exposure

- Assume the operator, database, backups and reverse proxy can collude. They
  can copy, reorder, hide, replay or destroy data and show different histories.
  Authenticate everything on the client. Keep independent offline backups.
- They see random account, vault and device IDs, public verification and wrapping
  keys, roles, membership changes, epochs, authors, sequence numbers, hashes,
  sizes, timing and IPs. Padding reduces size leakage. Traffic analysis remains.
  No human names (including account, device and vault names), record IDs, kinds,
  SSH addresses, contents, passwords, private keys or unwrapped data keys
  appear in cleartext at the relay.
  Public protocol keys are distinct from SSH keys, which stay inside ciphertext.
- A network attacker can observe traffic patterns or interrupt service. Require
  authenticated TLS even with end-to-end encryption. Never follow redirects.
- A thief with an unlocked client can read, copy and act as that device. Without
  a master password, OS account access may suffice. A copied password-protected
  vault still permits offline guesses subject to its Argon2id cost.
- Readers can export secrets. Writers can submit harmful settings. A removed
  member retains old keys, copies and backups. Revocation cannot erase them.
  Compromised clients, recovery secrets and malicious owners defeat their own
  authority boundaries. There is no remote wipe or guarantee of availability.

## Account and device lifecycle

1. Configure the HTTPS origin and pin its instance ID. The operator issues a
   single-use random 256-bit enrollment token via local CLI. Store its hash,
   expire it in 15 minutes and consume atomically. Disable open registration.
2. The client generates an offline account root (Ed25519) and a separate
   recovery encryption pair (X25519). A root signature binds both public keys,
   origin, instance and random account ID. Save the private keys in a printable
   offline recovery kit with these identifiers and fingerprints. Verify a
   readback before enabling sync. Never upload the kit, even password-wrapped.
3. Each installation generates independent Ed25519 login and author keys and
   an X25519 recipient pair. The root signs a numbered, hash-linked device list
   with IDs, purposes and public keys. Prove possession of the login key.
   For pairing, scan the new device's full key bundle directly or compare its
   SHA-256 fingerprint on both devices. Sign the exact verified bundle using
   the kit on a trusted client. Pin the latest list and transfer vault pins.
   The relay alone cannot enroll a recipient. Each vault owner must also admit it.
4. Login signs a domain-separated challenge containing origin, instance,
   account, device, list version and 32 random server bytes. Consume once
   within 60 seconds. Issue a random 15-minute session token, stored hashed
   server-side and in RAM client-side. Recheck device status on every request.
   Use distinct signing contexts for login, recovery, lists, manifests, invites,
   journal entries and receipts. Clients construct messages from validated fields.
   No sync password or password-derived network value exists. The local master
   password only unlocks local storage. A stolen database offers no password test.
5. Revoke with a new root-signed list. Invalidate sessions and streams immediately
   on an honest relay. Notify every affected owner over a verified channel.
   Clients that see revocation freeze affected vault sync until re-keyed.
   A dishonest relay can hide the notice. Show rotation status per vault.

Keep root and recovery secrets offline between ceremonies. Protect resident
device secrets with the local vault key, clear them and close streams on lock.
Keep a separate offline list of vault IDs, owner pins and recent signed heads.
With the kit, prove root possession against a fresh recovery challenge bound
to the replacement list. Allow recovery access to that account's current
manifests, snapshots, journal and recovery envelopes. Verify pins before decrypting.
Owners approve replacement devices before normal sync resumes. Rotate after loss.
If the kit leaks, move to a fresh account, verify pins again and re-key all
vaults. If the kit is lost, export from a surviving authorized client and
recreate owned vaults while access lasts. Other owners can invite a new account.
Without keys or an independent backup, an operator reset cannot restore data.

## Vault authority and keys

One owner account per vault in v1. Its offline root signs genesis and every
membership change. Owner devices can edit. Editors can write records. Readers
can only read and acknowledge. All members can read **every** included secret.
Use separate vaults for different audiences. Check roles on relay and client.

- The signed manifest binds instance, random vault ID, owner pin, epoch,
  previous manifest hash, prior journal head, snapshot digest, roles, explicit
  device keys, root-certified account bundles and recovery recipients. Sign
  the envelope set too. Reject duplicate IDs, key substitution and stale lists.
- Invite by exchanging a short-lived single-use random invitation. Both sides
  compare account fingerprints, vault ID and owner fingerprint by QR or a
  separate trusted channel. The invitee signs acceptance over invite ID, vault,
  owner, role and device bundle. Owner checks it and confirms the current
  device list directly with the invitee. A link alone grants no key or trust.
- Generate a fresh random 32-byte vault key per epoch. Seal it independently to
  each admitted device and each current account's recovery key using
  [HPKE base mode](https://www.rfc-editor.org/rfc/rfc9180) with DHKEM(X25519,
  HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. Bind protocol, instance,
  vault, epoch, roster digest, recipient ID and key fingerprint in info/AAD.
  The owner signature authenticates the sender. Never derive new epochs from old.
- On admission, removal, role or device change, the owner checks the head,
  generates a new epoch and re-encrypts the accepted state. Keep unsubmitted
  edits and conflicts local for review. Stage bounded chunks. Commit the
  manifest, envelopes and snapshot together only if the head is unchanged.
  Retry on races. Treat every distributed envelope as disclosed, even on abort.
  Exclude revoked devices and all removed accounts' recipients. New members
  get current state only. Reject old-epoch pushes. Verify before switching,
  then erase obsolete keys where possible. Continuing devices verify the old
  chain to the cut and compare snapshot state before acknowledging. Keep old
  verification history until they do. Recovery keys can open archived
  envelopes for their epochs. There is no forward secrecy for retained copies.
- A split-off client can still write under a stale key. Protection starts when
  a writer accepts the new epoch. Rotate exposed SSH credentials, certificates
  and passwords at their destinations as well. Re-encryption cannot revoke SSH access.

## Records and authenticated history

Keep [local storage](../crates/vault/src/store.rs) and its password rotation
independent. Add encrypted sync tables for vault mappings, pins, accepted bases,
pending edits and conflicts. Namespace remote UUIDs by vault and map references
consistently. Never let a remote UUID overwrite an unrelated local row.
Local revisions count local writes. Keep a separate wire revision per UUID.
`updated_at` is for display only. [Backups](../crates/vault/src/backup.rs)
remain local imports. Never clone session tokens, device identities or counters
through backup. Imported rows require explicit selection as new changes.

Use one bounded binary format with fixed-width big-endian integers, length
prefixes, sorted unique sets and domain tags. Sign exact bytes. Reject trailing
bytes, noncanonical values, overflow and unsupported versions before applying.
Publish byte vectors before implementing either side.

1. A public batch header holds version, instance, vault, epoch, manifest hash,
   sequence, previous entry hash, author device, random operation ID and count.
   Derive separate metadata, record and snapshot keys with
   [HKDF-SHA256](https://www.rfc-editor.org/rfc/rfc5869) from the epoch key,
   using the vault and epoch as salt context and distinct versioned labels.
2. Encrypt a private index of UUID, immutable kind, base revision and digest,
   next revision, timestamp and put/delete flag per slot. Use the header as
   associated data. Encrypt each record or tombstone with the header, slot
   number and its exact index entry as associated data. Use XChaCha20-Poly1305
   with an independent random 24-byte nonce per encryption. Pad inside AEAD.
   Check decoded IDs and kinds. Snapshots bind the same fields plus checkpoint
   ID and chunk position. Commit to the ordered chunk hashes and total count.
3. Sign header, nonces and ciphertexts with the author's
   [Ed25519](https://www.rfc-editor.org/rfc/rfc8032) key. SHA-256 of the
   complete signed entry is its head hash. Verify strict signatures, membership
   at that position, sequence, predecessor and all tags before applying a batch.
   Start each epoch at the signed manifest hash. Pin epoch, sequence, manifest
   and head atomically with local state. Devices sign receipts for committed
   pins only. Store and exchange them. Competing proposals alone prove no fork.
4. Check contiguous history from the last pin. Missing interior entries,
   reordered pages, older heads and incompatible successors halt sync. Keep
   evidence and local edits. Never reset pins automatically. Compare signed
   heads by QR or a separate channel on pairing, recovery and periodically.
   For unequal heights, request the intervening chain. Two incompatible paths
   reveal a fork. A timeout alone proves nothing. Reconcile by owner review
   and a fresh vault with verified imports, never by silently choosing a branch.

This linear journal trades write contention for simple verification in small
groups. A server can suppress a tail, isolate peers forever or drop an unobserved
upload. A fresh install, rolled-back local database or old kit without a recent
independent pin cannot prove freshness. A signed snapshot asserts owner trust
in its contents. It cannot prove omitted history to a new member.

## Sync loop

- On local mutation, save the encrypted outbox delta and original base in the
  same SQLite transaction as the local write. Remote apply must not echo.
  Coalesce unsent edits per record. Keep submitted bytes immutable until settled.
  Run I/O, parsing and crypto off the UI thread. Bound queues and disk use.
- Pull manifest changes first, then pages after the pinned head. Verify, stage
  and apply in order, preserving pending overlays. Advance only on durable commit.
  Server-sent events carry wakeups only. Poll on reconnect and periodically
  with jitter, exponential backoff and a cap. Resume from the local pin.
- Push signed batches by compare-and-swap on epoch and exact head. In one
  transaction check role, signature, limits and predecessor, append and advance.
  Deduplicate by vault, device and operation ID. Same bytes return the original
  result, different bytes fail. After timeout retry identically or pull proof
  of inclusion. Clear pending state only after verifying the entry in history.
  On contention pull and rebase with a new operation ID and fresh nonces.
- Clients require a matching base and revision +1, starting at 1. A stale
  offline edit becomes a local conflict with both versions, including delete
  versus edit. Auto-merge only independent records or identical results.
  Resolve explicitly by a new edit against the current base, or copy to a new
  UUID. Never use wall-clock wins. Quarantine invalid writer batches, stop at
  the last good head and let the owner rebuild from verified state.
- Deletion is a signed encrypted tombstone. Compact only at an owner-signed
  snapshot after every active device acknowledges the covered head with a
  signature. Retain a compact encrypted retired-ID set. Never reuse IDs.
  Keep the bridge from each outstanding pin until acknowledged. For a lost
  device revoke and rotate first. A client behind the retained floor needs a
  verified fresh snapshot and manual review of old edits before resubmission.
  Start a new epoch at compaction so an old batch cannot cross the boundary.
  No age-only purge. Old backups may still contain deleted data.
- Initial caps per vault are 64 devices, 256 MiB snapshot and 1 GiB journal.
  Limit a record to 1 MiB, a batch or page to 128 records and 4 MiB, a snapshot
  chunk to 4 MiB. Include framing and padding in wire limits. Disable compression.
  Bound nesting, strings and counts before allocation. Reserve rotation space.
  On quota exhaustion keep local changes and show what needs attention.

## What crosses the boundary

Start empty. Preview selected hosts, groups, inherited settings, identities,
software keys, proxies, forwards and snippets with their dependencies. Require
explicit approval for passwords and private keys. Block unresolved references.
Keep session logs and their keys, command history, device preferences, serial
paths, hardware key handles and unknown kinds local by default. Disable synced
startup commands, agent forwarding, listeners and weaker algorithms pending
local review. Require approval before changed routes or destinations can use
credentials. Never resolve shared references into private vaults or execute
a change on arrival.

Treat [KnownHost](../crates/vault/src/model.rs) entries as optional evidence.
Compare normalized address and port plus parsed SSH algorithm and key bytes.
Deduplicate exact matches. Keep local trust separate. New or differing keys,
including extra algorithms, require local fingerprint verification. Flag
conflicting claims and block affected connections until resolved. A remote
delete cannot remove a local pin. Never downgrade to first-use acceptance.

## Relay and operations

- Version routes under `/v1`. Provide enrollment, challenge/session, account
  lists and recovery, invites, manifests/envelopes, snapshot staging, journal
  GET/POST, acknowledgments and events. Authorize every object and stream.
  Use 409 for stale heads, 413 for size, 429 with Retry-After for throttling.
  Reject unknown mandatory features. Require explicit upgrades, no downgrade.
- SQLite on local disk with WAL, durable commits, indexed vault/sequence and
  operation IDs. Store public control state and opaque blobs only. Expire
  abandoned uploads. Limit concurrent requests, streams, storage and timeouts.
  Start at 10 login attempts/minute per IP and account, 60 pushes/minute per
  device. Rate-limit before expensive checks. Return generic authentication
  errors. Log only coarse counters and error codes locally, never payloads,
  headers, URLs or tokens.
- Use [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) without early data.
  Validate hostname and chain, support explicit private CAs. Behind a proxy
  bind only to loopback or a private socket. Trust forwarded headers only from
  configured proxies. Disable request logging and event buffering there.
- Run non-root, read-only image, writable data volume only, no capabilities,
  no privileged mode or Docker socket. Keep seccomp, restrict egress, set
  CPU, memory and process limits. Mount TLS secrets separately. Pin image digest.
- Encrypt and rotate offline [SQLite snapshots](https://www.sqlite.org/backup.html)
  and configuration. Test restores in isolation, invalidate sessions and check
  against client pins before resuming. Never force clients back to an old head.
  Verify signed releases, back up before transactional migrations and document
  compatible versions. Roll back binary and database together only if pins agree.

## Dependencies and delivery

Add direct dependencies as needed, reusing workspace versions.
[axum](https://github.com/tokio-rs/axum), [tokio](https://github.com/tokio-rs/tokio)
and [rusqlite](https://github.com/rusqlite/rusqlite) are MIT.
[rustls](https://github.com/rustls/rustls) is Apache-2.0, ISC or MIT.
[ed25519-dalek](https://github.com/dalek-cryptography/curve25519-dalek/tree/main/ed25519-dalek)
is BSD-3-Clause. [hpke](https://github.com/rozbb/rust-hpke),
[hkdf](https://docs.rs/hkdf), [sha2](https://docs.rs/sha2),
[reqwest](https://github.com/seanmonstar/reqwest) and
[chacha20poly1305](https://docs.rs/chacha20poly1305) are MIT or Apache-2.0.
Reuse vault randomness and zeroization. Prefer these standard implementations
over custom crypto. RustCrypto documents an NCC Group audit of its AEAD crate.
Do not assume coverage of current versions, HPKE or this protocol. Gate release
on independent review, test vectors, locked minimal features, advisory checks
and permissive license checks for the full dependency tree and image.

### Small work packages and acceptance tests

1. Freeze wire types, limits and vectors. Fuzz decoders and test RFC vectors.
2. Build client crypto and kit flows. Test swapped fields, wrong recipients,
   challenge reuse, stolen sessions, lost devices and recovery from scratch.
3. Build SQLite relay and HTTP handlers against fixtures. Race two writers,
   interrupt rotation, exhaust quotas and retry after lost responses.
4. Add local mappings and outbox. Crash at each commit boundary. Test offline
   delete/edit, clock skew, stale backups, compaction and lock during sync.
5. Build hostile relay harness. Drop, replay, reorder, truncate, substitute keys,
   split views and hide revocation. Check detection after head exchange and
   document undetectable isolation. Scan DB, proxy logs and dumps for canaries.
6. Build sharing and conflict UI. Test reader forgery, removed member access,
   host-key conflicts and startup safety. Verify offline-only mode sends nothing.
7. Package binary and image. Exercise TLS, proxy streaming, upgrades and restore.
   Measure cold sync, incremental bytes, memory and UI latency at the caps.

## Open decisions

- Is an offline kit required for each device admission and membership change
  acceptable? Recommend yes for v1 to keep everyday devices from granting access.
- Should shared vaults survive permanent loss of the sole owner's kit without
  migration? Recommend one owner and documented export/recreation for v1.
