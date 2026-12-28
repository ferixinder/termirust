# Phase 2 — optional vault sync

## 2A. Personal sync

One account per person, one synced vault per account. A team can use one server
with independent quotas and no visibility into other accounts. Sharing comes in 2B.
No traffic until enabled. No external services or telemetry. Local work continues offline.
Publish the repository when 2A is complete.

### What the user does

1. The admin runs `termirust-sync enroll` per person. Transfer the setup code privately.
   Paste it in the app and confirm the origin and key pin. The app creates the account,
   shows a recovery code once and checks a readback. Store it offline.
2. Start empty. Preview hosts, groups, identities, software keys, proxies, forwards,
   snippets and dependencies. Passwords, private keys and passphrases are included unless
   the user turns that off at setup. The choice covers future edits and can change in
   vault settings. Warn that notes and scripts can contain secrets either way.
3. Choose **Add device** on a trusted unlocked computer. Transfer the invitation.
   Approve matching codes on both screens in person. No recovery code needed.
   Or set a user name and password once, see [sign-in](#sign-in-with-a-password).
4. Show all devices with fingerprints and this device marked. Announce each addition
   on every client when seen, even across missed epochs. A stolen unlocked computer
   can read secrets, add another computer or remove yours. Review the whole list.
5. Remove lost and unfamiliar devices together from a clean device. Wait for a
   verified key change. Rotate exposed SSH credentials at their destinations.
   The thief keeps old keys, files, backups, and access to writers on an old branch.
6. Use the recovery code only after losing all devices. Without it or a separate
   backup, losing the last device is final. If the code leaks, move verified data to
   a new account and replace exposed credentials. A server reset cannot undo exposure.

Relay and proxy see opaque IDs, public sync keys, membership, authors, order, hashes,
padded lengths, IPs and timing. For [its page](#the-page-of-the-server) the relay also knows
what the computers call themselves. SSH addresses, names, keys, row IDs and content stay
encrypted. The relay can destroy data, hide revocation and maintain forks. Keep backups.
OS access may suffice without a master password. Copied password vaults permit offline
guesses. A removed device deletes the synced records itself when it hears of it, but nobody
can force a stolen one to. No forward secrecy.

### Wire conventions (v1)

- Layouts concatenate left to right. Decimal suffixes after a colon are byte lengths.
  `u8/u16/u32/u64` are unsigned big endian. Counters use u64, maximum 2^63−1.
  `B(x)` = u32 byte length then x. `L(x)` = u32 count then consecutive x items.
  Sets sort by raw ID ascending. Reject duplicates, trailing bytes, overflow, invalid
  lengths, wrong contexts and unsupported versions. Check limits before allocation.
- IDs are random nonzero 16 bytes, including instance I (fixed at server init),
  account A, vault V and device D. Zero device means recovery. Keys, hashes, seeds,
  tokens and challenges are 32 bytes. Use OS randomness independently for each draw.
  Codes are unpadded canonical base64url. O is an ASCII HTTPS origin, lowercase DNS
  A-labels or canonical IP (bracket IPv6), omit port 443, no path, credentials or query.
  Limit O to 300 bytes. Endpoint E = B(O) || fingerprint:32 (zero for normal PKI).
  Pin `P = "termirust-sync" || u16(1) || I || A || V`. E may move independently.
- Quoted literals are ASCII without terminators. `C(t) = P || B(t)`.
  `H` = SHA-256. `Sign(t,x)` = 64-byte Ed25519 signature on `C(t) || x`.
  Construct every signed input locally. For **every** signature, client and relay use
  [verify_strict](https://docs.rs/ed25519-dalek/3.0.0/ed25519_dalek/struct.VerifyingKey.html#method.verify_strict),
  reject weak keys at registration and never use permissive or batch verification.
- `K(s,t,x)` = [HKDF-SHA256](https://www.rfc-editor.org/rfc/rfc5869), IKM s,
  salt H(P), info C(t) || x, output 32 bytes. All protocol derivations and signatures
  bind version and instance. Keep existing local password derivation independent.
- Device bundle `D || Ed25519 public || X25519 public`. One signing seed per device,
  one independent wrapping secret. Never use SSH keys. Recovery bundle R uses zero D
  and keys from `K(seed,"recover-sign",empty)` as Ed25519 seed and RFC 9180
  `DeriveKeyPair(K(seed,"recover-box",empty))` for X25519 (never a raw scalar).
  `empty` is zero bytes. Reject noncanonical curve encodings and all-zero DH results. Never
  upload seed or private keys.

### Epochs, snapshots and batches

A pin is `epoch || manifestHash || sequence || head` (80 bytes). Start at epoch 1
with a zero prior pin. Increment by one and require the exact previous pin at each cut.

1. Form prefix `F = P || epoch || priorPin || action:u8 || signerD || R || L(deviceBundle)`.
   Keep P and R immutable. Require 1–16 devices with unique nonzero IDs and distinct keys
   across recipients. Preserve surviving bundles byte for byte. Never reinstate retired
   IDs or keys. Check each action against the preceding authenticated roster.
   - 0 create, sole initial device signs. 1 add exactly one, existing device signs.
   - 2 remove one or more, surviving device signs. 3 compact, unchanged list,
     any current device signs. 4 recover, R signs, replace all with one fresh device.
   - 5 change secret preference, unchanged list, any current device signs. It must flip
     the flag. Every other action keeps it, except recovery with an empty snapshot.
2. Draw a fresh 32-byte epoch secret S for **every** proposal. For R then each listed
   device, [HPKE Base](https://www.rfc-editor.org/rfc/rfc9180) seal S separately
   (X25519/HKDF-SHA256 0x0020, HKDF-SHA256 0x0001, ChaCha20Poly1305 0x0003).
   Use fresh encapsulation, info `C("wrap") || H(F) || bundle`, AAD F.
   Each envelope is `D || enc:32 || ciphertext:48`. Require this exact order and coverage.
3. `U = F || L(envelope)`. Snapshot blob `Z = Seal("snapshot",U,state)`.
   `M = U || H(Z) || Sign("manifest", U || H(Z))`. Manifest ID m = H(M).
   The snapshot needs only U. The signature commits to all envelopes and the blob.
   Initial pin for this epoch is `epoch || m || 0 || m`.
4. Batch header `J = P || epoch || m || sequence || previousHead || authorD`.
   Sequence starts at 1 and advances by one. Author must be current.
   `Y = Seal("batch",J,changes)`. Signed batch `T = J || H(Y) || Sign("batch",J || H(Y))`.
   Send T with detached Y. Batch ID and new head are H(T), committing to H(Y).
5. `Seal(t,a,p)` returns `nonce:24 || ciphertext || tag:16` using XChaCha20-Poly1305,
   fresh random nonce, key `K(S,t,epoch)`, AAD `C(t) || a`. Plaintext is B(p) followed
   by the minimum zero bytes to reach a multiple of 4096. Verify exact padding.
   Check signatures, chain and blob hashes before opening. Verify tags before parsing.

### Enrollment, pairing and recovery

- The CLI issues `u16(1) || E || I || token`, valid 15 minutes. Store H(token)
  only. No open registration. Generate A, V, seed and the first device locally.
  Build an empty genesis. The recovery code is `P || E || H(M_genesis) || seed`.
  Check readback before upload. Persist the pending genesis and device secrets under
  local encryption. Erase seed and derived secrets. Consume token and insert genesis
  atomically. On a lost reply log in and verify the saved genesis. If login gives
  401, resend the identical request while the token is valid, then need a new code.
- A pairing mailbox lasts five minutes. The trusted device first syncs. It chooses
  random slot q:16 and secret nonce n:32. Freeze `X = q || E || genesisHash || pin ||
  trustedBundle || n`. Post commitment `c = H(C("commit") || X)`. Transfer
  `P || E || q` as text or QR. Check the origin on the new device.
- The new device fixes one c **before** sending `W = q || c || newBundle || random:32`,
  `B2 = W || Sign("join",W)` under its new key. The trusted device accepts exactly
  one valid B2 for q,c **before** revealing `X || Sign("open",X || B2)`.
  The newcomer checks q, E, c and trustedBundle, then verifies the opening signature
  with the Ed25519 key in X.trustedBundle over its **own saved B2**, never a B2 returned
  by the relay. Both display the
  first three bytes of `H(C("compare") || X || B2)` as six hex digits with leading zeros.
  Lock one transcript per side. The hidden nonce prevents adaptive key selection.
- Require an explicit match on both screens. The trusted user confirms seeing the
  digits on the intended computer before any envelope is sent. The newcomer stores no
  anchor and polls no login before its own confirmation. On mismatch, timeout,
  lock, restart or changed cut, discard the attempt. Never retry automatically.
  Both clients enforce three starts per ten minutes themselves, across restarts. One guess
  has chance 1 in 2^24.
  The trusted device signs action 1 at that pin. New device polls login, verifies
  history from the compared genesis through the exact pin and trusted bundle, then
  requires that signer's immediate add of its exact bundle. Persist this anchor only
  after its envelope and snapshot open cleanly.
- For total loss, reconstruct R, authenticate as zero D and verify genesis hash, R
  and all successors. Require any saved pin on that path. Without a
  recent pin, allow recovery after confirming **“The server could be showing an old
  vault. Recent edits or removals may be missing.”** Preview state, sign action 4,
  verify inclusion with the replacement device and wipe recovery material on exit. Keep
  the replacement keys and the exact request under local encryption before sending it. After
  a lost reply send the same bytes if the user agrees to the same content, or go on with
  those keys once the verified roster lists them. Keep the keys of every request that may
  have arrived, and require the cut that it continued on every later path.
  If the current snapshot or R's envelope is unusable and no local state exists, warn,
  then sign action 4 with an empty snapshot. The old secrets flag is unreadable, so ask
  again and default to 0. Later pushes and imports follow the new flag. Data then comes
  only from a backup or another computer. A new computer cannot establish freshness beyond
  its independent anchor.

### Records and local storage

- `state = secrets:u8 || L(row)`, `changes = L(edit)`, sorted by UUID, one item per UUID.
  `row = uuid:16 || kind:u8 || revision:u64 || op:u8 || B(value)`.
  `edit = baseRevision:u64 || baseHash || row`. Absent base has revision 0 and
  zero hash, otherwise require current revision and H(exact prior row). Start at 1,
  increment exactly once, keep kind fixed. Op 1 puts a record. Op 2 deletes a live
  row with zero-length value. Keep the resulting tombstone in every snapshot.
  No edits to tombstones. Restoring a deletion creates a new UUID and remaps references.
- Set secrets to 1 for inclusion or 0 for omission at genesis. Only action 5 flips it.
  Turning off creates a rotated snapshot with Identity.password, Proxy.password,
  SshKey.private and passphrase set to JSON null everywhere (wire exception for
  private). Increment affected revisions once. Require these nulls while off.
  Keep local secrets in a separate overlay and mark missing credentials unavailable.
  While off, new and edited rows go out with these fields null, so references still
  resolve and other fields sync. Drop an overlay value from use, and ask again, when a
  remote edit changes what it was meant for: public material for a private key or
  passphrase, username for an identity password, kind, address, port, command or
  username for a proxy password. When such an edit meets a secret that only this device
  has, it is a conflict, and so is a deletion of its record. The comment of a public key
  does not count.
  Old copies, offline clients and backups may retain secrets. Rotate if exposed.
  Turning on preserves rows then offers local secrets as ordinary edits from the
  initiating device. Other devices never auto-publish previously excluded values.
  This also holds when a device only sees that the flag went off and on again, and for
  records without a wire UUID, which can get one later. A vault that joins an account for the
  first time has excluded nothing yet: with the flag on its secrets are sent like the rest, and
  the user is told so before. What it had excluded, or all while the
  flag was off, is remembered when syncing is turned off, for the same account. Two different
  secrets for one row are a conflict. Empty secrets are invalid on the wire, null means none.
- Value is a UTF-8 JSON object using the [model](../crates/vault/src/model.rs)
  Serde names and types, all fields present, UUIDs lowercase hyphenated, ID matching
  row, no duplicate names, floats, BOM or trailing data. Hash original bytes.
  Integers match `0|-?[1-9][0-9]*` and the field's range. Every object, array and
  scalar counts as one node, names do not.
  Kinds 1–9 are Host, Group, Identity, SshKey, KnownHost, Proxy, Forward, Snippet
  and Device. The last one is the name that a device gives itself, under its own ID. It
  only helps to recognize a device: the fingerprint decides.
  Exclude Serial hosts and require settings.log_sessions = null (local overlay).
  Never sync session logs or their keys, command history, device settings, serial
  ports or hardware handles by default. No v1 wire kind for local-only data.
- Decode with separate wire types in the sync crate, `deny_unknown_fields` and no
  defaults, from a strict parser that refuses duplicate names, floats, lists in place of
  objects and values over the limits, and wipes its copies. Never
  decode wire data into the vault model directly. Unknown fields, kinds, enum variants
  or versions pause sync before that object. A row that is wrong in several ways may be
  reported as either; both refuse it. Preserve received bytes within limits,
  the old pin and pending work. Require upgrade before rewriting or compacting. Except for
  action 5, copy accepted rows byte for byte.
- Map (I,A,V,UUID) to local IDs and translate references both ways. No implicit link to
  a private row. A tombstone ends its mapping. A local record without a live mapping,
  such as one restored from a backup or imported again, gets a fresh wire UUID. In
  [store.rs](../crates/vault/src/store.rs) add encrypted sync state
  for mappings, credentials, pins, accepted wire rows, overlays, conflicts and outbox.
  Use [vault AEAD](../crates/vault/src/crypto.rs) with distinct AAD (C("local"),
  local vault ID, table tag, row ID and local revision). Rewrap on set_password in
  the same transaction. Local revision and updated_at never decide wire order.
  Exclude device identities, pins and queues from portable backups. Import as local
  data requiring explicit export. On lock cancel I/O and clear sessions and plaintext.
- Apply verified personal edits without approval. Never run commands, connect or
  start a listener on arrival. Keep KnownHost claims separate from local trust.
  On the wire address is lowercase A-label DNS or a canonical IP without brackets, no
  patterns or hashes, and key is exactly `algorithm SP canonical-base64`, one key, with
  the inner algorithm equal and nothing after the key. Known are Ed25519, RSA and ECDSA
  over P-256, P-384 and P-521. Another algorithm counts as newer content, and is not
  sent. Compare endpoint, port, algorithm and key bytes. Coalesce
  identical claims. New or differing keys including another algorithm require local
  fingerprint verification before trust. Never replace or delete a local pin remotely.
  Stop an actual host-key mismatch even if another computer accepted it.

### What stays on one computer

The user decides about hosts and groups, on each computer for itself. The relay and the other
devices do not learn of it.

- Either everything is synced but what is marked as kept, or only what was picked. The mark of a
  group counts for what comes into it later, and the closest mark wins. Keep the marks when syncing is turned off or the
  device is removed, so that joining again sends nothing by surprise.
- A record that stays has no wire UUID, so nothing can send it. What came from the account
  always has one, and so does everything that a synced host needs: jump hosts, groups, identity,
  key, proxy and snippet. Otherwise the others would connect without the proxy, for example.
  This also shares a kept record that the user puts into use there.
- Everything else follows the hosts: forwards and host keys theirs (by address and port), and
  what only kept hosts use stays with them. A host that connects through a kept one stays too.
  All these are marked as well, so that deleting the kept host does not send its identity. The
  user can still share such a record.
- Keeping a synced host here deletes it, its forwards and the hosts that connect through it from
  the account like any other deletion. What they used stays there, because the user did not
  delete it. Only a login that was entered directly on a kept host, which has no name and no other
  user, goes with it. A change that others made at the same time is a conflict. If they started to use
  the record at the same time, it stays in the account, because they need it. If it was changed
  or deleted here since, that is a conflict, except for deleted groups. So nothing private goes
  out with it. Its forwards stay here, because nobody else needs them.
- Sharing gives a new wire UUID, because a deletion is final.

### Sync loop and compaction

1. While unlocked pull on unlock, change, focus, reconnect and every 60 s ±10 s.
   Coalesce wakeups. Use one worker off the UI thread, no event stream. Back off
   with jitter from 1 s to 5 min on transport errors. Respect Retry-After.
2. Save local edits and their original bases atomically with local writes. Separate
   unsent changes from immutable requests in flight. Never echo a remote apply.
   Fetch a target pin. Walk signed M and T from the durable pin to that target,
   checking every link, action, author and sequence. Never trust a bare server pin.
   Fetch current epoch blobs, open the matching envelope and snapshot on epoch change,
   then replay batches in order. Stage verification before publishing state.
3. Validate every resulting graph after each atomic batch, snapshot, local merge and
   resolution. Check existence, type and same vault for group parents, host groups,
   inherited identities, keys, proxies, jump hosts, forwards' hosts and startup
   snippets. Reject group cycles. Jump lists may repeat a host, since one inherited from
   a group often names the bastion itself. The app passes each host once.
   For a broken overlay keep its edits in conflicts and use the last valid graph.
4. Rebase unsent changes only on unchanged bases. Coalesce identical outcomes.
   Otherwise preserve both versions, including delete versus edit. Let the user
   choose, edit or save a copy. Recheck against the latest base before submission.
   A record in an open conflict still exists for all others. A deletion of a record that
   something here uses, such as a proxy or an identity, is a conflict too. Groups and the
   forwards of a host are cleaned up instead.
   Never discard newer local work when clearing an earlier submission. Commit
   accepted state, pin, conflicts and outbox together. For bad signatures, hashes,
   links, actions or rollback, stop at the last good pin and keep evidence and edits.
   - **Rejected content.** The relay cannot check encrypted data, so a stolen device or
     faulty client can sign a valid header over unusable content: a failed envelope, tag,
     padding, JSON, limit, base or graph check, or a secret while off. Never apply it
     in part. Keep the last valid state, keep verifying headers to the head, apply no
     later batch of that epoch and send no batches. Name the author and position.
   - Offer to remove that device (action 2), or to continue without the change (action 3)
     if the author is this user's own faulty client. Commit at the exact server head
     with the last valid state, unchanged secrets flag and fresh S. Neither needs the
     rejected content. Keep it locally as evidence and show skipped edits as conflicts
     where they can be read. If the author removed this device first, only another
     listed device or the recovery code can act.
   - If only this device's own envelope fails, others may have used the epoch. At
     sequence 0 repair as above. Later, pause and ask for action 3 from a device that
     opened the epoch, or use the recovery code. Overwrite the epoch's batches only when
     removing their authors, after a warning that those edits will be lost.
   - An unknown field or version pauses first. If the newest app still cannot read it,
     offer the same repair after an explicit warning that newer data will be dropped.
5. Actions 2, 3 and 5 go out before pending edits, so that nobody who leaves can read them
   and nothing that cannot be sent delays them. Remember the wish to remove a device or to
   turn secrets off before asking the server, and send no edits until it is done, also after
   a failure or restart. Push by exact pin compare-and-swap. On timeout resend identical bytes. Clear only
   after verifying the signed ID in history. On 409 pull, check inclusion, reconcile
   and rebuild with new randomness. Treat proposed envelopes as disclosed even if
   the response was lost. Never reuse proposal keys or silently repeat an admission.
6. Compact at 8 MiB of batch blobs or 256 batches, or before the next append would
   exceed quota. Any device may checkpoint its verified accepted rows without local
   overlays. All epoch changes atomically install M and Z at the exact cut, invalidate
   sessions and retire earlier blobs. Keep every M and T indexed for proofs and retry.
   No device acknowledgments. Offline clients verify the signed path and resume from
   the latest snapshot. Every row that was known before keeps its kind and
   never goes back in revision. At a fully known cut require byte-identical rows. For action 5
   from 1 to 0 instead require exactly the null fields and one revision step on affected
   rows. For 0 to 1 only the flag changes. After rejected content the expected rows are
   the last valid state. Across unknown cuts the flag must match the number of actions 5
   on the signed path, unless there was a recovery. If a valid snapshot differs, pause and show
   the difference. The user either accepts it, with the lost edits kept as conflicts, or
   removes its signer with action 2 from the last valid state. This also resolves two honest
   devices that saw different content. Across pruned data clients trust the authorized
   checkpoint signer for contents.
   Review pending work normally.
7. Offer independent pin export and comparison. For unequal heights verify ancestry.
   Conflicting accepted paths require manual comparison and import into a new vault.
   Two racing proposals alone prove nothing. A withheld tail or isolated fork can
   remain undetected forever. A rolled-back local database also loses pin protection.

### Sign-in with a password

A new computer needs only the address of the server, a user name and a
password, and gets everything without another computer. The relay can read content only by
guessing the password offline, one run of Argon2id per guess.

- Use OPAQUE ([RFC 9807](https://www.rfc-editor.org/rfc/rfc9807)) with ristretto255, SHA-512,
  3DH and Argon2id (256 MiB, 3 passes, 4 lanes) as fixed parameters. The relay cannot choose
  weaker ones. Pass them explicitly for registration and login, the library has weaker
  defaults, and pin them with a test vector. The password and anything that allows cheap
  guesses never leave the client. Context is `"termirust-sync sign-in" || u16(1)`, client
  identity and credential identifier the folded user name and nothing else, server identity the
  default, its public key.
- A user name is 3 to 32 bytes of `a-z 0-9 . _ -`. Fold ASCII capitals and refuse anything
  else, on both sides. It is unique on the relay. A password is taken as typed, then NFC, then
  UTF-8. Count Unicode scalar values after NFC: 12 to 256. The app offers a generated one of
  seven words from the BIP 39 list, 77 bits, in lower case with single spaces and shown exactly
  like that. For a typed one ask zxcvbn, with the user name and the address as known words, and
  require 10^12 guesses. Only the client can check any of this, and only when it is set.
- The **sign-in device** S is a normal member of the roster that no computer is. Its two
  secrets exist only in the locker, and while it is made or used. So the history rules,
  signatures and envelopes stay the same, and 0.2 clients keep working. It takes one of the 16
  places.
  Its ID is no random one but `H("termirust-sync sign-in id" || u16(1) || signing public
  key)[..16]`. So everybody recognizes it in the signed history, without asking the relay. It
  has no name record. 0.2 clients show its short ID, and removing it there turns the sign-in
  off. Newer ones say what it is, and ask the relay only for the user name.
- Locker `N || Seal'`, where the plaintext is `u16(1) || P || genesisHash || pin || D_S ||
  signing:32 || wrapping:32`, the pin is one that lists S, and the key is
  `HKDF(export_key, "termirust-sync locker" || u16(1) || B(name))`, XChaCha20-Poly1305 with a
  random nonce N and the user name as AAD. HKDF in this section is HKDF-SHA256 with an empty
  salt and 32 bytes of output, because P is not known yet.

**Setting it.** Any device in the roster can, because it could add a computer anyway. Say so
in the app. On the first computer it follows the setup code.

1. Sync. Require a free place in the roster and room for two epochs, or stop and keep what is
   there. Ask for the entry's D_S from before, when there is one. Then make a new S, save its ID
   as pending and add it with action 1. In this order.
2. Register with OPAQUE over the pinned, logged in connection. Upload the name, the D_S from
   before, the new D_S, the record and the locker in one request. In one transaction the relay
   requires the new D_S in the current roster, the entry to be the one from before and the name
   to be free, and replaces the entry. Otherwise 409.
3. Sign in once with the typed password over the pinned connection, up to opening the locker,
   to prove that it works.
4. Remove every other S with action 2 that the verified history listed before the upload of
   step 2. Until that has happened say that the old password may still work. Leave an S that
   was listed later: another computer may be replacing this password with it, and without it
   neither would work. One that was listed before cannot be, because its maker asked for the
   entry even earlier, so the relay refuses it. Then ask the relay once more, and report
   success only when this S is the entry and the only one listed.

The password itself is never saved. After a restart, an error or a lost answer look at the
verified history and at the entry first. Until step 3 has worked say that it is unfinished,
remove nothing, and ask for the password again or turn it off. That the relay names S as the
entry proves nothing, and that it does not name it neither: the password may have arrived. So
the secrets of S are never saved, and every try makes a new one. The S of the try before goes at
once when its upload was never begun or was answered with 409. Otherwise that upload can still
arrive and replace the entry, so its S goes in step 4, like every S that a lost request adds
late.

Changing the password always means a new S. That protects what is written after the change is
complete. Whoever has the old password and an old copy of the relay's data can read
everything up to it, so never use a password again that this sign-in had before, also not
after turning it off. Turning it off is action 2 for every listed S and nothing else.

**Removing a computer.** The same dialog asks for a new password, chosen by default. First sign
the action 2, then set the password as above. Once that is complete, the pin of the only locker
comes after the removal, so the relay cannot hide it from a new computer. Whoever declines is
told that a dishonest relay could. A stolen computer may have set a password of its own. So the
same action 2 removes every listed S that the removing computer did not make itself.

Never remove a device because the relay calls it an S. It could name any computer, which would
then delete its synced records. The relay in turn takes only an S as the entry.

**Signing in.**

1. Take the address as typed, add `https://`, refuse any other scheme. Connect with TLS 1.3.
   A self-signed certificate cannot be checked yet, so accept it for the two OPAQUE messages
   only. Send no token or other secret on this connection, and take nothing from it that is
   not authenticated in step 2. Somebody in between does see the user name.
2. OPAQUE authenticates both sides. The last answer is `B(E) || B(locker) || tag`, with
   `tag = HMAC-SHA256(HKDF(session_key, "termirust-sync answer"), B(E) || B(locker))`. Check it
   before use. Somebody in between gets one guess for each attempt of the user, nothing to
   guess offline, and no locker that opens.
3. Close that connection. Connect to E with its pin or, when that is zero, with the normal
   check of certificates. The address must be the one that was typed, or the user confirms it.
4. As S, log in and verify the history from the genesis hash through the pin of the locker. When
   this vault has a newer pin of the same account, require that too. Show the warning about an
   old vault from recovery, because the relay could hide what came after the pin. Save the
   keys of the new computer, then sign action 1 for it at the head. On
   409 verify again and repeat with the same keys. After a lost answer look for them in the
   verified history first. If S was removed, stop.
5. Log in as the new computer, verify its own add and open its envelope and the snapshot. Only
   now adopt the account, in the same transaction as after pairing. S never becomes the
   account of the vault: nothing is linked, sent or cleaned up for it. Erase its secrets and
   all keys derived from the password.

Records that are already on the computer are kept and sent, as after pairing. All other
computers announce the new one.

**On the relay.** One table holds account, name, D_S, record and locker. The OPAQUE server
setup is made once and lives outside of the database in a file of its own, readable only by its
owner: the table alone allows no offline guesses. A backup writes it as a separate file, and
the guides say to keep the two apart. Without it every password has to be set again from a
connected computer. Set `secure_delete` and checkpoint after deleting an entry. Backups keep it
until they expire. When S leaves the roster, by action 2 or 4, the same transaction deletes the
entry, and the sessions of S end like all others. Disable keeps the entry but refuses it like
an unknown name. Delete purges it.

- An unknown or disabled name gets a well-formed answer from the same setup, the same status
  and about the same time. Finish answers every failure with the same 401.
- Pending logins live in RAM for 60 seconds, work once and are bound to the entry as it was.
  At finish read it again, and refuse when it has changed. Keep at most 256, 3 per IP. When full
  answer 429, never drop another one.
- Per rolling minute allow 5 starts per IP and 10 per name, and 5 registrations per account.
  The client learns from the first answer whether the password is wrong and need not come
  back. So every start counts as a failed login of its name until its finish succeeds: 100 in
  24 hours, the same for unknown names, in a table of at most 4096 names that never drops a
  live one. Use the existing limits for the number of requests, time and proxy addresses.
  All are charged before any curve operation. Argon2id only ever runs on the client.
- Bodies follow from the OPAQUE suite and are checked for the exact length: a name of at most
  32 and a locker of at most 512 bytes. Everything else is 400.
- Others can use up the limits of a name, or of all, to keep a new computer out. Connected
  computers do not notice, and pairing still works. Accounts on the same relay can find out
  by the 409 which names are taken.

| Method and path | Request → response |
| --- | --- |
| POST /signin | B(name) \|\| B(KE1) → login:16 \|\| B(KE2) |
| POST /signin/{login} | KE3:64 → B(E) \|\| B(locker) \|\| tag, or 401 |
| POST a/signin/start | B(name) \|\| B(request) → B(response) |
| POST a/signin | B(name) \|\| D_before \|\| D_S \|\| B(record) \|\| B(locker) → 204, also on retry |
| GET a/signin | → B(name) \|\| D_S, 404 when it is not set |

**What it costs.** Whoever takes the relay's database and its setup file, or runs the relay,
can guess the password offline at the price of Argon2id and, when it is found, read everything.
A long password is the only protection from that, and the app says so. Whoever learns the
password can read everything and add computers until the change is complete. Removing a
computer does not change the password: ask about it in the same dialog. A first sign-in cannot
tell whether the relay hides what happened after the locker's pin. If that was a removal, and
the password was not changed after it, the new computer would join a fork in which the removed
one can still read, and send its own records there. A forgotten password can be set again on
any connected computer. Without one only the recovery code helps.

### The page of the server

The relay serves one page at `/` of its origin. There an account sees its computers, when
they last logged in and its space, and locks computers. The admin also sees all accounts, locks
them and creates setup codes. The page never gets hosts or keys.

- **Login.** The same user name and password as in the app, with the same OPAQUE messages. A
  worker runs the client of the sign-in as WebAssembly (`crates/web-signin`, built and embedded
  by the build script of the server), so the password never leaves the browser. The relay
  keeps the locker back and starts a session instead. Limits and failures count together with
  those of the app.
- **Session.** A random cookie, `__Host-`, `Secure`, `HttpOnly`, `SameSite=Strict`, for one hour.
  The relay holds H(cookie) with the account and D_S in RAM, at most 8 for each account. Every
  request checks that D_S still is the sign-in device of the account and that nobody has set a
  password or disabled the account since. So each of these ends all sessions for good.
- **Requests.** Every POST needs an `Origin` equal to the configured one. The files need no
  session and hold nothing private. They have limits of their own, 120 a minute and 8 at once
  for each client. All answers forbid caching, framing and content from
  elsewhere (`default-src 'none'`). Names are shown as text only.
- **Lock.** The relay lets the device neither log in nor go on, answers its valid login with 403
  and says so in the app. This deletes nothing, needs no trust from the other devices and can be
  taken back. It is no removal: only action 2 changes the keys and makes the device delete what
  it has. Whoever has a locked computer may still know the password, so the page says to set a
  new one.
- **Admin.** The first account of a server, or what `termirust-sync admin` says. After the update
  of a server that has accounts there is none until then. An admin cannot
  lock out their own account, read other accounts or delete them.
- **Trust.** Unlike the app, the page comes from the server each time. A manipulated server can
  hand out a page that steals the password, and with it everything in the account. Whoever does
  not trust the server should not enter the password there. With `tls = "self-signed"` the
  browser cannot check the server and warns.

| Method and path | Request → response |
| --- | --- |
| POST /web/login | like POST /signin |
| POST /web/login/{login} | KE3:64 → 204 with the cookie, or 401 |
| POST /web/logout | 204 |
| GET /web/state | → JSON with the computers and, for the admin, the accounts |
| POST /web/lock | `{"device","locked"}` → 204, 404 for all but the own computers |
| POST /web/account | `{"account","disabled"}` → 204, 403 for all but the admin |
| POST /web/enroll | → `{"code"}`, 403 for all but the admin |

These are at the root, not under `/v1`. JSON but for the first two.

### Relay API

HTTPS under `/v1`, application/octet-stream. No compression, cache, redirects or queries.
Empty request and 200 unless shown. `a` means `/accounts/{A}`. Lowercase hex in paths.
Use `Authorization: Bearer <base64url token>` for sessions. Keep secrets out of URLs.

| Method and path | Request → response |
| --- | --- |
| POST /accounts | token \|\| B(M) \|\| B(Z) → 201 pin |
| POST a/challenge | D → random challenge h |
| POST a/session | D \|\| h \|\| Sign("login",E \|\| D \|\| h) → session token |
| POST a/removal | D \|\| head \|\| Sign("leave",E \|\| bundle \|\| head) → like after, up to the M that drops D |
| POST a/name | UTF-8, up to 64 characters → 204, what the computer calls itself, for the page |
| GET a/head | → pin |
| GET a/after/{head}/{targetHead} | → L(type:u8 \|\| B(object)), 1 M or 2 T, after head through target, at most 64, zero head starts at genesis |
| GET a/blob/{digest} | → raw Z or Y by H(blob), current epoch only |
| POST a/batches | B(T) \|\| B(Y) → 201 resulting pin, 200 original pin on retry |
| POST a/epochs | B(M) \|\| B(Z) → 201 resulting pin, 200 original pin on retry |
| POST a/pairs | q \|\| c → 201 empty, owner is session D |
| GET a/pairs/{q} | → c |
| POST a/pairs/{q}/reply | B2 → 204 |
| GET a/pairs/{q}/reply | → B2 |
| POST a/pairs/{q}/open | X \|\| Sign("open",X \|\| B2) → 204 |
| GET a/pairs/{q}/open | → signed opening as posted |

- Public exceptions are enrollment, challenge, session, GET commitment, POST reply
  and GET opening. Require mailbox owner for other pair operations. One write per
  slot, validate fields, keys and signatures. Expire on any head change or timeout.
  Return 410 until at least 24 hours after the scheduled expiry, then 404.
  Poll at 5 s. Retry pending join login until expiry despite 401.
- Bind h to P, configured E, D and current m, consume once within 60 s even on failure. At login
  check against current roster or R. Issue random 15-minute bearer, store H(token)
  with account, D, m and expiry, client RAM only. Reauthorize on every request and
  inside write transactions. Recovery may read history and blobs and submit action 4
  only. Require session signer = object author. The only password verifier is the OPAQUE
  record of the [sign-in](#sign-in-with-a-password).
- Inside one SQLite immediate transaction check authentication, framing and blob hash.
  Look up (A,H(T)) or (A,H(M)) **before comparing heads**. For identical previously
  verified signed bytes return the stored pin, even after compaction, to an authorized
  signer. Otherwise verify current signer, signature, predecessor, action and quotas,
  insert and advance atomically. Server cannot validate encrypted rows. Page strictly
  forward. A retired blob during a read requires fetching a fresh target from the pin.
- Empty errors: 400 invalid framing/version, 401 invalid credentials or challenge,
  403 forbidden role or locked device, 404 absent or pending, 409 stale cut, occupied slot or unknown
  ancestry, 410 retired blob or pairing slot, 413 too large, 422 invalid signed object, 429
  throttled
  (Retry-After seconds), 507 quota, 503 transient. Hide account existence before
  authentication: challenge returns random bytes for any well-formed A and D and
  stores them only for a listed device or R. Every failed session gives the same 401
  after the same signature check. Unlisted A gives 404 like a missing slot. Outside pairing,
  on 401 reauthenticate once, then ask for the removal. The relay checks the signature with
  the bundle listed at that head, and answers 401 for anything unknown and 409 for a current
  device. Its word alone never deletes anything: verify every step from the durable pin to an
  action 2 without this device. Only then delete all rows the account has, also those in a
  conflict, and forget the account. Rows that were never sent stay. After action 4, or
  without a proof, keep everything and show possible removal.

### Bounds and deployment

- Clients allow 32,768 rows including tombstones, 1–128 edits per batch, 1 MiB per
  value, JSON depth 16 and 65,536 nodes per value. Cap M and T at 8 KiB each,
  Y at 2 MiB, Z at 16 MiB including nonce, padding and tag. Require the resulting
  state to fit Z before sending or accepting a batch. No chunking. Keep unsynced
  work on overflow and show the limit. Limit control bodies to 2 KiB except object
  uploads (sum of component caps plus framing). Stream with byte and time limits.
- Local-disk SQLite, WAL, synchronous FULL. Index (account,epoch,sequence), signed
  ID and blob digest. Store only public headers, opaque blobs, token hashes, the entries and
  setup of the sign-in and temporary auth/pair state. Per account allow 32 MiB journal blobs, 128 MiB signed
  history, 16 MiB snapshot and reserve another 16 MiB plus one M for rotation.
  Keep the last 64 KiB of signed history for actions 2 and 4, so a full history never
  blocks removing a device or recovery.
  At history capacity migrate verified rows to a new account. Bound total accounts
  by CLI (default 8). Reserve WAL space and fail closed on disk errors.
- Per rolling minute limit challenge and login separately to 20 each per IP and
  account, enrollment to 5 per IP, pairing writes to 10 per IP and account,
  authenticated writes to 60 per device and reads to 120 per IP and session.
  Limit anonymous reads to 60/min/IP, 3 active slots/account, 16 concurrent requests,
  2 concurrent uploads and 60 s/request. Throttle before expensive crypto.
- Admin CLI lists opaque account IDs, user names, usage and status. Disable blocks all access
  and clears sessions, challenges and slots. Confirm deletion by ID, then purge live
  account data. Backups expire separately. No admin decrypt or impersonation feature.
- Ship one Apache-2.0 Rust binary per target and one multi-arch Docker image for
  x86_64 and arm64. Configure data directory, advertised origin, bind (loopback
  by default) and TLS mode. Support VPS, home computer, NAS, LAN and VPN.
  Require [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446), no early data.
  1. Existing reverse proxy handles certificates including ACME. The relay cannot see
     its TLS, so shipped proxy examples and docs set TLS 1.3 only and early data off,
     and the client itself refuses anything below 1.3. The exception is the shared proxy of
     Coolify, which also offers TLS 1.2 to browsers. Allow plain HTTP
     only on its loopback or private socket hop. Trust only configured proxy headers.
  2. Serve supplied certificate chain and key with rustls. In both modes verify
     hostname and chain like the system does, including authorities that the user or a
     company added there. Such an authority could see the metadata, never the content.
  3. Without a domain (default), generate a self-signed P-256 certificate for the
     advertised DNS/IP SAN. Pin H(leaf DER SubjectPublicKeyInfo) from the setup code.
     The key persists in the data directory (owner-only) and in backups. The client
     uses a rustls `ServerCertVerifier` limited to this origin: exactly one certificate,
     `subject_public_key_info()` hash equal to the pin, SAN match, and the TLS 1.3
     handshake signature checked by the provider. Build no CA path and add no trust
     anchor. Ignore dates: the pin decides trust and a wrong clock must not lock users
     out. No fallback to WebPKI and no pin for modes 1 and 2.
- On address change reissue for the new SAN. Import fresh `u16(1) || I || E` from
  the admin CLI over a trusted channel on each device, also for key replacement or
  stale recovery codes. Confirm changes independently. Keep I, P and history pins.
  Never follow server redirects or silently learn a pin. Log coarse counters only
  at both layers. Never log URLs, credentials or bodies.
- Run Docker as non-root with read-only root, writable data volume, separate read-only
  TLS secrets, dropped capabilities, seccomp, CPU/RAM/PID caps and no Docker socket.
  Pin image digest. Encrypt offline [SQLite backups](https://www.sqlite.org/backup.html)
  and configuration including I. Test restores isolated, clear transient auth and
  enrollment state and compare pins before reopening. Never reset client pins.

### Rust dependencies and delivery

Lock patched releases without defaults. Check providers, advisories and licenses.
Use the crypto versions already in Cargo.lock. Do not add a second major version.

- [opaque-ke](https://docs.rs/crate/opaque-ke/5.0.0-pre.0) =5.0.0-pre.0 (MIT OR Apache-2.0,
  ristretto255) for the sign-in. The stable 4.0.1 needs crates with known vulnerabilities
  (RUSTSEC-2026-0387 and 0620), so this is the one prerelease. Keep it behind one module. A test
  signs in with an entry that 4.0.1 made. Move on when 5.0 is released.
- MIT: axum 0.8 (http1, tokio), tokio 1 (rt-multi-thread, net, time, sync, macros),
  rusqlite (bundled SQLite, public domain). [tokio-rustls](https://docs.rs/crate/tokio-rustls/latest/features) 0.26 (MIT OR Apache-2.0, ring).
- [rustls](https://docs.rs/crate/rustls/0.23.35/features) 0.23 (Apache-2.0 OR ISC OR MIT,
  std, ring). Install ring explicitly (0.17, ISC-style and bundled notices).
  [reqwest](https://docs.rs/crate/reqwest/0.12.24/features) 0.12 (MIT OR Apache-2.0,
  `default-features = false`, rustls-tls-webpki-roots-no-provider, stream). Pass our own
  rustls config. Recheck if 0.13 can do this without the platform verifier.
- [rustls-webpki](https://docs.rs/crate/rustls-webpki/latest/features) 0.103 (ISC, std, ring).
  ed25519-dalek 3.0 (BSD-3-Clause, zeroize). MIT OR Apache-2.0 for
  [rcgen](https://docs.rs/crate/rcgen/latest/features) 0.14 (ring, crypto),
  [hpke](https://docs.rs/crate/hpke/0.15.3/features) 0.15 (alloc, x25519, chacha),
  hkdf 0.13 and sha2 0.11 (no features), base64 0.22 (alloc), serde_json 1 (std).
  Reuse vault getrandom, zeroize and chacha20poly1305 (alloc, zeroize). Supply an
  OS-backed rand_core 0.10 CryptoRng (MIT OR Apache-2.0) to HPKE. Require independent review.

### Parallel work packages

1. Freeze wire fixtures first for all teams. Cover genesis, pairing, edits and rotation.
   Fuzz lengths and JSON. Reject weak signatures, wrong domains, envelope swaps and bad tags.
2. Device controller. Test substituted keys, changed openings, replay, concurrent slots,
   stolen sessions, lost replies and total-loss recovery with and without a newer pin.
3. Relay and migrations. Race writes and rotations. Retry after later commits and
   compaction. Test cross-account denial, disable, deletion, crashes and full disk.
4. Vault adapter. Test password changes, lock mid-sync, crash recovery, unknown fields,
   offline delete/edit, dangling references, inherited cycles and snapshot overflow.
5. Client worker and hostile relay. Drop, reorder, splice, replay and fork pages.
   Sign garbage batches, envelopes and snapshots from a listed device, then remove it.
   Hide removals, compare pins, rejoin after pruning and verify stale writers stay isolated.
6. UI. Verify no traffic while disabled, device alerts, both conflict choices,
   secret opt-out with offline edits, host-key mismatch and no execution on arrival.
7. Packaging. Test all TLS modes, renewal, moved IP, wrong pin, Docker, restore and upgrades.
   Scan proxy logs, DB and dumps for plaintext canaries. Measure memory at caps.

## 2B. Shared vaults — outline only

Reuse V-scoped keys, pins, record mappings, manifests, recipients and epochs for
multiple vaults. Version sharing separately so v1 fails closed. Device admission
alone cannot grant access to someone else's vault.

- Add authenticated invitations, independent owner fingerprint comparison, explicit
  acceptance, account membership and owner/editor/reader permissions. Check authority
  on server and client at each position. Only owners change access or checkpoint.
  Rotate and snapshot on membership changes. Readers can copy every included secret.
  Define recovery and owner succession before enabling sharing.
- Track authors through inheritance and merges. Require local approval for others'
  proxy commands, environment, startup commands, Telnet switches, listeners, agent
  forwarding and weaker algorithms. Recheck resolved settings and destination on
  change. Never implicitly use private credentials or cross-vault references.
- Isolate host-key claims by vault. They cannot establish trust, change private pins
  or block private connections. Enforce real key mismatches on the connection in use.
