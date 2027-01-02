# Design: barrier key rotation

**Status:** Accepted, 2027-01-01. ADR D-029. No code yet.

## The problem

One random AES-256 key, the barrier key, encrypts everything in storage. It is made at
`init` and never changes. `rekey` changes the unseal shares and the master key that wraps
the barrier key, not the barrier key itself. So:

- After a suspected leak the only remedy is a new vault.
- Each encryption uses a random 96-bit nonce. NIST SP 800-38D allows at most 2^32 of
  those per key. At 100 writes a second that is about 16 months.

## What the operator gets

| | |
|---|---|
| `POST sys/rotate` (sudo), `ubixvault operator rotate` | Adds a key. New writes use it; old data stays readable |
| `GET sys/key-status` | The current term, when it was installed, encryptions so far |
| `GET`/`POST sys/rotate/config` | Automatic rotation: after N encryptions, or at an interval |

Same paths as Vault. Nothing is sealed, and no unseal shares are needed.

## Storage format

**Keyring** (`core/keyring`, encrypted under the master key). Today the plaintext is the
32 raw bytes of the key. That is read as term 1. After the first rotation it is a JSON
list of terms, each with its number, key and creation time.

**Data.** Today: `01 | nonce | ciphertext`, with `01 | path` authenticated. New:
`02 | term (4 bytes) | nonce | ciphertext`, with `02 | term | path` authenticated, so
neither the term nor the path can be altered. A `01` entry is always term 1.

**Nothing changes on disk until the first rotation.** Until then the new version writes
the old format and going back is safe. After it, an older version refuses to unseal: it
finds a keyring that is not 32 bytes. The way back is then a snapshot taken before.
Automatic rotation crosses that line too, so it is logged and is in the release notes.

## Rotating

1. Read the keyring from storage again, rather than trusting memory. An earlier rotation
   may have been saved even though the write reported an error.
2. Add a random key as the next term, and save the keyring under the master key.
3. Only then use the new term for writes. If the save failed, nothing changed.

With HA the save is fenced like any write, so a replica that has lost the lock cannot
rotate.

## Keeping the master key in memory

Step 2 needs the master key, which today is dropped after unsealing. **The barrier keeps
it while unsealed**, as Vault does, and zeroes it on seal (best effort, as for the barrier
key).

Cost: someone who can read the process's memory gets the master key. They already get the
barrier key, which opens all data. What is new is that the master key also opens keys
added later, until the master key is replaced too. See "After a leak".

Rejected: *ask for the unseal shares each time*. That rules out automatic rotation, differs
from Vault, and a Shamir standby could not load new keys when it takes over.

## Standbys

A standby is unsealed and holds the keyring from that time. It must have the current one
before it serves as active, or it could not read what was written since.

- It reloads the keyring every few seconds, and **always before becoming active**.
- A rekey changes the master key, so the new one is also saved at `core/master`, encrypted
  under the current term. A standby that cannot open the keyring tries that one.
- **A rotation writes `core/master` again under the new term**, in this order: keyring,
  then `core/master`. Otherwise the old term would still open the new master key, and with
  it every later term. Becoming active repeats that step, in case a crash came between.
- If neither opens it, the standby gives up the lock and seals itself. With auto-unseal it
  then recovers alone; with Shamir it needs unsealing. Refusing is better than serving
  errors for data it cannot read.

## After a leak

Suppose someone has the barrier key, the master key, or both, from memory or a core dump.

1. **Replace the master key, then rotate.** Both are needed: the old master key opens a
   keyring that is only rotated, and the old barrier key stays the current one after only
   a rekey.
2. Cut off their access to storage first. Between the two steps `core/master` is readable
   with the old barrier key. Someone who reads storage throughout can follow along.
3. Change the secrets themselves. Nothing here protects what was already readable.

**With auto-unseal there is no rekey today** (`ErrRekeyNotShamir`), so step 1 would be
impossible. This work therefore adds it: make a new master key, have the seal wrap it,
save it at `core/auto-master`, and re-encrypt the keyring. It is authorized by the recovery
keys, as `generate-root` is. Two records change, so the new wrapped key is saved beside the
old one first and unsealing tries both: a crash between them must not lock the vault.

## Re-encrypting old data (second release)

Rotation alone leaves old entries under the old key, as in Vault. If that key leaked,
anyone who also reads storage can still read them. A separate command will rewrite every
entry under the current term, in the background, resumable and rate-limited. An old term is
deleted only after a full scan finds nothing using it.

Each entry has to be read and written back without losing a write that lands in between;
that is the main risk, and why this is its own release. Old snapshots stay readable: each
contains its own keyring. For the same reason they stay exposed if the old key leaked.
Secrets that were readable should still be changed at their source.

## Tests

- A keyring and data written by 1.12.0 open and stay byte-compatible until a rotation.
- Changing the term or path of an entry fails authentication.
- A failed save, and a save that succeeded but reported an error, both leave a usable vault.
- Concurrent reads and writes during rotations, with the race detector.
- HA: rotate, fail over at once, read everything. Then rekey and rotate, and fail over.
- After rekey and rotate, the old barrier key and old master key together open neither the
  keyring nor `core/master`.
- Auto-unseal: replace the master key with a crash at each step; the vault still unseals.
- Snapshot before, rotate, restore; snapshot after, restore into an empty vault.
- 1.12.0 refuses a rotated vault with an error, and changes nothing.

## Order of work

1. Keyring with terms, and the new data format, with no way to rotate yet.
2. Master key kept; standby reload; `core/master`.
3. Replacing the master key with auto-unseal.
4. `sys/rotate`, `sys/key-status`, the CLI, then automatic rotation.
5. Next release: re-encryption.
