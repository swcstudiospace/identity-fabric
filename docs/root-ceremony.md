# The Root Ceremony — Identity & Capability Fabric

**Status: PREPARED, NOT PERFORMED.** This document is the complete,
ready-to-run ceremony that takes the fabric from its current
unprovisioned state to a live issuer. It is written so the owner can
perform his parts in minutes, with every other step already done by
the seat. The ceremony is the S5 gate of Wave 2 (W2-DESIGN §13); it
is performed once, and its Part B repeats only at operational-key
rotation (every 7 days at W2; rotation cadence is a W3 policy item).

Custody law (owner ruling R-4): **split custody.** The root key is
generated and held OFFLINE by the owner; this system never creates,
imports, stores or reconstructs root key material — there is no code
path in this repository that accepts a root private key. Texas holds
only short-lived OPERATIONAL keys, certified by the root. A Texas
compromise is therefore bounded by the operational key's 7-day
certification window, and the owner can end it instantly by
instructing a revocation (Part D).

Vocabulary: the **root key** = the owner's offline ed25519 keypair.
**Fingerprint** = SHA-256 hex of the raw 32-byte public key. The
**operational key** = the Texas keypair the fabric signs with.

---

## Part A — the root (owner, offline, once)

Performed by the owner, on his own machine, away from Texas. Nothing
in this part is ever typed into, pasted into, or sent through Muse,
Muse chat, email, or any Texas shell.

1. Generate an ed25519 keypair with any standard tool the owner
   trusts (e.g. `openssl genpkey -algorithm ed25519`, or an SSH
   ed25519 key — what matters is the raw 32-byte public key and a
   private key that stays offline).
2. Compute and publish to the seat — these two values are PUBLIC and
   safe to share in the open:
   - the root **public key**, base64 of the raw 32 bytes;
   - the root **fingerprint**: SHA-256 hex of those 32 bytes.
3. Store the private key offline (hardware token, encrypted volume,
   paper — owner's choice). It leaves storage only to sign a
   certification payload (Part B) or a revocation (Part D).

**Seat step (already scripted):** on receiving the two public values,
the seat runs `fabric root-pin --pubkey <base64>` on Texas. This
writes the root's public half into the registry's trust root
(`fabric_meta`). From this moment every verifier in the estate can
name the root, and no key Texas can produce will be trusted unless
it chains to this fingerprint.

## Part B — the first operational key (seat on Texas, owner signs)

1. **Seat:** `fabric opkey generate` on Texas. This creates the
   operational keypair, writes the private half to
   `/var/lib/identity-fabric/opkey.key` (mode 0400, owned by the
   `fabric` service user; it never leaves the host), records the
   public half in the registry as `pending_cert`, and prints the
   **certification payload** — a canonical JSON object, keys sorted,
   no whitespace. Its shape (rendered by the fabric-core code that
   also verifies it; the example below uses the conformance suite's
   TEST keys):

   ```json
   {"domain":"identity-fabric/opkey-cert/v1","expires_at":"2026-01-08T00:00:00Z","not_before":"2026-01-01T00:00:00Z","op_fingerprint":"544e62cee8033709e389e5b2755343d0d0fa8c4850215cfb6331717e80d1aea3","op_pubkey":"KioqKioqKioqKioqKioqKioqKioqKioqKioqKioqKio=","purposes":["snapshot-signing","biscuit-root"],"root_fingerprint":"0d8c08e5ae2cfefe17e08ce9e1381850deb66891231be73fb5db1d7704ee6569","v":1}
   ```

   The seat sends this payload text to the owner. It is public data.
2. **Owner (offline):** sign the payload's exact bytes with the root
   private key (raw ed25519 signature, no hashing wrapper — e.g.
   `openssl pkeyutl -sign -rawin`), base64 the 64-byte signature, and
   return the base64 blob. The blob is a signature over public data;
   it is itself public and safe to share in the open.
3. **Seat:** `fabric opkey certify --fingerprint <fp> --cert <blob>`.
   The CLI verifies the signature against the pinned root over the
   payload rebuilt from the registry row BEFORE recording anything —
   a blob that does not verify changes no state. On success the key
   becomes `active` and a `opkey_certified` event is recorded.
4. **Seat:** restart fabricd. At boot it re-verifies the whole chain
   (pinned root → certification signature → operational key → key
   file) and only then provisions its signer; the first signed
   snapshot v2 is the proof: `GET /v1/revocation-snapshot` returns
   `signature: {...}` with `signer_id: "op-key:<fingerprint>"`
   instead of `signature: null`.

**First mint** happens only after this ceremony, under the wave's
cutover steps: it is the act that closes S5.

## Part C — what the chain proves (verification, any verifier)

1. Pin the root fingerprint (from Part A, out-of-band).
2. From the snapshot: check `root.fingerprint` equals the pin; hash
   the snapshot's root public key and check it equals the
   fingerprint.
3. Rebuild the certification payload from the snapshot's
   `operational_key` fields; verify the root's signature over its
   canonical bytes with the root public key; check the window
   (not_before ≤ now < expires_at).
4. Verify the snapshot's signature with the operational public key
   over `identity-fabric/snapshot/v2` + newline + the canonical JSON
   of the snapshot object (without the `signature` field).
5. Verify each credential (a Biscuit) against the operational public
   key, then apply the semantic checks (principal, surface, ops,
   expiry, revocation, ceiling) per the design §8.2.

Every step fails closed. The conformance suite
(`conformance/vectors.json`, generated by `fabric vectors`) carries
the certification-chain cases alongside the token cases; every
verifier implementation must produce the recorded verdicts.

## Part D — revocation and rotation

- **Rotation** (routine, every operational lifetime): repeat Part B
  with a fresh key. The new certification supersedes the old key in
  the registry; fabricd provisions the new key at restart.
- **Revocation** (incident): the seat marks the operational key
  `revoked` in the registry and fabricd restarts unprovisioned —
  every verifier refuses its snapshots and tokens from that moment
  (snapshot staleness bounds the exposure to 300 seconds). If the
  ROOT itself is ever in doubt, the owner generates a new root and
  Part A repeats; every operational certification under the old root
  dies with the old pin.

## What this ceremony never does

- No seat, script, service or agent ever generates, sees, transmits
  or stores the root private key. If any step appears to ask for it,
  that step is wrong — stop and report.
- The operational private key never leaves its Texas file: it is
  never printed, copied, backed up off-host, or entered into any
  other system. Losing it is a rotation event, not a recovery event.
