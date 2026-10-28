---
status: done
project: identity
date: 2026-10-28
related: [changes/2026-10-27-argon2id-hasher.md, backlog/identity.md]
---

# The PHC strings agree with the reference Argon2id implementation

## Why

The Argon2id tests built their PHC strings with `golang.org/x/crypto/argon2`, the same library the
adapter uses, so a systematic mistake in the encoding (the parameter order, the base64 alphabet, the
padding, the version field) would have passed every test. The leftover asked for a check against the
reference `argon2` CLI; it is not installed here.

## What was checked

The reference implementation is available as `argon2-cffi` 25.1.0, which wraps the same
`phc-winner-argon2` C code the CLI does. On 2026-10-28, in a throwaway virtualenv:

- argon2-cffi hashed `correct horse battery staple` with `time_cost=2`, `memory_cost=19456`,
  `parallelism=1`, `hash_len=32`, `salt_len=16`; `argon2id.Hasher.Verify` accepted it and refused a
  wrong password.
- The adapter hashed a password (`m=64,t=1,p=1`); argon2-cffi's `PasswordHasher().verify` accepted the
  string and parsed its parameters, so the encoding this module writes is the one another
  implementation reads.

## What changed

`TestHasher_VerifiesAHashFromTheReferenceImplementation` joins the suite with the argon2-cffi string as
a fixed vector, so the check no longer needs Python or the network. The reverse direction stays a
manual check, recorded in the test's comment: the adapter's salt is random, so its output cannot be a
constant.

## Not included

- Installing the `argon2` CLI: argon2-cffi is the same C implementation and costs nothing to run.
- A bcrypt cross-check: `golang.org/x/crypto/bcrypt` is the implementation both ends would use, and
  the format is fixed by the bcrypt specification.
