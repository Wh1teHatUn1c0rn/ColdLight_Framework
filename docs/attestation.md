# Verifiable results

[← back to README](../README.md)  ·  [docs index](README.md)

An in-toto attestation binding the report to its inputs and its scope, signed by GnuPG or OpenSSL.

---

A pentest report today is a PDF emailed around with no integrity at all.
Nothing stops a finding being deleted between the assessor sending it and the
board reading it, and nothing records which tool and which inputs produced it.

```bash
coldlight attest create assessment/ --sign-with gpg --key you@example.com
coldlight attest verify assessment/ --require-signature
```

```
contents  : OK — 7 file(s) match their recorded digest
signature : OK (gpg) Good signature from "ColdLight Test Key <test@invalid>"
scope     : 2 of 7 class(es) examined; NOT assessed: sbom, detection, …

VERIFIED: contents match and the signature is valid.
Note: a valid signature only means something if you obtained the signer's
public key through a channel you trust. ColdLight does not establish that.
```

### It attests to scope, not just content

This is the part that makes it worth doing. Signing *"here are 17 findings"*
is near-worthless if the recipient cannot tell whether 17 came from assessing
everything or from assessing one directory. The statement therefore binds:

- the SHA-256 of every **report** file (the subjects),
- the SHA-256 of every **scan artifact** behind it (the inputs),
- the **assurance ledger** — which classes were examined, which were partial,
  and which nobody looked at.

So a recipient can verify the claim *and its limits*. It's an
[in-toto](https://in-toto.io) Statement, not an invented format.

### No cryptography is implemented here

Hand-rolled signature code is how a tool ends up looking verified while being
forgeable. ColdLight canonicalises the document and hashes files with stdlib
`hashlib`; **signing and verification are delegated** to GnuPG or OpenSSL.
Private key material is never read, held or logged — only a key id or path is
passed through, and passphrases are left to `gpg-agent` or to `openssl`'s own
`-passin env:VAR` (the variable *name* reaches the command line, never the
value). A test asserts no passphrase flag appears in any constructed command.

An `hmac` backend exists for the one case it suits — a party checking its own
artifact hasn't been altered in storage — and says plainly in its own output
that it is symmetric and therefore proves nothing to a third party.

### Proven against actual tampering

Verified by hand with a throwaway GnuPG key, not just asserted:

| Attack | Result |
|--------|--------|
| Delete a finding from `report.md` | `ALTERED: report.md` → **exit 1** |
| Also rewrite `attestation.json` so the digest matches | digests pass, `BAD signature` → **exit 1** |
| Leave everything alone | `VERIFIED` → exit 0 |

That second row found a real bug in my own CLI: it exited **0** on a BAD
signature unless `--require-signature` was passed. An invalid signature is
evidence of tampering and is categorically different from *no* signature
(where you simply cannot tell). It now always fails, flags or not, and there's
a regression test for it.

> **Trust model, stated plainly:** a detached signature only means something
> if the recipient already holds your public key through a channel they trust.
> ColdLight does not distribute keys and cannot establish that for you. An
> unverifiable signature is worse than none, so the tool says so in its own
> output rather than implying more assurance than it provides.

