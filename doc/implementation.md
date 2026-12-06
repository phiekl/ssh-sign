<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# Implementation notes

The [SSHSIG protocol](https://github.com/openssh/openssh-portable/blob/V_10_5_P1/PROTOCOL.sshsig)
is implemented in [pkg/sshsig](../pkg/sshsig) using the Go standard library
and `golang.org/x/crypto/ssh`. The [interoperability tests](../interop_test.go)
sign and verify in both directions with `ssh-keygen` and compare allowed
signers behavior.

Like `ssh-keygen -Y verify`, `ssh-sign` accepts valid FIDO signatures with the
user-presence flag clear. This includes signatures made with keys configured
with `no-touch-required`. `pkg/sshsig` handles FIDO verification because
`golang.org/x/crypto/ssh` requires user presence by default when verifying
directly through `ssh.PublicKey.Verify`.

## Differences from ssh-keygen

Allowed signers files are parsed more strictly, as listed in
[ssh-sign-allowed-signers(5)](ssh-sign-allowed-signers.5.md#differences-from-ssh-keygen).
The aim is one-way compatibility: `ssh-sign` may skip entries that
`ssh-keygen` accepts, but should not accept an entry that `ssh-keygen`
rejects. `TestAllowedSignersMatchesOpenSSH` runs a fixed set of entries
through both tools and requires them to agree, except on cases marked as
deliberate differences, where only `ssh-keygen` may accept. These include
uppercase option names, stray carriage returns and NUL bytes.
`TestAllowedSignersUnicodeAndControls` runs a set of Unicode and control
characters through both tools and checks that `ssh-keygen` accepts each line.
`TestCertAuthorityMatchesOpenSSH` does the same for `cert-authority` entries
and compares the principals reported without `-p` with
`ssh-keygen -Y find-principals`. Invalid UTF-8 and entries outside these sets
are not compared.

`TestRevokedKeysMatchOpenSSH` compares text lists and KRLs with
`ssh-keygen -Y verify -r` in the same way, for a plain signer key and for
certificates. The KRL cases cover keys, fingerprints, certificate serials,
serial ranges and key IDs. `TestRevokedKeyTypesMatchOpenSSH` revokes signers
and CAs of each supported key type through both kinds of list.

`TestSmallRSAKeysMatchOpenSSH` compares RSA keys under OpenSSH's 1024-bit
minimum as signers, certificate subjects and CAs, allowed signers entries and
revoked keys. It lifts Go's own minimum with `GODEBUG=rsa1024min=0`, which
`ssh-sign` must not depend on.

Armored signatures differ in both directions. Both accept trailing ASCII
whitespace, such as an extra newline from pasting. `ssh-keygen` ignores any
other text after the END line, while `ssh-sign` rejects it. When a signature
is read from stdin, `ssh-sign` skips up to 1024 bytes of whitespace-only lines
before the header. This goes beyond the SSHSIG format, and `ssh-keygen`
rejects such lines. A signature file must still start with the header.

## Landlock

On Linux, each command opens its inputs, and `sign` connects to
`SSH_AUTH_SOCK`, before calling `Restrict` in
[internal/landlock](../internal/landlock). It applies the go-landlock V10
policy in best-effort mode, which denies new filesystem access, execution, TCP
and UDP networking, and access to external pathname and abstract Unix
sockets. Existing file descriptors remain usable. The local time zone is
loaded beforehand, since timestamps may need it after filesystem access is
denied.

Older kernels get the subset their ABI supports. With an unsupported kernel
or disabled Landlock, the command runs unrestricted. go-landlock treats a
failed ABI query the same way. With the `landlocktsync` build tag,
go-landlock requires ABI 8 to restrict all threads, so lower ABIs also run
unrestricted.

After the policy is applied, ssh-sign queries the ABI again, only for `-v`.
It logs the effective ABI after go-landlock's errata adjustments. If this
second query fails, ssh-sign cannot report the effective ABI.

## ML-DSA

`TestMLDSACertificateMatchesOpenSSH` checks signing and verification in both
directions with OpenSSH. It covers hybrid subject keys certified by Ed25519,
RSA, ECDSA and hybrid CAs, and conventional subject keys certified by hybrid
CAs. The `ssh-mldsa87-p384` cases run only when `ssh-keygen` can generate
those keys. The test allows `ssh-keygen -Y verify` to reject certificates
issued by an `ssh-mldsa87-p384` CA under OpenSSH's `cert-authority` policy.

`ssh-sign` uses `golang.org/x/crypto/ssh` to parse `ssh-mldsa44-ed25519` public
keys and verify their signatures. `pkg/sshsig` parses certificates with that
subject key type. For certificates with conventional subject keys signed by an
`ssh-mldsa44-ed25519` CA, it tries `x/crypto` first and uses its own parser if
that fails. The local parser accepts opaque extension data, as `ssh-keygen`
does. `ssh-sign` rejects the pure ML-DSA key types that `x/crypto` supports,
matching OpenSSH.

The `ssh-mldsa87-p384` implementation uses `crypto/mldsa` and
`crypto/ecdsa` with SHA-384, following [OpenSSH's implementation](https://github.com/openssh/openssh-portable/blob/master/ssh-mldsa-ecdsa.c)
and the [SSH composite signature draft](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01).
Like OpenSSH, it requires the P-384 public point in uncompressed form and
rejects negative values for ECDSA `r` and `s`. Each of `r` and `s` may have
leading zero bytes, up to OpenSSH's limit of 2,049 bytes per encoding.
`TestMLDSA87P384EncodingMatchesOpenSSH` compares key and signature encodings
with `ssh-keygen -l` and `ssh-keygen -Y check-novalidate`.
