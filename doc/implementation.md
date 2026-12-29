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

GitHub Actions runs the suite with the runner's OpenSSH and again with
`ssh-keygen`, `ssh-agent` and `ssh-add` built from OpenSSH 10.7p1. The
10.7 job checks that `ssh-keygen` can generate `mldsa87-p384` keys before
running the tests. It also builds the test authenticator for the FIDO cases.
Local tests use the programs on `PATH` and skip unsupported key types.
The comparisons probe for the `touch-required` option to distinguish
OpenSSH 10.7 from earlier versions.

## FIDO security keys

By default, `ssh-keygen -Y verify` and `ssh-sign` accept valid FIDO signatures
with the user presence flag clear. Direct calls to `ssh.PublicKey.Verify`
on plain security keys require user presence. The P-384 implementation
follows the same rule as `golang.org/x/crypto/ssh` for P-256.
`TestSecurityKeyVerifyRequiresUserPresence` checks both curves with and
without touch. It also checks that `sshsig.Verify` accepts all four
signatures and leaves the touch requirement to the allowed signers file.

Go callers should use `allowedsigners.File.MatchSignature` in place of
`MatchEntry`, `MatchEntryIgnoringNamespace` and
`MatchEntryRestrictingNamespace`. The corresponding modes are
`NamespaceChecked`, `NamespaceIgnored` and `NamespacePreferred`.
All three check the FIDO flags before choosing an entry. Callers must also
verify the signature against the data with `sshsig.Verify` and check the
signing key with `sshsig.CertificateValidAt`, as `ssh-sign verify` does.
`MatchSignature` checks a certificate's CA signature and validity period only
for `cert-authority` entries. An entry that lists the certificate itself still
matches after the certificate has expired.

`File.LookupPrincipals` lists candidate names or patterns for
`find-principals`. It checks the certificate's critical options but cannot
authorize a signature from a key alone. `TestMatchSignatureRequiresFIDOFlags`
checks that lookup still lists the principal when all three namespace modes
reject a signature with missing flags.

`TestSecurityKeyRequirements` uses signatures from a FIDO authenticator to
check user presence and verification requirements, including those from
certificates. It compares verification and principal lookup with OpenSSH
10.7 when available. `TestCriticalOptionsApplyOnlyWhenTrustingTheCA` checks
that a directly trusted certificate can still match after a CA entry
rejects its critical options.

OpenSSH 10.7 added `sk-ecdsa-sha2-nistp384@openssh.com`. Following
[PROTOCOL.u2f](https://github.com/openssh/openssh-portable/blob/V_10_7_P1/PROTOCOL.u2f),
both ECDSA security key types use SHA-256 for the application and message
digests. The outer digest uses SHA-256 for P-256 and SHA-384 for P-384.
For WebAuthn signatures, `TestWebAuthnSignatures` checks both curves and
both signature names per curve. The verifier checks the challenge and
origin in the signed client data and includes any authenticator extensions.
`TestWebAuthnCA` checks which signature names a CA entry accepts.

`TestSecurityKeyOpenSSHInterop` signs and verifies in both directions
through OpenSSH. Set `SSH_SIGN_TEST_SECURITY_KEY=1` to run the Ed25519 and
P-256 cases on hardware. To use OpenSSH 10.7's test authenticator, set
`SSH_SIGN_TEST_SK_PROVIDER` to the absolute path of `sk-dummy.so` and
`SSH_SK_HELPER` to the matching `ssh-sk-helper`. This also tests P-384
signing, certificates and revocations, with the P-384 key as both subject
and CA.

## Keys from Go callers

The command line tool only uses keys that it has parsed or that an SSH agent
has sent. The cases in this section can only come from Go callers of the
packages.

An `*ssh.Certificate` for an `ssh-mldsa87-p384` key or a P-384 security key
panics in `Type` and `Marshal`, as `x/crypto` does not know those keys.
`sshsig.CertificateDetails` returns such a certificate, and the packages accept
it. Callers can read its type and encoding through `sshsig.AsCertificate` or
`sshsig.NewPublicKeyInfo`. `TestSignWithACertificateXCryptoCannotName` checks
signing with one, and `TestAgentOffersACertificateXCryptoCannotName` checks
looking up keys in an agent that lists one.

A Go caller can pass a key that parsing never returns. It can be a nil key or an
interface that holds a nil pointer, such as a nil `*agent.Key`. It can be an
`*ssh.Certificate` that lacks its subject or CA key, has a certificate in place
of one of them, or has a subject key of an unsupported type. It can also be a
key for which `Type` or `Marshal` in `x/crypto` panics. These are an ECDSA key
whose point is not on its curve or whose curve is not P-256, P-384 or P-521, an
RSA key without a modulus and an empty ML-DSA or hybrid key. A caller can turn a
valid key into one of them through its `CryptoPublicKey`. A caller's own key
type can also return a nil pointer there.

Functions that return an error reject a key they cannot use. The others treat it
as a key without an encoding. `PublicKeyEqual` never matches it, and
`PublicKeyString`, `NewPublicKeyInfo` and `OpenSSHFingerprint` return an empty
value. An agent that lists such a key can still offer its other keys, including
the plain key of a certificate whose CA key is invalid. `Marshal` and `Armor` in
`pkg/sshsig` panic, as they cannot return an error and need a complete
signature. `TestMalformedKeysGiveErrors` and `TestMalformedKeysHaveNoEncoding`
check these cases.

Signing, `CheckKeyType`, `AgentSigner` and `AgentSignerByFingerprint` also
refuse a certificate without a CA signature, as reading a signature made with it
would fail. `TestAgentOffersAnUnsignedCertificate` checks both agent lookups.

An `*agent.Key` names its type in `Format` and in its encoding. A caller's own
key type can also return another `Type` than its encoding names. A key where the
two differ also counts as a key without an encoding. `SignatureCreate` and
`SignatureVerify` refuse it, and `MatchSignature` finds no entry for it.
`CheckKeyType` reads only `Type`. The key types of `x/crypto` always name their
type. The check skips them, as encoding every listed key once more would slow
down lookups in long lists. `TestKeysMustNameTheirType` checks plain keys,
certificates, certificate subjects and CA keys.

An `*agent.Key` can be the key of a signature, the subject of a certificate or
its CA key, which is where `ssh.Certificate.SignCert` keeps the key of an
agent's signer. Its own `Verify` fails for `ssh-mldsa87-p384`, which `x/crypto`
does not know. The packages verify with the parsed key instead, as
`TestMLDSAAgentKeysVerify` checks.

`revokedkeys.List.Revoked` returns an error when it reaches one of these broken
or mislabelled keys in a list from a Go caller. It does the same for a DSA key
and for a certificate whose CA signature does not verify. Parsing a list refuses
the same entries. The error names the entry, as ignoring it could miss a revoked
key. `TestRevokedFailsOnAnInvalidEntry` checks this.

An entry for an RSA key under 1024 bits, or for its certificate, gives no error.
It matches that key, as an entry in a KRL does. Only parsing a text list skips
it, as `ssh-keygen` does. Matching avoids reporting a key as not revoked when
the caller listed it. `TestRevokedMatchesSmallRSAKeys` checks this, and that
such an entry does not make other lookups fail.

## Differences from ssh-keygen

Allowed signers files are parsed more strictly, as listed in
[ssh-sign-allowed-signers(5)](ssh-sign-allowed-signers.5.md#differences-from-ssh-keygen).
The aim is one-way compatibility: `ssh-sign` may skip entries that
`ssh-keygen` accepts, but should not accept an entry that `ssh-keygen`
rejects. `TestAllowedSignersMatchesOpenSSH` compares the two tools on a
fixed set of entries, including principal and namespace patterns at and
above the 1,022-byte limit. The tools must agree except on cases marked
as deliberate differences, where only `ssh-keygen` may accept. These
include uppercase option names, stray carriage returns and NUL bytes.
`TestAllowedSignersUnicodeAndControls` runs a set of Unicode and control
characters through both tools and checks that `ssh-keygen` accepts each line.
`TestCertAuthorityMatchesOpenSSH` does the same for `cert-authority` entries
and compares the principals reported without `-p` with
`ssh-keygen -Y find-principals`. OpenSSH 10.7 checks each certificate
principal against the whole pattern list. Older versions list matches in
pattern order, can repeat names and ignore exclusions. The tests check
both sets of results, including the first identity Git reports.
`TestFindPrincipalsNonASCIIControlMatchesOpenSSH` checks that both tools
print a certificate principal with a control character outside ASCII.
Invalid UTF-8 and entries outside these sets are not compared.

`TestRevokedKeysMatchOpenSSH` compares text lists and KRLs with
`ssh-keygen -Y verify -r` in the same way, for a plain signer key and for
certificates. The text cases include NUL bytes before a key and in comments.
OpenSSH 10.7 rejects these lists. Older versions stop reading each line at
the first NUL byte. The KRL cases cover keys, fingerprints, certificate
serials, serial ranges and key IDs. `TestRevokedKeyTypesMatchOpenSSH` revokes
signers and CAs of each supported key type through both kinds of list.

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

## Git

Git runs `gpg.ssh.program` as a single program without extra arguments.
`ssh-sign` therefore recognizes a leading `-Y` and handles the `ssh-keygen`
operations Git uses in [internal/cmd/keygen.go](../internal/cmd/keygen.go).
Git parses the `Good "git" signature` line, whose format follows `ssh-keygen`.
Git also looks for `usage:` in stderr and then reports an outdated
`ssh-keygen`. Error messages in this mode therefore escape that colon, even in
file names.

Git passes `user.signingkey` and `gpg.ssh.allowedSignersFile` on as `-f`. Only
`@ssh-sign` and values starting with `@ssh-sign:` refer to the configuration
directory. All other values are paths, as with `ssh-keygen`.

`TestGitSigning` signs commits and tags with each conventional and hybrid key
type and compares Git's results with those from `ssh-keygen`.
`TestGitVerificationMatchesOpenSSH` compares the status, signer and trust level
Git reports for a fixed set of allowed signers entries, revoked keys,
certificates and a tampered commit. FIDO keys are not covered. The error
messages differ from those of `ssh-keygen`, as do the exit codes.

`TestGitConfiguredSigningKeys` signs with `sign.key` and with an alias.
`TestGitConfiguredSigners` verifies commits and tags with all configured signer
files and with selected ones, and checks that configured revocations apply.
`TestGitLogUnknownSigner` checks the message Git shows when no entry matches
the signing key. `TestGitWithoutAllowedSigners` covers the errors when no
signers are configured. `TestGitLocalVerifyTime` checks that time limits apply
at the commit time in different time zones, and `TestGitUnixEpoch` covers
commits for which Git passes no time. Signed pushes are not covered.

## Landlock

On Linux, each command opens its inputs, and `sign` connects to
`SSH_AUTH_SOCK`, before calling `Restrict` in
[internal/landlock](../internal/landlock). It applies the go-landlock V10
policy in best-effort mode, which denies new filesystem access, execution, TCP
and UDP networking, and access to external pathname and abstract Unix
sockets. Existing file descriptors remain usable. The local time zone is
loaded beforehand, since timestamps may need it after filesystem access is
denied.

`ssh-sign -Y sign` creates the signature file before it enters the sandbox,
and keeps the right to remove files under that directory. Git does not remove
the file if signing fails.
On Unix, signing stops and removes the unfinished file on SIGINT, SIGHUP or
SIGTERM. If the caller ignores SIGINT or SIGHUP, that signal stays ignored.
Go installs its own SIGTERM handler at startup, so SIGTERM still stops signing
even if the caller ignored it.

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
CAs. The test skips key types that `ssh-keygen` cannot generate. For each
supported combination, both tools must verify signatures when the allowed
signers file lists the certificate directly or trusts its CA through a
`cert-authority` entry.

`ssh-sign` uses `golang.org/x/crypto/ssh` to parse `ssh-mldsa44-ed25519` public
keys and verify their signatures. `pkg/sshsig` parses certificates with that
subject key type. For certificates with conventional subject keys signed by an
`ssh-mldsa44-ed25519` CA, it tries `x/crypto` first and uses its own parser if
that fails. The local parser accepts opaque extension data, as `ssh-keygen`
does. `ssh-sign` rejects the pure ML-DSA key types that `x/crypto` supports,
matching OpenSSH.

The `ssh-mldsa87-p384` implementation uses `crypto/mldsa` and
`crypto/ecdsa` with SHA-384, following [OpenSSH 10.7](https://github.com/openssh/openssh-portable/blob/V_10_7_P1/ssh-mldsa-ecdsa.c)
and the [SSH composite signature draft](https://datatracker.ietf.org/doc/html/draft-ietf-sshm-composite-sigs-01).
Like OpenSSH, it requires the P-384 public point in uncompressed form and
rejects negative values for ECDSA `r` and `s`. Each of `r` and `s` may have
leading zero bytes, up to OpenSSH's limit of 2,049 bytes per encoding.
`TestMLDSA87P384EncodingMatchesOpenSSH` compares key and signature encodings
with `ssh-keygen -l` and `ssh-keygen -Y check-novalidate`.
