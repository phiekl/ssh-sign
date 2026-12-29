<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# ssh-sign

`ssh-sign` signs and verifies data using SSH keys and the SSHSIG format used by
`ssh-keygen -Y sign` and `ssh-keygen -Y verify`.

Compared to `ssh-keygen`, which has *a lot* of features, most of which are not
related to SSHSIG itself, `ssh-sign` is dedicated to SSHSIG. Its main goal is
to provide a simpler user interface, more informative output/error messages,
including optional JSON output for scripting purposes.

## Features

### Signing with an SSH agent

`sign` reads data to sign from a file or stdin and writes an armored SSHSIG
signature to stdout. The public key line or blob you pass to `-k` identifies a
key in the agent at `$SSH_AUTH_SOCK`. Any agent that implements the OpenSSH
agent protocol works, including those backed by hardware tokens. `ssh-sign`
never reads private key files.

### Verification by identity or public key

Each signature carries a namespace that describes what the signed data is for,
set with `sign -n` (the default is `file`). Verification can require a
particular namespace, so that a signature made for one purpose is not accepted
for another.

An allowed signers file tells `verify` which keys to trust and which principals
they can sign for. Principals are usually email addresses. An entry can also
trust a certificate authority to vouch for user certificates, and limit a key
to certain namespaces or a time window. For FIDO keys, `touch-required` and
`verify-required` can require user presence and user verification.

Pass `-n` to require a specific namespace. Any `namespaces=` restriction in
the matching entry still applies. Use `-N` to skip namespace checks entirely.

`check` verifies a signature without an allowed signers file. Use `-k` to
require a particular signing key or `-K` to verify with whichever key is
embedded in the signature.

### OpenSSH compatibility

You can sign with `ssh-sign` and verify with `ssh-keygen`, or the other way
around. Alongside conventional key types such as `ssh-ed25519`, `ssh-rsa` and
`ecdsa-sha2-nistp256`, `ssh-sign` supports the hybrid post-quantum key types
`ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`. Both can be used as certificate
subject keys and as CA keys.

OpenSSH 10.6 added support for `ssh-mldsa44-ed25519`. OpenSSH 10.7 added
support for `ssh-mldsa87-p384`.

For FIDO security keys, `ssh-sign` supports Ed25519 and ECDSA on P-256
and P-384. OpenSSH 10.7 added the P-384 type, `ecdsa384-sk`. Both ECDSA
key types also support verification of WebAuthn signatures.

### Signing Git commits and tags

Git can use `ssh-sign` to sign and verify commits and tags. To use your
configured `sign.key` and all files in `signers/`, set both options to
`@ssh-sign`. The signing key must be in your SSH agent.

```sh
git config --global gpg.format ssh
git config --global gpg.ssh.program ssh-sign
git config --global user.signingkey @ssh-sign
git config --global gpg.ssh.allowedSignersFile @ssh-sign
```

For a particular repository, you can select a key alias and limit verification
to specific signer files. These settings use the `work` alias for signing and
read only `signers/work.conf` and `signers/releases.conf` for verification.

```sh
git config user.signingkey @ssh-sign:work
git config gpg.ssh.allowedSignersFile @ssh-sign:work,releases
```

Git's usual public key and allowed signers file paths also work. Configured
revocations apply in all cases.

For signed pushes, Git runs `ssh-keygen -lf` directly to get the key
fingerprint. It treats `@ssh-sign` and `@ssh-sign:work` as file names. You can
override `user.signingkey` for one push with the path to your public key.

```sh
git -c user.signingkey="$HOME/.ssh/id_ed25519.pub" push --signed
```

### Signature inspection and JSON output

`inspect` shows the public key fingerprint, namespace, hash algorithm and
signature format. For FIDO signatures, it also shows the key's application, the
raw and decoded flags, and the signer's counter. It reads these fields without
verifying the signature.

Use `-j` for JSON output. For example, a signature can verify against the data
while failing a key or namespace check. The JSON response can show which checks
passed alongside the errors.

### Configuration and default signers

Set a default signing key with `sign.key` in `~/.ssh/sign/config`. You can also
give public keys aliases in that file and use those names with `sign -k` or
`check -k`.

By default, all non-hidden `*.conf` files in `~/.ssh/sign/signers/` are loaded
in lexical order, as if they were concatenated into a single allowed signers
file. Repeat `-a` to select files in order. You can mix references to
configured files and ordinary paths, as in `-a @work -a ./extra_signers`.

`verify` rejects signers whose key or CA is listed in a revocation list in
`~/.ssh/sign/revoked/`, either a text list or an OpenSSH KRL. Repeat `-r`
to add more lists by path.

Set `SSH_SIGN_CONFIG_DIR` to use a different configuration directory for both
the CLI and Git. If `HOME` is unset, the home directory is looked up from your
user account. Verification fails if that lookup fails too, as it cannot check
for configured revocations.

### Landlock sandbox

On Linux, once its inputs are open, `ssh-sign` uses Landlock to deny itself
further file access, program execution and networking. How much is enforced
depends on the kernel. Run with `-v` to see the effective Landlock ABI.

## Examples

Sign `data` with a key already available in your SSH agent. Use
`ssh-add -L` to list the available public keys.

```sh
ssh-sign sign -k "$(cat key.pub)" -f data > data.sig
```

You can also select the key by the SHA256 fingerprint that `ssh-add -l`
prints.

```sh
ssh-sign sign -k SHA256:jbGv5AeriaVu/vlhEgyDw78A6WtqPFSC1cWK530zf9s -f data > data.sig
```

Inspect the signature or check it against a trusted copy of the public key.

```sh
ssh-sign inspect -s data.sig
ssh-sign check -k "$(cat key.pub)" -f data -s data.sig
```

Associate the trusted key with a principal and verify a signature for that
principal in the default signing namespace, `file`.

```sh
printf 'alice@example.com %s\n' "$(cat key.pub)" > allowed_signers
ssh-sign verify -a allowed_signers -p alice@example.com -n file -f data -s data.sig
```

Run `ssh-sign --help` to list commands or `ssh-sign verify --help` for a
command's options. [ssh-sign(1)](doc/ssh-sign.1.md) covers configuration and
all command options.
[ssh-sign-allowed-signers(5)](doc/ssh-sign-allowed-signers.5.md) covers the
trusted signer file format and how entries are matched.

See [more examples](doc/examples.md) for JSON output, verification failures,
time restrictions, certificate authorities, revocation, configuration and
OpenSSH interoperability.

## Building and testing

Building requires Go 1.27. On x86-64, the default target is x86-64-v3. Use
`make build GOAMD64=v1` for older CPUs.

```sh
make build      # build/ssh-sign
make test       # unit and end-to-end tests
make vet        # go vet
make fuzz       # fuzz targets, FUZZTIME=10s by default
make man        # man pages in build/man/
```

`make man` requires [go-md2man](https://github.com/cpuguy83/go-md2man). Read
the generated pages with `man -l build/man/ssh-sign.1` and `man -l
build/man/ssh-sign-allowed-signers.5`. The footer date defaults to the last
commit date of each Markdown source. To override it, run `make -B man
MAN_DATE=YYYY-MM-DD`.

See the [implementation notes](doc/implementation.md) for protocol references
and interoperability tests.
