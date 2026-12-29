<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# ssh-sign(1)

Sign and verify data using SSH keys.

```
ssh-sign -h
ssh-sign sign [options]
ssh-sign verify -f data [options]
ssh-sign check -f data (-k key | -K) [options]
ssh-sign inspect [options]
ssh-sign version [options]
ssh-sign -Y operation [options] [file]
```

**ssh-sign** creates, verifies and inspects SSHSIG signatures, the format used
by **ssh-keygen -Y sign** and **ssh-keygen -Y verify**. Signatures include the
signer's public key and a namespace that identifies the purpose of the signed
data. **verify** uses an allowed signers file to decide which keys to trust.
**check** can instead take a trusted key directly.

**ssh-sign** supports the OpenSSH hybrid key types **ssh-mldsa44-ed25519** and
**ssh-mldsa87-p384** as plain keys, certificate subject keys and CA keys.

## Common options

Command options follow the command name.

- **-h**, **--help**: Show help and exit. Before the command name, list the
  commands. After the command name, list its options.
- **-j**, **--json**: Write the command's output as JSON. See [OUTPUT](#output).
- **-v**, **--verbose**: Write debug output to stderr. Repeat for more detail,
  up to **-vvv**. See [DEBUG OUTPUT](#debug-output).

## Commands

### sign

Sign data through the SSH agent at **SSH_AUTH_SOCK** and write an armored
signature to stdout. The key reference identifies a key listed by
**ssh-add -L**. It may be the base64 key blob alone, an OpenSSH public key
line, the SHA256 fingerprint printed by **ssh-add -l**, or a configuration
alias. A certificate has the same fingerprint as its key, and a fingerprint
that matches more than one agent key is refused. To read a public key from a
file, pass its contents with **-k "$(cat key.pub)"**. **ssh-sign** never reads
private key files, so the key must be available through the agent.

Connecting to the agent and listing its keys each have a 30-second timeout.
The signing request can wait indefinitely for hardware interaction such as a
touch or PIN. A signing certificate must be a currently valid user certificate
with a valid CA signature.

- **-f**, **--data-file** *file*: Read the data from *file*. Default is stdin.
- **-k**, **--sign-key** *key*: Select the agent key. Defaults to **sign.key**
  in the configuration, if set. A key is required.
- **-n**, **--namespace** *name*: Set the signature namespace. Default is
  **file**.

### verify

Verify the data and authorize the signer against
[**ssh-sign-allowed-signers**(5)](ssh-sign-allowed-signers.5.md). With **-n**,
the signature must match the expected namespace and satisfy any
**namespaces=** restriction in the entry. Without **-n** or **-N**, a matching
entry with a **namespaces=** restriction is required. Restricted entries take
precedence over unrestricted entries in this mode. **-N** skips both
namespace checks. Key, principal, time and FIDO checks still apply.

- **-a**, **--allowed-signers-file** *file* | **@***name*: Read allowed signers
  from a path or a configured file. **@work** selects **signers/work.conf**.
  Use **./@work** for a literal path starting with **@**. Repeat **-a** to
  read only the selected files in argument order, up to 64 MiB in total.
  Omitting **-a** selects all configured signer files. See [FILES](#files).
- **-r**, **--revoked-keys-file** *file*: Apply an additional text list or
  OpenSSH KRL in format version 1. Repeat **-r** to add files by path in
  argument order, up to 64 MiB in total. The configured revocation lists
  described under [FILES](#files) always apply first.
- **-n**, **--namespace** *name*: Require this namespace. Incompatible with
  **-N**.
- **-N**, **--no-namespace**: Skip namespace checks.
- **-p**, **--principal** *identity*: Require an allowed signers entry that
  matches this identity, typically an email address. With **-p** omitted,
  the signer must still match an entry, and the entry's principal patterns
  are reported. For a **cert-authority** entry, the matching certificate
  principals are reported instead.

The **-f**, **-s** and **-t** options are described under
[VERIFICATION INPUTS](#verification-inputs).

### check

Verify the data using the key in the signature. Require a specific key with
**-k**, or explicitly accept any key with **-K**. Use **-K** to check
integrity when the signer's identity is irrelevant. Revocation lists are not
consulted.

- **-k**, **--auth-key** *key*: Require the given public key. The same key
  reference forms as **sign -k** are accepted, except fingerprints. Use exactly one of **-k** and
  **-K**.
- **-K**, **--no-auth-key**: Accept any key. A certificate is still checked
  for a valid CA signature, as described under
  [VERIFICATION INPUTS](#verification-inputs).
- **-n**, **--namespace** *name*: Require this namespace. Default is **file**.
  Incompatible with **-N**.
- **-N**, **--no-namespace**: Accept any namespace.

The **-f**, **-s** and **-t** options are described under
[VERIFICATION INPUTS](#verification-inputs).

### inspect

Show the signature metadata, including the public key, its SHA-256 fingerprint,
the namespace, the hash algorithm and the signature blob. This command reads
the metadata without verifying the signature.

- **-s**, **--signature-file** *file*: Read the signature from *file*.
  Default is stdin.

For a FIDO security key, the text fields **publickey_application**,
**securitykey_flags** and **securitykey_counter** show the key's application,
the raw flag byte with decoded names, and the counter. In JSON the application
is **public_key.application**, and **signature.security_key** contains
**flags**, **user_presence**, **user_verification**, **backup_eligible**,
**backed_up** and **counter**. A valid signature authenticates the flags and
counter as reported by the signer. It does not establish that genuine hardware
produced the signature or that a person touched the key. A key created with
**no-touch-required** may report **0x00 (none)**.

### version

Show the version. Builds made with **make** use the version from
**git describe** by default. Other builds use the module version recorded by
Go, or **unknown** when it is unavailable.

## Git

Git signs and verifies commits and tags with **ssh-sign** when
**gpg.ssh.program** names it.

```sh
git config --global gpg.format ssh
git config --global gpg.ssh.program ssh-sign
git config --global user.signingkey @ssh-sign
git config --global gpg.ssh.allowedSignersFile @ssh-sign
```

For **user.signingkey**, **@ssh-sign** uses **sign.key** from the configuration
file. **@ssh-sign:work** selects the **work** alias directly. A public key
file path or a public key line prefixed with **key::** also works. The key
must be available through the agent. A private key file is refused.

For signed pushes, Git runs **ssh-keygen -lf** directly to get the key
fingerprint, regardless of **gpg.ssh.program**. It treats **@ssh-sign** and
**@ssh-sign:work** as file names. Use a public key path or a **key::** line
for **user.signingkey** when signing pushes with **git push --signed** or
**push.gpgSign**. To override the key for one push, run

```sh
git -c user.signingkey="$HOME/.ssh/id_ed25519.pub" push --signed
```

Git requires **gpg.ssh.allowedSignersFile** for verification. **@ssh-sign**
uses all configured signer files. **@ssh-sign:work,releases** selects only
**signers/work.conf** and **signers/releases.conf**, in that order. Separate
names with commas and no spaces. A path selects a single allowed signers file.

Both settings honor **SSH_SIGN_CONFIG_DIR**. The configured revocation lists
apply in addition to **gpg.ssh.revocationFile**.
Allowed signers entries and certificates are checked at the time of the commit
or tag. If Git omits the verification time, as it can for the Unix epoch,
**ssh-sign** uses the current time.

Git runs **ssh-sign -Y** with the options of **ssh-keygen -Y**. The following
forms are supported for this purpose. Other programs and scripts should use
the commands above.

```
ssh-sign -Y sign -n namespace -f key_file [-U] file
ssh-sign -Y find-principals -f allowed_signers -s signature
         [-O verify-time=time]
ssh-sign -Y verify -n namespace -f allowed_signers -I principal -s signature
         [-r revoked_keys] [-O verify-time=time]
ssh-sign -Y check-novalidate -n namespace -s signature [-O verify-time=time]
```

- **sign**: Sign *file* and write the signature to a new file with **.sig**
  appended to the name. An existing file is not replaced. **-U** has no effect
  because the agent is always used.
- **find-principals**: List the principals of the first entry that accepts the
  signer.
- **verify**: Verify the data on stdin for a principal.
- **check-novalidate**: Verify the data on stdin without authenticating the
  signer.

## Verification inputs

**verify** and **check** accept these options.

- **-f**, **--verify-file** *file*: Read the signed data from *file*. Required.
- **-s**, **--signature-file** *file*: Read the signature from *file*.
  Defaults to stdin when redirected or piped. When stdin is a terminal, the
  default is the data filename with **.sig** appended.
- **-t**, **--timestamp** *time*: Use this time for validity checks. Default
  is the current time. For **verify**, it applies to allowed signers entries
  and certificates. For **check**, it applies only to certificate validity
  when key authentication is enabled.

**-t** accepts RFC3339 with optional fractional seconds, RFC1123 with a
numeric offset, **UTC** or **GMT**, and local-time values in the forms
**YYYY-MM-DD** and **YYYY-MM-DD HH:MM:SS**. For results that do not depend on
the local time zone, give **-t** an explicit offset and end allowed signers
timestamps with **Z**.

**inspect**, **verify** and **check** accept whitespace after the signature's
END line and reject any other trailing text, unlike **ssh-keygen**, which
ignores it. A signature read from stdin may also be preceded by up to 1024
bytes of blank lines, as left by pasting into a terminal. A signature file
must start with the header.

**verify** and **check -k** accept a certificate only if it is a user
certificate with a valid CA signature, valid at the chosen time. **check -K**
verifies only the CA signature and accepts any certificate type and validity
period. Authentication compares the full certificate against the expected key
or allowed signers entry, or, for a **cert-authority** entry, the CA key.
Embedded principals are checked only for **cert-authority** entries.

## Files

### ~/.ssh/sign/config

Optional configuration file. Use **SSH_SIGN_CONFIG_DIR** to change the
directory. The file uses case-sensitive section and option names, unquoted
values, and full-line comments starting with **#**. Empty lines are ignored.

- **sign.key**: Default public key, fingerprint or alias for **sign**.
- **alias.***name*: Public key referenced by **sign.key**, **--sign-key** or
  **--auth-key**. Alias names may contain ASCII letters, digits and
  **. _ % + - @**.

For example, this configuration selects the **work** key by default.

```ini
[sign]
key = work

[alias]
work = ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIC5NiSRLYR8/cfe06a6pWHxNee5NHz7Vb++qYJS06uk
```

### ~/.ssh/sign/signers/

Default source of allowed signers for **verify** when **-a** is omitted.
Non-hidden regular **\*.conf** files are read in lexical order, with a
combined limit of 64 MiB. The format is described in
[**ssh-sign-allowed-signers**(5)](ssh-sign-allowed-signers.5.md).

Select individual files by name with **verify -a @work -a @releases** or
Git's **@ssh-sign:work,releases**. Omit the **.conf** suffix. Names may use
the same characters as aliases and must not begin with a dot. Each selected
file must exist and pass the same permission checks as the default files.

### ~/.ssh/sign/revoked/

Revocation lists for **verify**, read even when **-a** or **-r** is given.
Non-hidden regular **\*.conf** text lists and **\*.krl** OpenSSH KRLs in
format version 1 are read in lexical order, with a combined limit of 64 MiB.
Files given with **-r** are checked after them.

A text list has one public key per line, in the form *type base64*
[*comment*], as read by **ssh-keygen -Y verify -r**. Blank lines and lines
starting with **#** are ignored. A listed key revokes itself and its
certificates, and a listed CA key revokes the certificates it signed.

Create a KRL with **ssh-keygen -k** to revoke keys, fingerprints, or
individual certificates by serial number or key ID. See KEY REVOCATION LISTS
in **ssh-keygen**(1) for the syntax.

Verification fails if a list cannot be read or parsed. Parse errors include
invalid keys, unsupported key types such as **ssh-dss** (DSA), certificates
with invalid CA signatures or RSA CA keys smaller than 1024 bits, and KRLs
with unsupported critical extensions or signature sections. Like OpenSSH 10.7,
**ssh-sign** rejects a text list that contains a NUL byte anywhere, including
in a comment.

Like **ssh-keygen**, **ssh-sign** skips a text list line with an RSA key
smaller than 1024 bits, or a certificate of one, instead of failing. The
line's key type must still be one **ssh-keygen** recognizes. The key size is
checked before the rest of the line, including the certificate's CA key.

On Unix, the config directory, the config file, the signers and revoked
directories and their selected files must be owned by the current user or
root. Group and other write permissions are rejected.

## Environment

- **SSH_AUTH_SOCK**: Path to the SSH agent socket used by **sign**.
- **SSH_SIGN_CONFIG_DIR**: Directory containing **config**, **signers/** and
  **revoked/**.
  Defaults to **~/.ssh/sign** when unset or empty. If **HOME** is unset,
  the home directory is looked up from the user account. Binaries built with
  **make** only read **/etc/passwd** for this on Unix systems. Both **verify**
  and Git verification fail if they cannot determine where to look for
  revocation lists, even when given explicit signer and revocation files.
- **NO_COLOR**: Disable colored output when set to a nonempty value.
- **TZ**: Local time zone for timestamps without an offset, including Git's
  local verification time. Use a named zone such as **America/New_York** or
  a fixed POSIX offset such as **EST5**. If Go cannot load the zone and
  the value is not a fixed offset, **ssh-sign** rejects local timestamps.

## Output

**verify** and **check** report the following fields.

- **authentication**: Whether the signer met the key or principal policy.
  Can be **valid**, **invalid** or **disabled**. **check -K** disables key
  authentication. A successful **verify** without **-p** reports
  **disabled** because no principal was requested.
- **designation**: Whether the signature met the namespace requirement.
  Can be **valid**, **invalid** or **disabled**. **-N** disables this check.
- **verification**: Whether the signature matches the data. Can be
  **valid** or **invalid**.
- **principal**: With **verify**, the identity requested by **-p**. Without
  **-p**, the pattern list from the matching entry or, for a
  **cert-authority** entry, the matching certificate principals separated by
  commas.
- **principals**: With **verify** in JSON, the matching certificate
  principals as a list when a **cert-authority** entry matched without
  **-p**. Both fields list names in certificate order and omit empty names
  and those containing commas or ASCII control characters.
- **namespace**: With **verify**, the namespace in the signature. Use
  **inspect** to see the namespace when using **check**.
- **entry**: With **verify**, the matched allowed signers entry, shown as
  *file:line* in text and as an object with **file** and **line** in JSON.

Plain-text results go to stdout on success and errors go to stderr on failure.
On terminals, **valid** is green, **disabled** is yellow and errors are red.

In JSON mode, command data is written to stdout under **result**, and runtime
errors appear as an array of strings under **error**. Verification may
include both **result** and **error** when some checks complete and others
fail. **sign** puts its armored signature in **result.armored_signature**.
JSON output has no colors.

## Debug output

Debug output goes to stderr in both text and JSON modes.

- **-v**: Report the operation, agent connection, sandbox status, skipped
  allowed signers lines and the outcome of each check.
- **-vv**: Include input paths, the allowed signers counts and the agent key
  listing summary.
- **-vvv**: Include each allowed signers entry with its constraints and each
  key offered by the agent.

## Sandboxing

On Linux, **ssh-sign** uses Landlock once it has opened its inputs and, for
**sign**, connected to the agent. From then on it cannot open files, run
programs, use the network or connect to other Unix sockets. Files already
open remain usable.

**-Y sign** creates the signature file before entering the sandbox. It may still
remove files in that file's directory and its subdirectories, which lets it
clean up when signing fails.

The sandbox is best effort. Older kernels enforce fewer restrictions, and
without Landlock support the command runs unrestricted. Use **-v** to see the
effective Landlock ABI, or that Landlock is unavailable.

## Exit status

- **0**: The command succeeded or displayed help.
- **1**: A runtime error occurred, including failed verification.
- **2**: A usage error occurred. Diagnostics go to stderr even with **-j**.

## Examples

Sign a file with a key already available in the agent and inspect the result.

```sh
ssh-sign sign -k "$(cat key.pub)" -f data > data.sig
ssh-sign inspect -s data.sig
```

Verify the signature for a known principal and namespace, using a trusted
copy of the public key.

```sh
printf 'alice@example.com %s\n' "$(cat key.pub)" > allowed_signers
ssh-sign verify -a allowed_signers -p alice@example.com -n file \
    -f data -s data.sig
```

Check against a trusted public key directly and return JSON.

```sh
ssh-sign check -j -k "$(cat key.pub)" -f data -s data.sig
```

```json
{
  "result": {
    "authentication": "valid",
    "designation": "valid",
    "verification": "valid"
  }
}
```

Check entry and certificate validity at an explicit UTC time. The timestamp
sets the policy evaluation time and does not establish when the data was
signed.

```sh
ssh-sign verify -a allowed_signers -p alice@example.com -n file \
    -t 2026-01-15T12:00:00Z -f data < data.sig
```

## See also

[**ssh-sign-allowed-signers**(5)](ssh-sign-allowed-signers.5.md),
**ssh-add**(1), **ssh-agent**(1) and **ssh-keygen**(1).
