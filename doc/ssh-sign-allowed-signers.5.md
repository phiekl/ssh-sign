<!--
SPDX-FileCopyrightText: 2026 Philip Eklöf

SPDX-License-Identifier: MIT
-->

# ssh-sign-allowed-signers(5)

List trusted SSH signing keys and their restrictions.

An allowed signers file lists trusted public keys, the identities they may sign
as, and any restrictions on their use. Both `ssh-sign verify -a <file>` and
`ssh-keygen -Y verify -f <file>` read this format.

## Line format

```
principals [options] keytype keyblob [comment...]
```

- **principals**: List of identity patterns, such as an email address.
- **options**: Restrictions on the key or a declaration that it is a CA.
- **keytype**: Public key type, such as `ssh-ed25519`.
- **keyblob**: Base64-encoded public key in `authorized_keys` form.
- **comment**: Optional descriptive text, ignored.

Blank lines are ignored. So are lines that start with `#` after any leading
spaces or tabs.

Malformed entries are skipped, so later entries can still match. Run
`ssh-sign verify -v` to see the recorded errors. Read failures and lines over
the size limit stop verification. See [LIMITS](#limits).

### Example

Without any options and without a comment:
```
alice@example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIC5NiSRLYR8/cfe06a6pWHxNee5NHz7Vb++qYJS06uk
```
From here on, the keyblob will be abbreviated in the examples.

With a namespace configuration and a comment:
```
alice@example.com namespaces="git" ssh-ed25519 AAAAC3Nza... laptop
```

## Field separators

Separate fields with one or more spaces or tabs. Leading and trailing spaces
and tabs are ignored.

Other whitespace, such as a non-breaking space (U+00A0) or an em space
(U+2003), is part of the field. For example, `alice@example.com` with a
non-breaking space at the end does not match plain `alice@example.com`.

Lines must be valid UTF-8. Unicode letters, accents, numbers, punctuation,
symbols and spaces are allowed. Non-printable characters are rejected,
including C0/C1 controls, DEL, invisible formatting characters, Unicode line
and paragraph separators, and private-use or unassigned code points. This also
rejects zero-width joiners, including those used in some emoji sequences.

LF and CRLF line endings are accepted. A CR anywhere else is rejected.

## Principals

Principals are a comma-separated list of identity patterns. With `verify -p`,
the requested identity must match this list.

- **alice@example.com**: Matches that exact identity.
- **\***: Matches zero or more bytes.
- **?**: Matches exactly one byte.
- **!pattern**: Excludes matching identities, overriding any positive
  match in the list.
- **a,b**: Matches either `a` or `b`.

Matching is case-sensitive and compares bytes, so `ALICE` does not match
`alice`. Empty list elements do not match any requested identity.

```
*@example.com,!bob@example.com ssh-ed25519 AAAAC3Nza...
```

### Quoting

Double quotes are only required to include spaces within a principal.

```
"alice smith,bob jones" ssh-ed25519 AAAAC3Nza...
```

This matches either `alice smith` or `bob jones`. Do not add spaces around the
comma unless they are part of the identities.

Neither `ssh-sign` nor `ssh-keygen` supports literal commas in principal
patterns. A comma always separates patterns, even inside quotes, and cannot be
escaped. For example, `"smith, alice"` means two patterns: `smith` and
` alice`. A wildcard such as `"smith? alice"` can match an identity containing
a comma, but it is not an exact match because it also matches other
identities.

Backslashes do not escape quotes in principals. The first quote opens the
quoted text and the next quote closes it. No text may follow the closing quote
within the field. These examples are rejected:

- `"alice",bob`: text follows the closing quote
- `"alice\"bob"`: no escaping, so the field ends at the second quote
- `"alice` or `alice"`: a quote is missing


## Options

Write options in one field, separated by commas without spaces between them.
Values must be quoted, and option names must be lowercase. Spaces are allowed
inside values: `namespaces="a b"` is valid, but `namespaces="a", "b"` is not.

- **namespaces="LIST"**: Limits the signature namespaces accepted for this key.
- **valid-after="TIME"**: Applies from this time onwards, inclusive.
- **valid-before="TIME"**: Applies up to this time, inclusive.
- **touch-required**: Requires a FIDO signature to report user presence.
- **verify-required**: Requires a FIDO signature to report user verification,
  for example by a PIN or fingerprint.
- **no-touch-required**, **no-verify-required**: Leave the respective flag
  optional, which is the default.
- **cert-authority**: Trusts the key as a CA that signs user certificates.
  See [Certificate authorities](#certificate-authorities) under KEY.

This entry allows two namespaces from the start of 2026 UTC.

```
alice@example.com namespaces="git,file",valid-after="20260101Z" ssh-ed25519 AAAAC3Nza...
```

The line is skipped if an option is repeated, an option is unsupported, or
`valid-before` is at or before `valid-after`. A requirement and its `no-` form
count as a repeated option.

OpenSSH 10.7 added the four FIDO options. They apply to the signature on the
data, including when a CA certifies the signing key. They have no effect on
signatures made with other key types. Older versions of OpenSSH skip lines
that use these options.

Namespace patterns use the same syntax as principal patterns. For example,
`namespaces="file-*,!file-secret"` allows names starting with `file-`, except
`file-secret`. `namespaces=""` matches no signature namespace.

Within an option value, `\"` represents a literal quote. Other backslashes are
kept as written. The closing quote must not be escaped.

### Timestamps

`valid-after` and `valid-before` use these date and time formats. Parts in
brackets are optional:

```
YYYYMMDD[Z]
YYYYMMDDHHMM[SS][Z]
```

Times ending in `Z` are in UTC, and times without it are in the local time
zone. Using `Z` gives the same result across time zones.


## Key

The key type and base64-encoded key are separate fields, in `authorized_keys`
form. The type must match the encoded key. For example, a line with `ssh-rsa`
before an Ed25519 key is skipped.

Like `ssh-keygen`, `ssh-sign` skips entries with RSA keys smaller than 1024
bits. For a certificate, this minimum applies to both the subject key and the
CA key.

To trust a certificate, give its type and encoded data. It must be a user
certificate valid at verification time, with a valid CA signature. Its own
principals and critical options are not checked when you trust it directly.

### Certificate authorities

With the `cert-authority` option, the key is a CA, and the entry matches user
certificates the CA signed rather than the key itself:

```
*@example.com cert-authority ssh-ed25519 AAAAC3Nza...
```

The certificate must be valid at verification time and list at least one
principal. With `-p`, the requested identity must match the entry's principal
patterns and be listed in the certificate exactly. Certificate principals are
not patterns. The CA must be a plain key.

Without `-p`, `ssh-sign` lists matching principals in certificate order. It
checks each name against the entire pattern list, including exclusions.
Like OpenSSH 10.7, it skips empty names and names containing commas or ASCII
control characters. At least one name must remain for the entry to match.
These limits on listing names do not apply to a name requested with `-p`.

A CA entry rejects certificates with critical options other than
`verify-required` with no data. That option requires a FIDO signature to
report user verification even if the entry says `no-verify-required`.
Noncritical certificate extensions impose no restrictions.

Supported CA keys include `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-nistp256`,
FIDO keys such as `sk-ecdsa-sha2-nistp384@openssh.com` and the hybrid key
types `ssh-mldsa44-ed25519` and `ssh-mldsa87-p384`.
A hybrid certificate type is the subject key type followed by `-cert`, for
example `ssh-mldsa87-p384-cert`. For `cert-authority` entries, RSA CA
signatures must use `rsa-sha2-256` or `rsa-sha2-512`.


## Comment

Text after the key is ignored. Quotes, `=`, commas and backslashes have no
special meaning there. UTF-8 and character checks still apply to the whole
line, including comments.


## How an entry is selected

`verify` searches entries in file order. An entry must meet all these
conditions:

1. The entry's public key equals the signature's key or, for a
   `cert-authority` entry, signed the signature's certificate.
2. If `-p` was given, the requested identity matches the entry's principal
   patterns. For a `cert-authority` entry, it must also be listed in the
   certificate. Without `-p`, a `cert-authority` entry requires at least one
   certificate principal to match its patterns. Other entries match any
   principal without `-p`.
3. The entry's `namespaces=` restriction, if any, permits the signature's
   namespace. `-N` skips this.
4. For a FIDO signature, the flags meet any requirements in the entry and
   any that apply through a CA.
5. The verification time falls within the entry's validity window. Use `-t`
   to set this time. The default is the current time.

With `-n` or `-N`, the first matching entry is used. Without either flag, a
matching entry with a namespace restriction is required. It takes precedence
over entries without one, even if they appear earlier. See
[**ssh-sign**(1)](ssh-sign.1.md#verify) for details on namespace flags.


## Differences from ssh-keygen

In each of the following, `ssh-sign` is stricter than `ssh-keygen`. These
differences are deliberate and meant to go only one way: `ssh-sign` aims
never to accept an entry that `ssh-keygen` rejects. A case where it does is a
bug.

- **Uppercase option names**: Line skipped by `ssh-sign`, which requires
  lowercase option names. `ssh-keygen` ignores case and applies an option
  such as `NAMESPACES="git"`.
- **NUL bytes**: Line skipped by `ssh-sign`, wherever the NUL appears.
  `ssh-keygen` reads only the text before the NUL.
- **Stray carriage returns**: Line skipped by `ssh-sign` unless the carriage
  return is part of a CRLF line ending. `ssh-keygen` treats it as a
  separator in the principals field.
- **Other non-printable characters or invalid UTF-8**: Line skipped by
  `ssh-sign`. `ssh-keygen` may accept them as literal bytes.
- **Repeated flags**: `ssh-sign` skips lines with repeated options.
  `ssh-keygen` accepts repeated `cert-authority` flags and applies the last
  setting for each FIDO requirement.
- **cert-authority with a certificate key**: Line skipped by `ssh-sign`.
  `ssh-keygen` uses the certificate's plain key as the CA.

NUL bytes and stray carriage returns can change how fields are read. Other
non-printable characters can hide or distort an entry. `ssh-sign` skips these
lines while preserving ordinary Unicode identities and namespaces.


## Limits

A line may be up to 4 MiB. A longer line stops verification.

A principal or namespace pattern may be up to 1,022 bytes long, excluding
the initial `!` for negation. If any pattern is longer, the entire list
matches nothing, even when an earlier pattern matched.

A certificate may list up to 256 principals of up to 65,536 bytes each.

Errors are recorded for the first 64 skipped lines. Use `ssh-sign verify -v` to
see them, or `ssh-sign verify -vv` to also see the total number skipped.

## See also

[**ssh-sign**(1)](ssh-sign.1.md) and **ssh-keygen**(1).
