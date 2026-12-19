// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package cmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/helper"
	"pxy.se/go/ssh-sign/pkg/allowedsigners"
	"pxy.se/go/ssh-sign/pkg/cli"
	"pxy.se/go/ssh-sign/pkg/flow"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

// keygenOptions are ssh-keygen's options by letter.
type keygenOptions map[byte]string

// keygenOperations are the ssh-keygen -Y operations that Git runs.
var keygenOperations = map[string]struct {
	required, optional string
	run                func(opts keygenOptions, operands []string) (string, []error)
}{
	"sign":             {"nf", "U", keygenSign},
	"verify":           {"nfIs", "Or", keygenVerify},
	"check-novalidate": {"ns", "O", keygenCheck},
	"find-principals":  {"fs", "O", keygenFindPrincipals},
}

// Keygen runs an ssh-keygen -Y operation as Git does and returns its output,
// which may accompany errors.
func Keygen(argv []string) (string, []error) {
	if len(argv) == 0 {
		return "", []error{cli.MarkUsage(errors.New("missing operation"))}
	}
	op, ok := keygenOperations[argv[0]]
	if !ok {
		return "", []error{cli.MarkUsage(fmt.Errorf("unsupported operation %q", argv[0]))}
	}
	opts, operands, err := parseKeygenOptions(argv[1:], op.required, op.optional)
	if err == nil && argv[0] != "sign" && len(operands) > 0 {
		err = fmt.Errorf("unexpected argument %q", operands[0])
	}
	if err != nil {
		return "", []error{cli.MarkUsage(fmt.Errorf("%s: %w", argv[0], err))}
	}
	out, errs := op.run(opts, operands)
	for i, err := range errs {
		// Git shows runtime errors in its log, where the operation name
		// only adds noise.
		if cli.IsUsageError(err) {
			errs[i] = fmt.Errorf("%s: %w", argv[0], err)
		}
	}
	return out, errs
}

// parseKeygenOptions parses argv like getopt. Every option but -U has a value,
// either attached or in the next argument.
func parseKeygenOptions(argv []string, required, optional string) (keygenOptions, []string, error) {
	opts := keygenOptions{}
	for len(argv) > 0 {
		arg := argv[0]
		// Git can pass an empty argument instead of -Overify-time for
		// the Unix epoch. Keep parsing, as -r may follow it.
		if arg == "" && strings.Contains(optional, "O") {
			argv = argv[1:]
			continue
		}
		if len(arg) < 2 || arg[0] != '-' {
			break
		}
		argv = argv[1:]
		if arg == "--" {
			break
		}
		letter, value := arg[1], arg[2:]
		if !strings.Contains(required+optional, string(rune(letter))) || letter == 'U' && value != "" {
			return nil, nil, fmt.Errorf("unsupported option %s", cli.EscapeControl(arg))
		}
		if _, ok := opts[letter]; ok {
			return nil, nil, fmt.Errorf("option -%c given more than once", letter)
		}
		if letter != 'U' {
			if value == "" && len(argv) > 0 {
				value, argv = argv[0], argv[1:]
			}
			if value == "" {
				return nil, nil, fmt.Errorf("option -%c requires a value", letter)
			}
		}
		opts[letter] = value
	}
	for i := range len(required) {
		if _, ok := opts[required[i]]; !ok {
			return nil, nil, fmt.Errorf("missing option -%c", required[i])
		}
	}
	return opts, argv, nil
}

// verifyTime parses -O verify-time, and is zero without one.
func (o keygenOptions) verifyTime() (time.Time, error) {
	option, ok := o['O']
	if !ok {
		return time.Time{}, nil
	}
	value, ok := strings.CutPrefix(option, "verify-time=")
	if !ok {
		return time.Time{}, cli.MarkUsage(fmt.Errorf("unsupported option -O %q", option))
	}
	t, err := allowedsigners.ParseKeygenTimestamp(value)
	if err != nil {
		return time.Time{}, cli.MarkUsage(fmt.Errorf("invalid verify-time: %w", err))
	}
	return t, nil
}

// Git passes the configured signing key and allowed signers as -f. Only
// these two forms opt in to ssh-sign configuration. Other values are paths.
const gitConfigRef = "@ssh-sign"

func gitSigningKey(ref string) (ssh.PublicKey, string, error) {
	alias, named := strings.CutPrefix(ref, gitConfigRef+":")
	if ref != gitConfigRef && !named {
		pk, err := readPublicKeyFile(ref)
		return pk, "", err
	}
	cfg, err := loadConfig(nil)
	if err != nil {
		return nil, "", err
	}
	if named {
		line, ok := cfg.Aliases[alias]
		if !ok {
			return nil, "", fmt.Errorf("unknown signing key alias %q", alias)
		}
		pk, err := sshsig.ParsePublicKeyLine(line)
		return pk, "", err
	}
	if cfg.SignKey == "" {
		return nil, "", errors.New("missing sign.key in ssh-sign configuration")
	}
	pk, fingerprint, _, err := resolveSignKey(cfg, cfg.SignKey)
	if err != nil {
		return nil, "", fmt.Errorf("invalid sign.key in config file %q: %w", cfg.Path, err)
	}
	return pk, fingerprint, nil
}

// gitSigners uses the same files for principal lookup and verification.
func gitSigners(ref string) ([]flow.NamedBytes, error) {
	if ref == gitConfigRef {
		return readDefaultSigners(nil, "")
	}
	if list, ok := strings.CutPrefix(ref, gitConfigRef+":"); ok {
		refs := strings.Split(list, ",")
		for i := range refs {
			refs[i] = "@" + refs[i]
		}
		return readSigners(nil, refs)
	}
	return readFiles(nil, signersKind, []string{ref}, maxPolicyFilesSize, explicitFiles)
}

// keygenSign writes the signature of a file to <file>.sig.
func keygenSign(opts keygenOptions, operands []string) (string, []error) {
	if len(operands) != 1 || operands[0] == "-" {
		return "", []error{cli.MarkUsage(errors.New("expected one file to sign"))}
	}
	pk, fingerprint, err := gitSigningKey(opts['f'])
	if err != nil {
		return "", []error{err}
	}
	data, err := os.Open(operands[0])
	if err != nil {
		return "", []error{fmt.Errorf("failed to open data file %q: %w",
			operands[0], helper.UnwrapPathError(err))}
	}
	defer func() { _ = data.Close() }()

	// Create the file now, because the sandbox prevents it later.
	// Do not clean the path, as removing ".." after a symlink would name
	// another directory.
	path := operands[0] + ".sig"
	dir, _ := filepath.Split(path)
	if dir == "" {
		dir = "."
	}
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o666)
	if err != nil {
		return "", []error{fmt.Errorf("failed to create signature file %q: %w",
			path, helper.UnwrapPathError(err))}
	}
	stop := removeOnInterrupt(path)
	defer stop()

	res, err := signWithAgent(&flow.SignOpts{
		DataFile: data, Namespace: opts['n'],
	}, pk, fingerprint, dir)
	if err == nil {
		if _, err = io.WriteString(out, res.String()+"\n"); err != nil {
			err = fmt.Errorf("failed writing signature file %q: %w", path, helper.UnwrapPathError(err))
		}
	}
	if closeErr := out.Close(); err == nil && closeErr != nil {
		err = fmt.Errorf("failed closing signature file %q: %w", path, helper.UnwrapPathError(closeErr))
	}
	if err != nil {
		// Git does not remove the file when signing fails.
		_ = os.Remove(path)
		return "", []error{err}
	}
	return "", nil
}

// removeOnInterrupt removes path and exits when the process is interrupted,
// for example while the agent waits for a touch. The returned function ends
// this, and waits for a removal that has already started.
func removeOnInterrupt(path string) (stop func()) {
	interrupted := make(chan os.Signal, 1)
	// Go installs a SIGTERM handler at startup even if the caller ignored
	// it. Preserve the inherited ignore state for SIGINT and SIGHUP.
	signal.Notify(interrupted, syscall.SIGTERM)
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGHUP} {
		if !signal.Ignored(sig) {
			signal.Notify(interrupted, sig)
		}
	}
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-interrupted:
			_ = os.Remove(path)
			os.Exit(1)
		case <-done:
		}
	}()
	return func() {
		signal.Stop(interrupted)
		close(done)
		<-finished
	}
}

// maxPublicKeyFileSize fits any certificate an agent message can hold.
const maxPublicKeyFileSize = 256 << 10

// readPublicKeyFile returns the first key in a file. It does not read past the
// header of a private key file.
func readPublicKeyFile(path string) (ssh.PublicKey, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open public key file %q: %w", path, helper.UnwrapPathError(err))
	}
	defer func() { _ = f.Close() }()

	const privateKeyHeader = "-----BEGIN"
	data := make([]byte, len(privateKeyHeader))
	n, err := io.ReadFull(f, data)
	data = data[:n]
	if string(data) == privateKeyHeader {
		return nil, fmt.Errorf("%q contains a private key, use its public key file instead", path)
	}
	if err == nil {
		var rest []byte
		rest, err = io.ReadAll(io.LimitReader(f, maxPublicKeyFileSize+1))
		data = append(data, rest...)
	}
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, fmt.Errorf("failed reading public key file %q: %w", path, helper.UnwrapPathError(err))
	}
	if len(data) > maxPublicKeyFileSize {
		return nil, fmt.Errorf("public key file %q exceeds %d bytes", path, maxPublicKeyFileSize)
	}
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		pk, err := sshsig.ParsePublicKeyLine(line)
		if err != nil {
			return nil, fmt.Errorf("invalid public key file %q: %w", path, err)
		}
		return pk, nil
	}
	return nil, fmt.Errorf("public key file %q contains no key", path)
}

// verifyFailed is what ssh-keygen prints on stdout.
const verifyFailed = "Could not verify signature.\n"

// keygenVerify verifies the data on stdin for a principal.
func keygenVerify(opts keygenOptions, _ []string) (string, []error) {
	commandOpts := flow.VerifyOpts{
		Namespace: opts['n'], Principal: opts['I'], VerifyFile: os.Stdin,
	}
	var err error
	if commandOpts.Timestamp, err = opts.verifyTime(); err != nil {
		return "", []error{err}
	}
	if commandOpts.AllowedSignersFiles, err = gitSigners(opts['f']); err != nil {
		return verifyFailed, []error{err}
	}
	var revoked []string
	if path, ok := opts['r']; ok {
		revoked = []string{path}
	}
	if commandOpts.RevokedKeysFiles, err = readRevocations(nil, revoked); err != nil {
		return verifyFailed, []error{err}
	}
	signature, err := readSignatureFile(opts['s'])
	if err != nil {
		return verifyFailed, []error{err}
	}
	commandOpts.SignatureFile = signature

	if err := restrict(nil); err != nil {
		return verifyFailed, []error{err}
	}
	res, errs := flow.Verify(&commandOpts)
	if len(errs) > 0 {
		return verifyFailed, errs
	}
	return fmt.Sprintf("Good \"%s\" signature for %s with %s key %s\n",
		cli.EscapeControl(opts['n']), cli.EscapeControl(opts['I']),
		sshsig.OpenSSHKeyName(res.PublicKey), sshsig.OpenSSHFingerprint(res.PublicKey),
	), nil
}

// keygenCheck verifies the data on stdin without authenticating the signer.
func keygenCheck(opts keygenOptions, _ []string) (string, []error) {
	// The time is unused, because no certificate validity is checked.
	if _, err := opts.verifyTime(); err != nil {
		return "", []error{err}
	}
	signature, err := readSignatureFile(opts['s'])
	if err != nil {
		return verifyFailed, []error{err}
	}
	if err := restrict(nil); err != nil {
		return verifyFailed, []error{err}
	}
	_, pk, errs := flow.CheckWithKey(&flow.CheckOpts{
		Namespace: opts['n'], NoAuthKey: true, SignatureFile: signature, VerifyFile: os.Stdin,
	})
	if len(errs) > 0 {
		return verifyFailed, errs
	}
	return fmt.Sprintf("Good \"%s\" signature with %s key %s\n",
		cli.EscapeControl(opts['n']),
		sshsig.OpenSSHKeyName(pk), sshsig.OpenSSHFingerprint(pk),
	), nil
}

// keygenFindPrincipals lists the principals that may have made a signature.
func keygenFindPrincipals(opts keygenOptions, _ []string) (string, []error) {
	var commandOpts flow.FindPrincipalsOpts
	var err error
	if commandOpts.Timestamp, err = opts.verifyTime(); err != nil {
		return "", []error{err}
	}
	if commandOpts.AllowedSignersFiles, err = gitSigners(opts['f']); err != nil {
		return "", []error{err}
	}
	signature, err := readSignatureFile(opts['s'])
	if err != nil {
		return "", []error{err}
	}
	commandOpts.SignatureFile = signature
	if err := restrict(nil); err != nil {
		return "", []error{err}
	}
	principals, err := flow.FindPrincipals(&commandOpts)
	if err != nil {
		return "", []error{err}
	}
	return strings.Join(principals, "\n") + "\n", nil
}

// readSignatureFile reads one byte over the limit, which parsing then refuses.
func readSignatureFile(path string) (io.Reader, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open signature file %q: %w", path, helper.UnwrapPathError(err))
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, sshsig.MaxSignatureArmorSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed reading signature file %q: %w", path, helper.UnwrapPathError(err))
	}
	return bytes.NewReader(data), nil
}
