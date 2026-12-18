// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

// otherKeyLine is a valid ssh-ed25519 key that no fixture ever signs with.
const otherKeyLine = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH+xLwvXBGWKOTvJcDkfLmZOaTRUwbHqPTLjxlKcVsRR"

// binary is the ssh-sign executable built once for the whole test binary.
var binary string

var landlockEnabledLine = regexp.MustCompile(
	`(?m)^debug1: landlock: enabled effective_abi=[1-9][0-9]* kernel_abi=[1-9][0-9]* threads=all best_effort=true$`,
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "ssh-sign-test")
	if err != nil {
		panic(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	// Keep the developer's own config out of the tests.
	if err := os.Setenv("SSH_SIGN_CONFIG_DIR", filepath.Join(dir, "config")); err != nil {
		panic(err)
	}
	if err := os.Unsetenv("NO_COLOR"); err != nil {
		panic(err)
	}

	binary = filepath.Join(dir, "ssh-sign")
	build := exec.Command("go", "build", "-o", binary, ".")
	if out, err := build.CombinedOutput(); err != nil {
		panic("go build: " + err.Error() + ": " + string(out))
	}

	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

// run executes ssh-sign with the given arguments and empty stdin.
func run(t *testing.T, args ...string) (stdout, stderr string, code int) {
	return runWithInput(t, "", args...)
}

func runWithInput(t *testing.T, input string, args ...string) (stdout, stderr string, code int) {
	t.Helper()

	var outBuf, errBuf bytes.Buffer
	c := exec.Command(binary, args...)
	c.Stdin = strings.NewReader(input)
	c.Stdout = &outBuf
	c.Stderr = &errBuf

	err := c.Run()
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		t.Fatalf("running %v: %v", args, err)
	}
	return outBuf.String(), errBuf.String(), code
}

// startAgent serves an in-process ssh-agent and returns its public key.
func startAgent(t *testing.T) string {
	t.Helper()

	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}

	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: privateKey}); err != nil {
		t.Fatalf("adding key to agent: %v", err)
	}

	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = connection.Close() }()
				_ = agent.ServeAgent(keyring, connection)
			}()
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", socket)
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// fixture is a signed-data scenario written to a temporary directory.
type fixture struct {
	dir       string
	data      string
	signature string
	allowed   string
	principal string
	publicKey ssh.PublicKey
}

// newFixture signs "hello\n" under the given namespace and writes an allowed
// signers file listing the signing key for principal "signer@example.com".
func newFixture(t *testing.T, namespace string) *fixture {
	t.Helper()

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("creating signer: %v", err)
	}

	f := &fixture{
		dir:       t.TempDir(),
		principal: "signer@example.com",
		publicKey: signer.PublicKey(),
	}
	f.data = filepath.Join(f.dir, "data")
	f.signature = filepath.Join(f.dir, "data.sig")
	f.allowed = filepath.Join(f.dir, "allowed_signers")

	if err := os.WriteFile(f.data, []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}

	sig, err := sshsig.Sign(strings.NewReader("hello\n"), signer, sshsig.HashSHA512, namespace)
	if err != nil {
		t.Fatalf("signing: %v", err)
	}
	if err := os.WriteFile(f.signature, sshsig.Armor(sig), 0o600); err != nil {
		t.Fatalf("writing signature: %v", err)
	}

	f.writeAllowed(t, f.principal+" "+f.keyLine())
	return f
}

// keyLine returns the "<type> <base64>" representation of the signing key.
func (f *fixture) keyLine() string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(f.publicKey)))
}

// writeAllowed replaces the allowed signers file with the given lines.
func (f *fixture) writeAllowed(t *testing.T, lines ...string) {
	t.Helper()
	content := strings.Join(lines, "\n") + "\n"
	if err := os.WriteFile(f.allowed, []byte(content), 0o600); err != nil {
		t.Fatalf("writing allowed signers: %v", err)
	}
}

// decodeJSON unmarshals ssh-sign JSON output.
func decodeJSON(t *testing.T, out string) map[string]any {
	t.Helper()
	var decoded map[string]any
	if err := json.Unmarshal([]byte(out), &decoded); err != nil {
		t.Fatalf("decoding %q: %v", out, err)
	}
	return decoded
}

func TestHelpListsPublicCommands(t *testing.T) {
	stdout, stderr, code := run(t, "--help")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, command := range []string{"inspect", "sign", "verify", "check", "version"} {
		if !strings.Contains(stdout, "\n  "+command+" ") {
			t.Errorf("help output is missing command %q:\n%s", command, stdout)
		}
	}
	if strings.Contains(stdout, "pure-verify") {
		t.Errorf("help output still contains pure-verify:\n%s", stdout)
	}
}

func TestVersion(t *testing.T) {
	stdout, stderr, code := run(t, "version")
	if code != 0 || stderr != "" {
		t.Fatalf("exit status = %d, stderr = %q, want 0 and empty", code, stderr)
	}
	text := strings.TrimSuffix(stdout, "\n")
	if text == "" || strings.Contains(text, "\n") {
		t.Fatalf("stdout = %q, want a single version line", stdout)
	}

	stdout, _, code = run(t, "version", "-j")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0", code)
	}
	result, ok := decodeJSON(t, stdout)["result"].(map[string]any)
	if !ok || result["version"] != text {
		t.Errorf("JSON output = %s, want result.version %q", stdout, text)
	}
}

func TestVersionSetAtLinkTime(t *testing.T) {
	binary := filepath.Join(t.TempDir(), "ssh-sign")
	build := exec.Command("go", "build",
		"-ldflags", "-X pxy.se/go/ssh-sign/internal/cmd.version=v9.9.9-test", "-o", binary, ".",
	)
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v: %s", err, out)
	}
	out, err := exec.Command(binary, "version").Output()
	if err != nil {
		t.Fatalf("running version: %v", err)
	}
	if string(out) != "v9.9.9-test\n" {
		t.Errorf("stdout = %q, want %q", out, "v9.9.9-test\n")
	}
}

func TestMissingCommandShowsUsage(t *testing.T) {
	stdout, stderr, code := run(t)
	if code != 2 {
		t.Fatalf("exit status = %d, want 2 (stdout: %s, stderr: %s)", code, stdout, stderr)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it empty", stdout)
	}
	if !strings.Contains(stderr, "usage: ssh-sign") {
		t.Errorf("stderr = %q, want command usage", stderr)
	}
	if strings.Contains(stderr, "missing arguments") {
		t.Errorf("stderr = %q, want no parser sentinel", stderr)
	}
}

func TestCommandHelpExitsSuccessfully(t *testing.T) {
	stdout, stderr, code := run(t, "sign", "--help")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "usage: ssh-sign sign") {
		t.Errorf("stdout = %q, want sign usage", stdout)
	}
	if stderr != "" {
		t.Errorf("stderr = %q, want it empty", stderr)
	}
}

func TestSignProducesAVerifiableSignature(t *testing.T) {
	key := startAgent(t)
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	signature := filepath.Join(dir, "data.sig")
	if err := os.WriteFile(data, []byte("signed by the CLI\n"), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}

	stdout, stderr, code := run(t, "sign", "-f", data, "-k", key, "-n", "git")
	if code != 0 {
		t.Fatalf("sign exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if err := os.WriteFile(signature, []byte(stdout), 0o600); err != nil {
		t.Fatalf("writing signature: %v", err)
	}

	stdout, stderr, code = run(t,
		"check", "-f", data, "-s", signature, "-k", key, "-n", "git",
	)
	if code != 0 {
		t.Fatalf("check exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "verification   = valid") {
		t.Errorf("check output = %q, want a valid verification", stdout)
	}
}

func TestJSONFailureExitsNonZero(t *testing.T) {
	f := newFixture(t, "file")
	tampered := filepath.Join(f.dir, "tampered")
	if err := os.WriteFile(tampered, []byte("goodbye\n"), 0o600); err != nil {
		t.Fatalf("writing tampered data: %v", err)
	}

	stdout, stderr, code := run(t,
		"verify", "-j", "-a", f.allowed, "-f", tampered, "-s", f.signature, "-n", "file",
	)
	if code != 1 {
		t.Fatalf("exit status = %d, want 1 (stderr: %s)", code, stderr)
	}
	if decoded := decodeJSON(t, stdout); decoded["error"] == nil {
		t.Errorf("output %q is missing the error key", stdout)
	}
}

func TestJSONExitStatusZeroOnSuccess(t *testing.T) {
	f := newFixture(t, "file")

	stdout, stderr, code := run(t,
		"verify", "-j", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file",
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if decoded := decodeJSON(t, stdout); decoded["error"] != nil {
		t.Errorf("output %q unexpectedly contains an error key", stdout)
	}
}

func TestVerifyRejectsSignatureFromAnotherNamespace(t *testing.T) {
	f := newFixture(t, "email")

	_, stderr, code := run(t,
		"verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "git",
	)
	if code == 0 {
		t.Errorf("exit status = 0 for a signature made in another namespace, want non-zero")
	}
	if !strings.Contains(stderr, `namespace "email" (expected "git")`) {
		t.Errorf("stderr = %q, want a namespace mismatch", stderr)
	}
}

func TestVerifyRejectsAnUnconstrainedNamespace(t *testing.T) {
	f := newFixture(t, "email")

	_, stderr, code := run(t, "verify", "-a", f.allowed, "-f", f.data, "-s", f.signature)
	if code == 0 {
		t.Errorf("exit status = 0 for an unconstrained namespace, want non-zero")
	}
	if !strings.Contains(stderr, `namespace "email" was left unverified`) {
		t.Errorf("stderr = %q, want an unverified namespace", stderr)
	}
}

func TestVerifyAcceptsAnUnpinnedNamespaceAllowedByPolicy(t *testing.T) {
	f := newFixture(t, "email")
	f.writeAllowed(t, f.principal+` namespaces="email" `+f.keyLine())

	stdout, stderr, code := run(t, "verify", "-a", f.allowed, "-f", f.data, "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d for an unpinned namespace, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "designation    = valid") {
		t.Errorf("stdout = %q, want the allowed signers policy to have designated it", stdout)
	}
}

func TestVerifyEnforcesAllowedSignersNamespaceByDefault(t *testing.T) {
	f := newFixture(t, "email")
	f.writeAllowed(t, f.principal+` namespaces="file" `+f.keyLine())

	_, stderr, code := run(t, "verify", "-a", f.allowed, "-f", f.data, "-s", f.signature)
	if code == 0 {
		t.Error("exit status = 0 for a namespace forbidden by allowed signers, want non-zero")
	}
	if !strings.Contains(stderr, "namespace mismatch") {
		t.Errorf("stderr = %q, want an allowed signers namespace mismatch", stderr)
	}
}

func TestVerifyReportsAllowedSignersNamespaceAsValid(t *testing.T) {
	f := newFixture(t, "file")
	f.writeAllowed(t, f.principal+` namespaces="file" `+f.keyLine())

	stdout, stderr, code := run(t, "verify", "-j",
		"-a", f.allowed, "-f", f.data, "-s", f.signature, "-p", f.principal,
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	result, ok := decodeJSON(t, stdout)["result"].(map[string]any)
	if !ok {
		t.Fatalf("output %q is missing the result key", stdout)
	}
	if result["designation"] != "valid" {
		t.Errorf("designation = %v, want %q", result["designation"], "valid")
	}
}

func TestVerifyIgnoresNamespaceWhenDisabled(t *testing.T) {
	f := newFixture(t, "email")
	f.writeAllowed(t, f.principal+` namespaces="file" `+f.keyLine())

	stdout, stderr, code := run(t, "verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-N")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "verification   = valid") {
		t.Errorf("stdout = %q, want a valid verification", stdout)
	}
}

func TestVerifyReportsRequestedPrincipalNotPattern(t *testing.T) {
	f := newFixture(t, "file")
	f.writeAllowed(t, "*@example.com "+f.keyLine())

	stdout, stderr, code := run(t, "verify", "-j",
		"-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal,
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}

	result, ok := decodeJSON(t, stdout)["result"].(map[string]any)
	if !ok {
		t.Fatalf("output %q is missing the result key", stdout)
	}
	if result["principal"] != f.principal {
		t.Errorf("principal = %v, want %q", result["principal"], f.principal)
	}
	if result["authentication"] != "valid" {
		t.Errorf("authentication = %v, want %q", result["authentication"], "valid")
	}
}

func TestCommandsWithoutOptionsReportMissingFlags(t *testing.T) {
	tests := []struct {
		command string
		want    string
	}{
		{command: "sign", want: "missing required flag: sign-key"},
		{command: "check", want: "missing required flag: verify-file"},
		{command: "verify", want: "missing required flag: verify-file"},
	}
	for _, tt := range tests {
		for _, jsonMode := range []bool{false, true} {
			name := "text"
			args := []string{tt.command}
			if jsonMode {
				name = "json"
				args = []string{tt.command, "-j"}
			}
			t.Run(tt.command+"/"+name, func(t *testing.T) {
				stdout, stderr, code := run(t, args...)
				if code == 0 {
					t.Errorf("exit status = 0 for missing required flags, want non-zero")
				}
				if stdout != "" {
					t.Errorf("stdout = %q, want it empty", stdout)
				}
				if !strings.Contains(stderr, tt.want) {
					t.Errorf("stderr = %q, want %q", stderr, tt.want)
				}
				if strings.Contains(stderr, "usage:") {
					t.Errorf("stderr = %q, want no usage text", stderr)
				}
			})
		}
	}
}

func TestUsageErrorsAreNotLabelledInternal(t *testing.T) {
	_, stderr, code := run(t, "verify", "--bogus")
	if code == 0 {
		t.Errorf("exit status = 0 for an unknown flag, want non-zero")
	}
	if !strings.Contains(stderr, "unknown flag: --bogus") {
		t.Fatalf("stderr = %q, want it to mention the unknown flag", stderr)
	}
	if strings.Contains(stderr, "internal error") {
		t.Errorf("stderr = %q, want no \"internal error\" label on a usage error", stderr)
	}
}

func TestSemanticUsageErrorsExitTwo(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want string
	}{
		{
			name: "invalid timestamp",
			args: []string{"verify", "-a", "/missing", "-f", "/missing", "-t", "nonsense"},
			want: "invalid timestamp",
		},
		{
			name: "missing authentication decision",
			args: []string{"check", "-f", "/missing", "-N"},
			want: "no auth key provided",
		},
		{
			name: "invalid signing key",
			args: []string{"sign", "-k", "nonsense"},
			want: "invalid signing key",
		},
	}

	for _, tt := range tests {
		for _, jsonMode := range []bool{false, true} {
			name := "text"
			args := tt.args
			if jsonMode {
				name = "json"
				args = append([]string{args[0], "-j"}, args[1:]...)
			}
			t.Run(tt.name+"/"+name, func(t *testing.T) {
				stdout, stderr, code := run(t, args...)
				if code != 2 {
					t.Errorf("exit status = %d, want 2", code)
				}
				if stdout != "" {
					t.Errorf("stdout = %q, want empty", stdout)
				}
				if !strings.Contains(stderr, tt.want) {
					t.Errorf("stderr = %q, want %q", stderr, tt.want)
				}
			})
		}
	}
}

func TestSignValidatesKeyBeforeOpeningDataFile(t *testing.T) {
	_, stderr, code := run(t,
		"sign", "-k", "nonsense", "-f", filepath.Join(t.TempDir(), "missing"),
	)
	if code != 2 {
		t.Errorf("exit status = %d, want 2", code)
	}
	if !strings.Contains(stderr, "invalid signing key") {
		t.Errorf("stderr = %q, want an invalid signing key error", stderr)
	}
	if strings.Contains(stderr, "failed to open data file") {
		t.Errorf("stderr = %q, input was opened before validating the key", stderr)
	}
}

func TestVerifyReportsPartialResultOnFailure(t *testing.T) {
	f := newFixture(t, "file")
	tampered := filepath.Join(f.dir, "tampered")
	if err := os.WriteFile(tampered, []byte("goodbye\n"), 0o600); err != nil {
		t.Fatalf("writing tampered data: %v", err)
	}

	stdout, stderr, code := run(t, "verify", "-j",
		"-a", f.allowed, "-f", tampered, "-s", f.signature, "-n", "git",
	)
	if code != 1 {
		t.Fatalf("exit status = %d, want 1 (stderr: %s)", code, stderr)
	}

	result, ok := decodeJSON(t, stdout)["result"].(map[string]any)
	if !ok {
		t.Fatalf("output %q is missing the result key", stdout)
	}
	for key, want := range map[string]string{
		"namespace":      "file",
		"designation":    "invalid",
		"authentication": "disabled",
		"verification":   "invalid",
	} {
		if result[key] != want {
			t.Errorf("result[%q] = %v, want %q", key, result[key], want)
		}
	}
}

// craftedKeyAlgorithm creates a signature with the given key algorithm.
func craftedKeyAlgorithm(t *testing.T, algorithm string) string {
	t.Helper()

	wire := struct {
		MagicPreamble [6]byte
		Version       uint32
		PublicKey     string
		Namespace     string
		Reserved      string
		HashAlgorithm string
		Signature     string
	}{
		MagicPreamble: [6]byte{'S', 'S', 'H', 'S', 'I', 'G'},
		Version:       1,
		PublicKey:     string(ssh.Marshal(struct{ Algorithm string }{algorithm})),
		Namespace:     "file",
		HashAlgorithm: "sha512",
		Signature:     string(ssh.Marshal(ssh.Signature{Format: "x", Blob: []byte("x")})),
	}
	armored := pem.EncodeToMemory(&pem.Block{
		Type:  sshsig.PEMType,
		Bytes: ssh.Marshal(wire),
	})
	signature := filepath.Join(t.TempDir(), "crafted.sig")
	if err := os.WriteFile(signature, armored, 0o600); err != nil {
		t.Fatalf("writing signature: %v", err)
	}
	return signature
}

// hasRawControl permits newlines but rejects other controls and invalid UTF-8.
func hasRawControl(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	return strings.ContainsFunc(s, func(r rune) bool {
		return r != '\n' && (r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f))
	})
}

func TestErrorsCarryNoTerminalEscapes(t *testing.T) {
	for name, algorithm := range map[string]string{
		"C0":        "ssh-x" + string(rune(0x1b)) + "]0;PWNED" + string(rune(0x07)),
		"C1":        "ssh-x" + string(rune(0x9b)) + "31m",
		"lone byte": "ssh-x" + string([]byte{0x9b}),
	} {
		t.Run(name, func(t *testing.T) {
			signature := craftedKeyAlgorithm(t, algorithm)

			_, stderr, code := run(t, "inspect", "-s", signature)
			if code == 0 {
				t.Fatal("exit status = 0 for a crafted signature, want non-zero")
			}
			if !strings.Contains(stderr, "unknown key algorithm") {
				t.Fatalf("stderr = %q, want the parse failure reported", stderr)
			}
			if hasRawControl(stderr) {
				t.Errorf("stderr = %q, want no raw control characters", stderr)
			}

			stdout, _, code := run(t, "inspect", "-j", "-s", signature)
			if code == 0 {
				t.Fatal("exit status = 0 for a crafted signature, want non-zero")
			}
			if hasRawControl(stdout) {
				t.Errorf("stdout = %q, want no raw control characters", stdout)
			}
			// JSON preserves valid input; its encoder replaces invalid UTF-8.
			reported, ok := decodeJSON(t, stdout)["error"].([]any)
			if !ok || len(reported) != 1 {
				t.Fatalf("output %q is missing the error key", stdout)
			}
			message, _ := reported[0].(string)
			if utf8.ValidString(algorithm) && !strings.Contains(message, algorithm) {
				t.Errorf("decoded error = %q, want it to hold the algorithm verbatim", message)
			}
		})
	}
}

// Result output must escape control characters in parsed namespaces.
func TestResultsCarryNoTerminalEscapes(t *testing.T) {
	for name, namespace := range map[string]string{
		"C0":        "file" + string(rune(0x1b)) + "]0;PWNED" + string(rune(0x07)),
		"C1":        "file" + string(rune(0x9b)) + "31m",
		"lone byte": "file" + string([]byte{0x9b}),
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t, namespace)

			for _, args := range [][]string{
				{"inspect", "-s", f.signature},
				{"inspect", "-j", "-s", f.signature},
				{"verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-N"},
			} {
				stdout, stderr, code := run(t, args...)
				if code != 0 {
					t.Fatalf("%v exit status = %d, want 0 (stderr: %s)", args, code, stderr)
				}
				if hasRawControl(stdout) {
					t.Errorf("%v stdout = %q, want no raw control characters", args, stdout)
				}
			}
		})
	}
}

func TestInspectTextAndJSONAgreeOnFields(t *testing.T) {
	f := newFixture(t, "file")

	text, stderr, code := run(t, "inspect", "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	encoded, _, code := run(t, "inspect", "-j", "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0", code)
	}

	result, ok := decodeJSON(t, encoded)["result"].(map[string]any)
	if !ok {
		t.Fatalf("output %q is missing the result key", encoded)
	}
	for _, key := range []string{"version", "namespace", "hash_algorithm"} {
		if _, ok := result[key]; !ok {
			t.Errorf("JSON result is missing %q", key)
		}
		if !strings.Contains(text, key+" ") {
			t.Errorf("text output %q is missing %q", text, key)
		}
	}
}

func TestInspectShowsSecurityKeyFields(t *testing.T) {
	dir := t.TempDir()
	signature := filepath.Join(dir, "sk.sig")
	if err := os.WriteFile(signature, []byte(skVerifiedSignature), 0o600); err != nil {
		t.Fatalf("writing signature: %v", err)
	}

	stdout, stderr, code := run(t, "inspect", "-s", signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	for _, want := range []string{
		"publickey_application | ssh:",
		"securitykey_flags     | 0x05 (presence,user-verified)",
		"securitykey_counter   | 13",
	} {
		if !strings.Contains(stdout, want) {
			t.Errorf("stdout = %q, want it to hold %q", stdout, want)
		}
	}

	encoded, _, code := run(t, "inspect", "-j", "-s", signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0", code)
	}
	result := decodeJSON(t, encoded)["result"].(map[string]any)
	publicKey := result["public_key"].(map[string]any)
	if publicKey["application"] != "ssh:" {
		t.Errorf("public_key.application = %v, want ssh:", publicKey["application"])
	}
	sk, ok := result["signature"].(map[string]any)["security_key"].(map[string]any)
	if !ok {
		t.Fatalf("JSON output %q is missing signature.security_key", encoded)
	}
	if sk["flags"] != "0x05" || sk["counter"] != "13" ||
		sk["user_presence"] != true || sk["user_verification"] != true ||
		sk["backup_eligible"] != false || sk["backed_up"] != false {
		t.Errorf("security_key = %v, want the vector's fields", sk)
	}
}

func TestInspectOmitsSecurityKeyFieldsForPlainKeys(t *testing.T) {
	f := newFixture(t, "file")

	stdout, _, code := run(t, "inspect", "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0", code)
	}
	if strings.Contains(stdout, "securitykey_") {
		t.Errorf("stdout = %q, want no security-key rows", stdout)
	}
	if strings.Contains(stdout, "publickey_application") {
		t.Errorf("stdout = %q, want no application row", stdout)
	}

	encoded, _, _ := run(t, "inspect", "-j", "-s", f.signature)
	result := decodeJSON(t, encoded)["result"].(map[string]any)
	if _, ok := result["public_key"].(map[string]any)["application"]; ok {
		t.Errorf("JSON output %q holds application for an ed25519 key", encoded)
	}
	if _, ok := result["signature"].(map[string]any)["security_key"]; ok {
		t.Errorf("JSON output %q holds security_key for an ed25519 signature", encoded)
	}
}

func TestOutputWriteFailureIsReported(t *testing.T) {
	f := newFixture(t, "file")

	for _, jsonMode := range []bool{false, true} {
		name := "text"
		args := []string{"inspect", "-s", f.signature}
		if jsonMode {
			name = "json"
			args = append([]string{args[0], "-j"}, args[1:]...)
		}
		t.Run(name, func(t *testing.T) {
			full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
			if err != nil {
				t.Skipf("cannot open /dev/full: %v", err)
			}
			defer func() { _ = full.Close() }()

			var stderr bytes.Buffer
			command := exec.Command(binary, args...)
			command.Stdout = full
			command.Stderr = &stderr
			err = command.Run()

			var exitErr *exec.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitCode() != 1 {
				t.Fatalf("exit error = %v, want status 1", err)
			}
			if !strings.Contains(stderr.String(), "failed writing output") {
				t.Errorf("stderr = %q, want an output-write error", stderr.String())
			}
		})
	}
}

func TestBrokenPipeDoesNotExitSuccessfully(t *testing.T) {
	f := newFixture(t, "file")
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("creating pipe: %v", err)
	}
	_ = reader.Close()
	defer func() { _ = writer.Close() }()

	command := exec.Command(binary, "inspect", "-s", f.signature)
	command.Stdout = writer
	if err := command.Run(); err == nil {
		t.Fatal("inspect exited successfully after writing to a broken pipe")
	}
}

type shortWriter struct{}

func (shortWriter) Write(p []byte) (int, error) {
	return len(p) / 2, nil
}

// Failed help writes return wrapped errors and must produce a nonzero exit.
func TestFailedHelpWriteDoesNotExitSuccessfully(t *testing.T) {
	full, err := os.OpenFile("/dev/full", os.O_WRONLY, 0)
	if err != nil {
		t.Skipf("cannot open /dev/full: %v", err)
	}
	defer func() { _ = full.Close() }()

	var stderr bytes.Buffer
	command := exec.Command(binary, "--help")
	command.Stdout = full
	command.Stderr = &stderr
	if err := command.Run(); err == nil {
		t.Fatal("--help exited successfully after failing to write the help text")
	}
	if stderr.Len() == 0 {
		t.Error("stderr is empty, want the write failure reported")
	}
}

func TestWriteOutputRejectsShortWrite(t *testing.T) {
	if err := writeOutput(shortWriter{}, "result"); !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("writeOutput() error = %v, want io.ErrShortWrite", err)
	}
}

func TestCommandStdinPaths(t *testing.T) {
	key := startAgent(t)
	f := newFixture(t, "file")
	const data = "data supplied through stdin\n"

	armored, stderr, code := runWithInput(t, data, "sign", "-k", key, "-n", "file")
	if code != 0 {
		t.Fatalf("sign from stdin: code=%d stderr=%q", code, stderr)
	}
	if stdout, stderr, code := runWithInput(t, armored, "inspect"); code != 0 ||
		!strings.Contains(stdout, "namespace             | file") {
		t.Fatalf("inspect from stdin: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}

	dataPath := filepath.Join(f.dir, "stdin-data")
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	if stdout, stderr, code := runWithInput(t, armored,
		"check", "-f", dataPath, "-k", key, "-n", "file",
	); code != 0 || !strings.Contains(stdout, "verification   = valid") {
		t.Fatalf("check signature from stdin: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	writeAllowedSigner(t, f.allowed, f.principal, key)
	if stdout, stderr, code := runWithInput(t, armored,
		"verify", "-a", f.allowed, "-f", dataPath, "-p", f.principal, "-n", "file",
	); code != 0 || !strings.Contains(stdout, "verification   = valid") {
		t.Fatalf("verify signature from stdin: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestPastedSignatureWhitespace(t *testing.T) {
	f := newFixture(t, "file")
	armored, err := os.ReadFile(f.signature)
	if err != nil {
		t.Fatal(err)
	}
	pasted := " \t\r\n\n" + string(armored) + "\r\n \t"
	for name, args := range map[string][]string{
		"inspect": {"inspect"},
		"check":   {"check", "-f", f.data, "-K"},
		"verify":  {"verify", "-a", f.allowed, "-f", f.data, "-p", f.principal, "-n", "file"},
	} {
		t.Run(name, func(t *testing.T) {
			_, stderr, code := runWithInput(t, pasted, args...)
			if code != 0 {
				t.Errorf("pasted signature: code=%d stderr=%q", code, stderr)
			}
		})
	}
	for name, input := range map[string]string{
		"leading whitespace at limit": strings.Repeat("\n", 1024) + string(armored),
		"trailing whitespace":         string(armored) + strings.Repeat("\n", 1025),
	} {
		t.Run(name, func(t *testing.T) {
			_, stderr, code := runWithInput(t, input, "inspect")
			if code != 0 {
				t.Errorf("pasted signature: code=%d stderr=%q", code, stderr)
			}
		})
	}

	for name, tt := range map[string]struct {
		prefix  string
		wantErr string
	}{
		"indented header":     {prefix: " ", wantErr: "unarmoring data failed: signature header is not at the beginning of a line"},
		"other data":          {prefix: "garbage\n", wantErr: "unarmoring data failed"},
		"malformed block":     {prefix: "-----BEGIN SSH SIGNATURE-----\ngarbage\n", wantErr: "unarmoring data failed: data found before signature"},
		"too much whitespace": {prefix: strings.Repeat("\n", 1025), wantErr: "unarmoring data failed: too much leading whitespace"},
	} {
		t.Run(name, func(t *testing.T) {
			_, stderr, code := runWithInput(t, tt.prefix+string(armored), "inspect")
			if code == 0 || !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("code=%d stderr=%q, want %q", code, stderr, tt.wantErr)
			}
		})
	}
	t.Run("whitespace only", func(t *testing.T) {
		_, stderr, code := runWithInput(t, strings.Repeat("\n", 1025), "inspect")
		if code == 0 || !strings.Contains(stderr, "no data read") {
			t.Errorf("code=%d stderr=%q, want no data read", code, stderr)
		}
	})

	for name, tt := range map[string]struct {
		content string
		accept  bool
	}{
		"leading whitespace":  {content: "\n" + string(armored)},
		"trailing whitespace": {content: string(armored) + "\n", accept: true},
	} {
		t.Run("file "+name, func(t *testing.T) {
			path := filepath.Join(f.dir, name+".sig")
			if err := os.WriteFile(path, []byte(tt.content), 0o600); err != nil {
				t.Fatal(err)
			}
			_, _, code := run(t, "inspect", "-s", path)
			if (code == 0) != tt.accept {
				t.Errorf("exit status = %d, want acceptance %t", code, tt.accept)
			}
		})
	}
}

func TestSignValidatesKeyBeforeOpeningFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "data.fifo")
	mkfifo, err := exec.LookPath("mkfifo")
	if err != nil {
		t.Skip("mkfifo is not installed")
	}
	if out, err := exec.Command(mkfifo, "-m", "600", fifo).CombinedOutput(); err != nil {
		t.Skipf("cannot create FIFO: %v: %s", err, out)
	}
	const timeout = 10 * time.Second
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	command := exec.CommandContext(ctx, binary, "sign", "-k", "nonsense", "-f", fifo)
	out, err := command.CombinedOutput()
	if ctx.Err() != nil {
		t.Fatalf("sign did not complete within %s; possible FIFO-before-key validation regression (output=%q)",
			timeout, out,
		)
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) || exitErr.ExitCode() != 2 {
		t.Fatalf("exit error = %v, output=%q, want status 2", err, out)
	}
	if !strings.Contains(string(out), "invalid signing key") {
		t.Errorf("output = %q, want an invalid signing key error", out)
	}
}

func TestSignRejectsAKeyTheAgentDoesNotHold(t *testing.T) {
	startAgent(t)

	_, stderr, code := run(t, "sign", "-k", otherKeyLine)
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	if !strings.Contains(stderr, "no key matched") {
		t.Errorf("stderr = %q, want an unmatched-key error", stderr)
	}
}

func TestSignSelectsAKeyByFingerprint(t *testing.T) {
	key := startAgent(t)
	pk, err := sshsig.ParsePublicKeyLine(key)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint := ssh.FingerprintSHA256(pk)
	dir := t.TempDir()
	dataPath := filepath.Join(dir, "data")
	signature := filepath.Join(dir, "data.sig")
	const data = "signed by fingerprint\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("[sign]\nkey = "+fingerprint+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string][]string{
		"flag":         {"sign", "-k", fingerprint},
		"flag newline": {"sign", "-k", fingerprint + "\n"},
		"config":       {"sign"},
	} {
		t.Run(name, func(t *testing.T) {
			armored, stderr, code := runWithInput(t, data, args...)
			if code != 0 {
				t.Fatalf("sign exit status = %d, want 0 (stderr: %s)", code, stderr)
			}
			if err := os.WriteFile(signature, []byte(armored), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, stderr, code := run(t, "check", "-f", dataPath, "-s", signature, "-k", key); code != 0 {
				t.Fatalf("check exit status = %d, want 0 (stderr: %s)", code, stderr)
			}
		})
	}

	for _, malformed := range []string{"SHA256:abc", fingerprint[:20] + "\n" + fingerprint[20:]} {
		_, stderr, code := run(t, "sign", "-k", malformed)
		if code != 2 || !strings.Contains(stderr, "invalid signing key: invalid fingerprint") {
			t.Errorf("sign -k %q exited %d, stderr = %q", malformed, code, stderr)
		}
	}
}

func TestLargeInputRoundTrip(t *testing.T) {
	key := startAgent(t)
	data := strings.Repeat("0123456789abcdef", 256*1024)
	armored, stderr, code := runWithInput(t, data, "sign", "-k", key, "-n", "file")
	if code != 0 {
		t.Fatalf("signing large stdin: code=%d stderr=%q", code, stderr)
	}
	dataPath := filepath.Join(t.TempDir(), "large-data")
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing large data: %v", err)
	}
	if stdout, stderr, code := runWithInput(t, armored,
		"check", "-f", dataPath, "-k", key, "-n", "file",
	); code != 0 || !strings.Contains(stdout, "verification   = valid") {
		t.Fatalf("checking large data: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestVerifyReportsPrincipalPinningAsDisabledWithoutAPrincipal(t *testing.T) {
	f := newFixture(t, "file")

	stdout, stderr, code := run(t, "verify", "-j",
		"-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file",
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}

	result, ok := decodeJSON(t, stdout)["result"].(map[string]any)
	if !ok {
		t.Fatalf("output %q is missing the result key", stdout)
	}
	// No -p was given, so principal pinning was not requested. The key still
	// had to be listed, which the absence of an error shows.
	if result["authentication"] != "disabled" {
		t.Errorf("authentication = %v, want %q", result["authentication"], "disabled")
	}
	if result["principal"] != f.principal {
		t.Errorf("principal = %v, want %q", result["principal"], f.principal)
	}
}

func TestCheck(t *testing.T) {
	f := newFixture(t, "file")
	key := f.keyLine()

	tests := []struct {
		name     string
		args     []string
		wantCode int
		wantErr  string
	}{
		{name: "everything waived", args: []string{"-K", "-N"}},
		{name: "namespace pinned", args: []string{"-K", "-n", "file"}},
		{name: "key pinned", args: []string{"-k", key, "-N"}},
		{name: "both pinned", args: []string{"-k", key, "-n", "file"}},
		{
			name:     "wrong namespace",
			args:     []string{"-K", "-n", "git"},
			wantCode: 1,
			wantErr:  `namespace "file" (expected "git")`,
		},
		{
			name:     "wrong key",
			args:     []string{"-k", otherKeyLine, "-N"},
			wantCode: 1,
			wantErr:  "signature was created by public key",
		},
		{name: "namespace defaulted", args: []string{"-K"}},
		{
			name:     "no key decision",
			args:     []string{"-N"},
			wantCode: 2,
			wantErr:  "no auth key provided",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := append([]string{"check", "-f", f.data, "-s", f.signature}, tt.args...)
			stdout, stderr, code := run(t, args...)
			if code != tt.wantCode {
				t.Fatalf("exit status = %d, want %d (stdout: %s, stderr: %s)",
					code, tt.wantCode, stdout, stderr)
			}
			if tt.wantErr != "" && !strings.Contains(stderr, tt.wantErr) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.wantErr)
			}
			if tt.wantErr == "" && !strings.Contains(stdout, "verification   = valid") {
				t.Errorf("stdout = %q, want a valid verification", stdout)
			}
		})
	}
}

// TestVerifiesSignaturesFromSSHKeygen checks the interoperability the tool
// exists for: signatures produced by `ssh-keygen -Y sign` must verify here.
func TestVerifiesSignaturesFromSSHKeygen(t *testing.T) {
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not installed")
	}

	dir := t.TempDir()
	key := filepath.Join(dir, "id_ed25519")
	data := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")

	if err := os.WriteFile(data, []byte("interop\n"), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	mustRun := func(args ...string) {
		t.Helper()
		c := exec.Command(keygen, args...)
		c.Stdin = strings.NewReader("")
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen %v: %v: %s", args, err, out)
		}
	}
	mustRun("-q", "-t", "ed25519", "-N", "", "-C", "interop@example.com", "-f", key)
	mustRun("-Y", "sign", "-f", key, "-n", "file", data)

	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}
	fields := strings.Fields(string(pub))
	line := "interop@example.com " + fields[0] + " " + fields[1] + "\n"
	if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
		t.Fatalf("writing allowed signers: %v", err)
	}

	stdout, stderr, code := run(t, "verify",
		"-a", allowed, "-f", data, "-s", data+".sig",
		"-n", "file", "-p", "interop@example.com",
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "verification   = valid") {
		t.Errorf("stdout = %q, want a valid verification", stdout)
	}
}

// TestArgumentErrorsAreReportedBeforeOpeningInputs covers arguments that can be
// judged on their own. Left until the flow runs, they are masked by whichever
// file error comes first, and lost entirely when an input blocks on open.
func TestArgumentErrorsAreReportedBeforeOpeningInputs(t *testing.T) {
	f := newFixture(t, "file")
	missing := filepath.Join(f.dir, "missing")

	tests := map[string]struct {
		args []string
		want string
	}{
		"invalid timestamp": {
			args: []string{
				"verify", "-a", missing, "-f", missing, "-s", f.signature,
				"-n", "file", "-t", "nonsense",
			},
			want: `invalid timestamp "nonsense"`,
		},
		"missing auth key decision": {
			args: []string{"check", "-f", missing, "-s", f.signature, "-N"},
			want: "no auth key provided",
		},
		"unparseable auth key": {
			args: []string{"check", "-f", missing, "-s", missing, "-k", "not-a-key", "-N"},
			want: "invalid authentication key",
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			_, stderr, code := run(t, tt.args...)
			if code == 0 {
				t.Fatalf("exit status = 0, want non-zero")
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr = %q, want it to contain %q", stderr, tt.want)
			}
			if strings.Contains(stderr, "failed to open") {
				t.Errorf("stderr = %q, want the argument error, not a file error", stderr)
			}
		})
	}
}

// TestArgumentErrorsIgnoreJSONFormat covers both spellings of the JSON option.
// Argument errors always use the ordinary stderr path.
func TestArgumentErrorsIgnoreJSONFormat(t *testing.T) {
	for _, args := range [][]string{
		{"verify", "-j", "--bogus"},
		{"verify", "--json", "--bogus"},
	} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			stdout, stderr, code := run(t, args...)
			if code == 0 {
				t.Errorf("exit status = 0 for an unknown flag, want non-zero")
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want it empty", stdout)
			}
			if !strings.Contains(stderr, "unknown flag: --bogus") {
				t.Errorf("stderr = %q, want a plain-text error", stderr)
			}
		})
	}
}

// TestCheckDoesNotReuseTheNamespaceKey guards the one change a consumer
// cannot notice: v0.1.0 reported the check outcome under .result.namespace, so
// that key must not come back holding the namespace itself.
func TestCheckDoesNotReuseTheNamespaceKey(t *testing.T) {
	f := newFixture(t, "file")

	stdout, _, _ := run(t, "check", "-j", "-f", f.data, "-s", f.signature, "-K", "-N")
	result, ok := decodeJSON(t, stdout)["result"].(map[string]any)
	if !ok {
		t.Fatalf("output %q is missing the result key", stdout)
	}
	if _, present := result["namespace"]; present {
		t.Errorf("result carries a namespace key again: %v", result["namespace"])
	}
	if result["designation"] != "disabled" {
		t.Errorf("designation = %v, want %q", result["designation"], "disabled")
	}
}

func TestHelpListsTheVerboseFlag(t *testing.T) {
	stdout, stderr, code := run(t, "verify", "--help")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "-v, --verbose") {
		t.Errorf("help output is missing the verbose flag:\n%s", stdout)
	}
}

func TestCommonOptionsAreRejectedBeforeTheCommand(t *testing.T) {
	f := newFixture(t, "file")

	for _, args := range [][]string{
		{"-j", "inspect", "-s", f.signature},
		{"-v", "inspect", "-s", f.signature},
		{"--json", "inspect", "-s", f.signature},
	} {
		t.Run(strings.Join(args[:2], " "), func(t *testing.T) {
			stdout, stderr, code := run(t, args...)
			if code != 2 {
				t.Errorf("exit status = %d, want 2", code)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want it empty", stdout)
			}
			if !strings.HasPrefix(stderr, "error: usage: unknown ") {
				t.Errorf("stderr = %q, want an unknown flag error", stderr)
			}
		})
	}
}

func TestVerboseLevelsAddDetail(t *testing.T) {
	f := newFixture(t, "file")

	for name, tt := range map[string]struct {
		flags  []string
		want   []string
		unwant []string
	}{
		"silent": {
			unwant: []string{"debug1: ", "debug2: ", "debug3: "},
		},
		"debug1": {
			flags:  []string{"-v"},
			want:   []string{"debug1: "},
			unwant: []string{"debug2: ", "debug3: "},
		},
		"debug2": {
			flags:  []string{"-vv"},
			want:   []string{"debug1: ", "debug2: "},
			unwant: []string{"debug3: "},
		},
		"debug3": {
			flags: []string{"-vvv"},
			want:  []string{"debug1: ", "debug2: ", "debug3: "},
		},
		"repeated separately": {
			flags: []string{"-v", "-v", "-v"},
			want:  []string{"debug1: ", "debug2: ", "debug3: "},
		},
		"long form": {
			flags:  []string{"--verbose"},
			want:   []string{"debug1: "},
			unwant: []string{"debug2: "},
		},
	} {
		t.Run(name, func(t *testing.T) {
			args := append(append([]string{"verify"}, tt.flags...),
				"-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file",
			)
			stdout, stderr, code := run(t, args...)
			if code != 0 {
				t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
			}
			if !strings.Contains(stdout, "verification   = valid") {
				t.Errorf("stdout = %q, want the usual result", stdout)
			}
			for _, want := range tt.want {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to hold %q", stderr, want)
				}
			}
			for _, unwant := range tt.unwant {
				if strings.Contains(stderr, unwant) {
					t.Errorf("stderr = %q, want it free of %q", stderr, unwant)
				}
			}
		})
	}
}

func TestVerboseLogsTheAgentSocket(t *testing.T) {
	key := startAgent(t)
	socket := os.Getenv("SSH_AUTH_SOCK")
	dir := t.TempDir()
	data := filepath.Join(dir, "data")
	if err := os.WriteFile(data, []byte("signed by the CLI\n"), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}

	stdout, stderr, code := run(t, "sign", "-v", "-f", data, "-k", key)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.HasPrefix(stdout, "-----BEGIN SSH SIGNATURE-----\n") {
		t.Errorf("stdout = %q, want only the armored signature", stdout)
	}
	for _, want := range []string{"agent: connected", "socket=" + socket} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to hold %q", stderr, want)
		}
	}
}

func TestSignAppliesLandlock(t *testing.T) {
	key := startAgent(t)

	_, stderr, code := runWithInput(t, "signed by the CLI\n", "sign", "-vv", "-k", key)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if want := "debug2: landlock: configuring policy_abi=10 best_effort=true"; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to hold %q", stderr, want)
	}
	doneAt := strings.Index(stderr, "debug1: landlock: unavailable best_effort=true")
	if enabled := landlockEnabledLine.FindStringIndex(stderr); enabled != nil {
		doneAt = enabled[0]
	}
	signingAt := strings.Index(stderr, "debug1: sign: signing")
	if doneAt < 0 || signingAt < 0 || doneAt > signingAt {
		t.Errorf("stderr = %q, want Landlock completed before signing", stderr)
	}
}

func TestVerboseKeepsJSONOnStdout(t *testing.T) {
	f := newFixture(t, "file")

	stdout, stderr, code := run(t,
		"verify", "-vvv", "-j", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file",
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if decoded := decodeJSON(t, stdout); decoded["result"] == nil {
		t.Errorf("output %q is missing the result key", stdout)
	}
	if !strings.Contains(stderr, "debug3: ") {
		t.Errorf("stderr = %q, want debug output", stderr)
	}
}

func TestVerboseOutputCarriesNoTerminalEscapes(t *testing.T) {
	f := newFixture(t, "file"+string(rune(0x1b))+"]0;PWNED"+string(rune(0x07)))

	_, stderr, code := run(t, "inspect", "-vvv", "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "inspect: read signature") {
		t.Fatalf("stderr = %q, want the signature reported", stderr)
	}
	if hasRawControl(stderr) {
		t.Errorf("stderr = %q, want no raw control characters", stderr)
	}
}

func TestVerboseNamesTheInputSource(t *testing.T) {
	f := newFixture(t, "file")

	_, stderr, code := run(t, "inspect", "-vv", "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if want := "reading input role=signature path=" + f.signature; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to hold %q", stderr, want)
	}

	signature, err := os.ReadFile(f.signature)
	if err != nil {
		t.Fatalf("reading signature: %v", err)
	}
	_, stderr, code = runWithInput(t, string(signature), "inspect", "-vv")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if want := "reading input role=signature source=stdin"; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to hold %q", stderr, want)
	}
	// Stdin has no path.
	if strings.Contains(stderr, "path=") {
		t.Errorf("stderr = %q, want no path reported for stdin", stderr)
	}
}

func TestVerboseLogsLandlock(t *testing.T) {
	f := newFixture(t, "file")

	_, stderr, code := run(t, "inspect", "-vv", "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr,
		"debug2: landlock: configuring policy_abi=10 best_effort=true",
	) {
		t.Errorf("stderr = %q, want Landlock setup reported", stderr)
	}
	enabled := landlockEnabledLine.MatchString(stderr)
	unavailable := strings.Contains(stderr, "debug1: landlock: unavailable best_effort=true")
	if enabled == unavailable {
		t.Errorf("stderr = %q, want exactly one complete enabled or unavailable line", stderr)
	}
}

// TestLandlockKeepsTimestampsLocal ensures zone data is loaded before restricting.
func TestLandlockKeepsTimestampsLocal(t *testing.T) {
	const zone = "Etc/GMT-12" // UTC+12, as POSIX inverts the sign
	if _, err := time.LoadLocation(zone); err != nil {
		t.Skipf("time zone %q is unavailable: %v", zone, err)
	}
	t.Setenv("TZ", zone)

	f := newFixture(t, "file")
	f.writeAllowed(t, f.principal+` valid-after="20260101" `+f.keyLine())

	// Valid after local midnight, but not midnight UTC.
	stdout, stderr, code := run(t,
		"verify", "-v", "-a", f.allowed, "-f", f.data, "-s", f.signature,
		"-n", "file", "-p", f.principal, "-t", "2025-12-31T18:00:00Z",
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if strings.Contains(stderr, "debug1: landlock: unavailable best_effort=true") {
		t.Skip("the exercised CLI reports that landlock is unavailable")
	}
	if !strings.Contains(stdout, "verification   = valid") {
		t.Errorf("stdout = %q, want a valid verification", stdout)
	}
}

// skVerifiedSignature is a security-key signature made with -O verify-required,
// so its flags carry both user presence and user verification.
const skVerifiedSignature = `-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgQYSR0Z
zcrro/7SvnX85lti6ndNRci/QTed2jeW6cEhgAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz
aGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQHokh8iKa9Kg5e
Y5ATRFEmafGGcAIP73iEVG1oBpCOmXY2ydEexu0nKP89JJ8q2d93r9RhymmXMF+6+aFiGN
xAkFAAAADQ==
-----END SSH SIGNATURE-----
`

// writeConfig writes a config file to a new directory named by
// SSH_SIGN_CONFIG_DIR and returns the file's path.
func writeConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	path := filepath.Join(dir, "config")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	return path
}

func TestSignUsesTheConfiguredKey(t *testing.T) {
	key := startAgent(t)
	path := writeConfig(t, "[sign]\nkey = "+key+"\n")

	stdout, stderr, code := runWithInput(t, "hello\n", "sign", "-vv")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.HasPrefix(stdout, "-----BEGIN SSH SIGNATURE-----\n") {
		t.Errorf("stdout = %q, want an armored signature", stdout)
	}
	if want := "debug2: config: read path=" + path; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to hold %q", stderr, want)
	}
}

func TestSignKeyFlagOverridesTheConfig(t *testing.T) {
	key := startAgent(t)
	writeConfig(t, "[sign]\nkey = "+otherKeyLine+"\n")

	_, stderr, code := runWithInput(t, "hello\n", "sign", "-k", key)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
}

func TestSignReadsTheDefaultConfigDir(t *testing.T) {
	key := startAgent(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SSH_SIGN_CONFIG_DIR", "")
	dir := filepath.Join(home, ".ssh", "sign")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("[sign]\nkey = "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr, code := runWithInput(t, "hello\n", "sign")
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
}

func TestSignWithoutHomeOrConfigDir(t *testing.T) {
	t.Setenv("HOME", "")
	t.Setenv("SSH_SIGN_CONFIG_DIR", "")

	_, stderr, code := run(t, "sign")
	if code != 2 {
		t.Errorf("exit status = %d, want 2", code)
	}
	if !strings.Contains(stderr, "error: sign: missing required flag: sign-key\n") {
		t.Errorf("stderr = %q, want the missing flag reported", stderr)
	}
}

func TestSignRejectsABadConfig(t *testing.T) {
	startAgent(t)
	tests := []struct {
		name    string
		content string
		args    []string
		want    string
	}{
		{
			name:    "syntax",
			content: "[sign]\nkey\n",
			want:    `line 2: expected "name = value"`,
		},
		{
			name:    "syntax with an alias key flag",
			content: "[sign]\nbogus = x\n",
			args:    []string{"-k", "work"},
			want:    `line 2: unknown option "sign.bogus"`,
		},
		{
			name:    "invalid key",
			content: "[sign]\nkey = nonsense\n",
			want:    "invalid sign.key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := writeConfig(t, tt.content)
			stdout, stderr, code := runWithInput(t, "hello\n", append([]string{"sign"}, tt.args...)...)
			if code != 1 {
				t.Errorf("exit status = %d, want 1", code)
			}
			if stdout != "" {
				t.Errorf("stdout = %q, want it empty", stdout)
			}
			for _, want := range []string{tt.want, `config file "` + path + `"`} {
				if !strings.Contains(stderr, want) {
					t.Errorf("stderr = %q, want it to hold %q", stderr, want)
				}
			}
		})
	}
}

func TestSignWithAPublicKeyIgnoresTheConfig(t *testing.T) {
	key := startAgent(t)
	writeConfig(t, "[invalid]\n")

	_, stderr, code := runWithInput(t, "hello\n", "sign", "-k", key)
	if code != 0 {
		t.Errorf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
}

// writeSigners writes files to the signers directory of a new config directory
// and returns the signers directory.
func writeSigners(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	signers := filepath.Join(dir, "signers")
	if err := os.Mkdir(signers, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(signers, name), []byte(content), 0o600); err != nil {
			t.Fatalf("writing signers file: %v", err)
		}
	}
	return signers
}

func TestVerifyDefaultsToTheSignersDirectory(t *testing.T) {
	f := newFixture(t, "file")
	// Unterminated files must not join lines.
	signers := writeSigners(t, map[string]string{
		"10-other.conf":   "other@example.com " + otherKeyLine,
		"20-signer.conf":  f.principal + " " + f.keyLine(),
		"30-ignored.txt":  "garbage",
		".40-hidden.conf": "garbage",
	})

	stdout, stderr, code := run(t,
		"verify", "-vv", "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal,
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "authentication = valid") {
		t.Errorf("stdout = %q, want a valid authentication", stdout)
	}
	first := strings.Index(stderr, "path="+filepath.Join(signers, "10-other.conf"))
	second := strings.Index(stderr, "path="+filepath.Join(signers, "20-signer.conf"))
	if first < 0 || second < first {
		t.Errorf("stderr = %q, want both files logged in order", stderr)
	}
	for _, ignored := range []string{"30-ignored.txt", ".40-hidden.conf"} {
		if strings.Contains(stderr, ignored) {
			t.Errorf("stderr = %q, want %s ignored", stderr, ignored)
		}
	}
	if strings.Contains(stderr, "skipped allowed signers line") {
		t.Errorf("stderr = %q, want no skipped lines", stderr)
	}
}

func TestVerifyLaterSignersFilesStillApply(t *testing.T) {
	f := newFixture(t, "file")
	writeSigners(t, map[string]string{
		"a.conf": f.principal + ` namespaces="git" ` + f.keyLine() + "\n",
		"b.conf": f.principal + ` namespaces="file" ` + f.keyLine() + "\n",
	})

	stdout, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stdout, "designation    = valid") {
		t.Errorf("stdout = %q, want a valid designation", stdout)
	}
}

func TestVerifyAllowedSignersFileOverridesTheSignersDirectory(t *testing.T) {
	f := newFixture(t, "file")
	writeSigners(t, map[string]string{"a.conf": "other@example.com " + otherKeyLine + "\n"})

	_, stderr, code := run(t,
		"verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file",
	)
	if code != 0 {
		t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
}

func TestVerifyNamesTheSignersFileOfALine(t *testing.T) {
	f := newFixture(t, "file")
	signers := writeSigners(t, map[string]string{
		"a.conf": "# comment\n" + f.principal + ` valid-before="20200101Z" ` + f.keyLine() + "\n",
		"b.conf": "bad line\n",
	})

	_, stderr, code := run(t,
		"verify", "-v", "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal,
	)
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	for _, want := range []string{
		`file="` + filepath.Join(signers, "a.conf") + `" line=2: expired`,
		"skipped allowed signers line file=" + filepath.Join(signers, "b.conf") + " line=1 ",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to hold %q", stderr, want)
		}
	}
}

func TestVerifyNamesTheAllowedSignersFileOfALine(t *testing.T) {
	f := newFixture(t, "file")
	f.writeAllowed(t, "bad line\n"+f.principal+` valid-before="20200101Z" `+f.keyLine())

	_, stderr, code := run(t,
		"verify", "-v", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal,
	)
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	for _, want := range []string{
		`failed constraints: file="` + f.allowed + `" line=2: expired`,
		"skipped allowed signers line file=" + f.allowed + " line=1 ",
	} {
		if !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to hold %q", stderr, want)
		}
	}

	f.writeAllowed(t, strings.Repeat("x", 5<<20))
	_, stderr, _ = run(t, "verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file")
	if want := `failed parsing allowed signers file "` + f.allowed + `"`; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want it to hold %q", stderr, want)
	}
}

func TestVerifyReportsMatchedEntry(t *testing.T) {
	f := newFixture(t, "file")
	f.writeAllowed(t, "# comment", f.principal+" "+f.keyLine())
	args := []string{"verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file"}

	stdout, stderr, code := run(t, args...)
	if want := " entry          = " + f.allowed + ":2\n"; code != 0 || !strings.HasSuffix(stdout, want) {
		t.Errorf("code=%d stdout=%q stderr=%q, want it to end with %q", code, stdout, stderr, want)
	}

	stdout, _, _ = run(t, append(args, "-j")...)
	result, _ := decodeJSON(t, stdout)["result"].(map[string]any)
	entry, _ := result["entry"].(map[string]any)
	if entry["file"] != f.allowed || entry["line"] != 2.0 {
		t.Errorf("entry = %v, want file %q line 2", result["entry"], f.allowed)
	}

	// A matched entry is reported with an invalid signature too.
	stdout, _, code = run(t, "verify", "-j", "-a", f.allowed, "-f", f.allowed, "-s", f.signature, "-n", "file")
	result, _ = decodeJSON(t, stdout)["result"].(map[string]any)
	if code != 1 || result["verification"] != "invalid" || result["entry"] == nil {
		t.Errorf("code=%d result=%v, want an invalid verification with entry", code, result)
	}

	f.writeAllowed(t, f.principal+" "+otherKeyLine)
	stdout, _, _ = run(t, append(args, "-j")...)
	result, _ = decodeJSON(t, stdout)["result"].(map[string]any)
	if _, ok := result["entry"]; ok {
		t.Errorf("result = %v, want no entry", result)
	}
}

func TestVerifyReportsMatchedSignersFileEntry(t *testing.T) {
	f := newFixture(t, "file")
	signers := writeSigners(t, map[string]string{
		"a.conf": "\n",
		"b.conf": "# comment\n" + f.principal + " " + f.keyLine() + "\n",
	})

	stdout, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file")
	if want := " entry          = " + filepath.Join(signers, "b.conf") + ":2\n"; code != 0 || !strings.HasSuffix(stdout, want) {
		t.Errorf("code=%d stdout=%q stderr=%q, want it to end with %q", code, stdout, stderr, want)
	}
}

func TestVerifySelectedSigners(t *testing.T) {
	f := newFixture(t, "file")
	entry := f.principal + " " + f.keyLine() + "\n"
	signers := writeSigners(t, map[string]string{
		"work.conf":     entry,
		"other.conf":    f.principal + " " + otherKeyLine,
		"personal.conf": entry,
		".hidden.conf":  entry,
	})
	work := filepath.Join(signers, "work.conf")
	other := filepath.Join(signers, "other.conf")
	t.Chdir(f.dir)
	if err := os.WriteFile("@literal", []byte(entry), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		first, second, want string
	}{
		{"@work", f.allowed, work},
		{f.allowed, "@work", f.allowed},
		{"@other", "@work", work},
		{f.allowed, other, f.allowed},
		{"@other", "./@literal", "./@literal"},
	} {
		out, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file",
			"-a", tt.first, "--allowed-signers-file="+tt.second)
		if code != 0 || !strings.HasSuffix(out, " entry          = "+tt.want+":1\n") {
			t.Errorf("%q then %q: code=%d stdout=%q stderr=%q, want %q", tt.first, tt.second, code, out, stderr, tt.want)
		}
	}

	// Selecting a subset must not include a matching entry from another file.
	args := []string{"verify", "-f", f.data, "-s", f.signature, "-n", "file", "-a", "@other"}
	if _, _, code := run(t, args...); code != 1 {
		t.Errorf("verify with only @other exited %d, want 1", code)
	}
	for _, ref := range []string{"@", "@.hidden", "@../work", "@work,other", "@*", "@missing", "@ssh-sign:work"} {
		_, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file", "-a", "@work", "-a", ref)
		if code == 0 || !strings.Contains(stderr, "signers file") {
			t.Errorf("verify with %q exited %d: %s, want a signers file error", ref, code, stderr)
		}
	}
}

func TestVerifyNamedSignersPermissions(t *testing.T) {
	f := newFixture(t, "file")
	entry := f.principal + " " + f.keyLine()
	signers := writeSigners(t, map[string]string{"safe.conf": entry, "unsafe.conf": entry})
	path := filepath.Join(signers, "unsafe.conf")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	for ref, want := range map[string]int{"@safe": 0, "@unsafe": 1, path: 0} {
		_, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file", "-a", ref)
		if code != want || want == 1 && !strings.Contains(stderr, "unsafe permissions") {
			t.Errorf("verify with %q exited %d: %s, want %d", ref, code, stderr, want)
		}
	}

	// Others could replace even a safe file in an unsafe directory.
	for _, dir := range []string{signers, filepath.Dir(signers)} {
		if err := os.Chmod(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file", "-a", "@safe")
		if code != 1 || !strings.Contains(stderr, fmt.Sprintf("unsafe permissions: %q is writable", dir)) {
			t.Errorf("verify with mode 0777 on %q exited %d: %s, want unsafe permissions", dir, code, stderr)
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

func TestVerifyRepeatedRevocations(t *testing.T) {
	f := newFixture(t, "file")
	t.Chdir(f.dir)
	for path, key := range map[string]string{"@revoked": f.keyLine(), "other": otherKeyLine} {
		if err := os.WriteFile(path, []byte(key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, paths := range [][]string{{"@revoked", "other"}, {"other", "@revoked"}} {
		_, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file",
			"-a", f.allowed, "-r", paths[0], "--revoked-keys-file", paths[1])
		if code != 1 || !strings.Contains(stderr, `signer public key is revoked: file="@revoked"`) {
			t.Errorf("verify with %q exited %d: %s, want revocation from @revoked", paths, code, stderr)
		}
	}
}

func TestVerifyWithoutAllowedSigners(t *testing.T) {
	f := newFixture(t, "file")
	args := []string{"verify", "-f", f.data, "-s", f.signature, "-n", "file"}
	want := func(signers string) string {
		return `missing allowed signers: use -a or add *.conf files to "` + signers + `"`
	}

	t.Run("no signers directory", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
		_, stderr, code := run(t, args...)
		if code != 2 {
			t.Errorf("exit status = %d, want 2", code)
		}
		if want := want(filepath.Join(dir, "signers")); !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})

	t.Run("dangling symlinks", func(t *testing.T) {
		parent := t.TempDir()
		config := filepath.Join(parent, "config")
		if err := os.Mkdir(config, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("missing", filepath.Join(config, "signers")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("missing", filepath.Join(parent, "link")); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{config, filepath.Join(parent, "link")} {
			t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
			_, stderr, code := run(t, args...)
			if want := want(filepath.Join(dir, "signers")); code != 2 || !strings.Contains(stderr, want) {
				t.Errorf("%s: exit status = %d, stderr = %q, want 2 and %q", dir, code, stderr, want)
			}
		}
	})

	t.Run("no conf files", func(t *testing.T) {
		signers := writeSigners(t, map[string]string{"a.txt": "", ".b.conf": ""})
		_, stderr, code := run(t, args...)
		if code != 2 {
			t.Errorf("exit status = %d, want 2", code)
		}
		if want := want(signers); !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})

	t.Run("no config directory", func(t *testing.T) {
		t.Setenv("HOME", "")
		t.Setenv("SSH_SIGN_CONFIG_DIR", "")
		_, stderr, code := run(t, args...)
		if code != 2 {
			t.Errorf("exit status = %d, want 2", code)
		}
		if want := "error: verify: missing allowed signers: set SSH_SIGN_CONFIG_DIR ($HOME is not defined)\n"; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})
}

func TestVerifyReadsMoreSignersFilesThanOpenFileLimit(t *testing.T) {
	f := newFixture(t, "file")
	files := map[string]string{"99.conf": f.principal + " " + f.keyLine() + "\n"}
	for i := range 64 {
		files[fmt.Sprintf("%02d.conf", i)] = ""
	}
	writeSigners(t, files)

	// Go raises the soft limit to the hard limit, so lower both.
	c := exec.Command("sh", "-c", `ulimit -n 32 && exec "$@"`, "sh",
		binary, "verify", "-f", f.data, "-s", f.signature, "-n", "file",
	)
	out, err := c.CombinedOutput()
	if err != nil {
		t.Fatalf("verify: %v: %s", err, out)
	}
}

// TestVerifyParsesSignersFilesAfterLandlock uses a line over the parser's
// limit, which fails parsing, to show when parsing happens.
func TestVerifyParsesSignersFilesAfterLandlock(t *testing.T) {
	f := newFixture(t, "file")
	signers := writeSigners(t, map[string]string{"a.conf": strings.Repeat("x", 5<<20) + "\n"})

	_, stderr, code := run(t, "verify", "-v", "-f", f.data, "-s", f.signature, "-n", "file")
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	doneAt := strings.Index(stderr, "debug1: landlock: unavailable best_effort=true")
	if enabled := landlockEnabledLine.FindStringIndex(stderr); enabled != nil {
		doneAt = enabled[0]
	}
	failedAt := strings.Index(stderr,
		`failed parsing allowed signers file "`+filepath.Join(signers, "a.conf")+`"`,
	)
	if doneAt < 0 || failedAt < doneAt {
		t.Errorf("stderr = %q, want Landlock completed before parsing", stderr)
	}
}

func TestVerifyRejectsAWorldWritableSignersFile(t *testing.T) {
	f := newFixture(t, "file")
	signers := writeSigners(t, map[string]string{"a.conf": f.principal + " " + f.keyLine() + "\n"})
	path := filepath.Join(signers, "a.conf")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file")
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it empty", stdout)
	}
	if want := `unsafe permissions: "` + path + `" is writable by group or others (mode 0666)`; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

func TestSignResolvesAliases(t *testing.T) {
	key := startAgent(t)
	writeConfig(t, "[sign]\nkey = default\n[alias]\ndefault = "+key+"\nwork@example.com = "+key+"\nother = "+otherKeyLine+"\n")

	t.Run("flag", func(t *testing.T) {
		stdout, stderr, code := runWithInput(t, "hello\n", "sign", "-v", "-k", "work@example.com")
		if code != 0 {
			t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.HasPrefix(stdout, "-----BEGIN SSH SIGNATURE-----\n") {
			t.Errorf("stdout = %q, want an armored signature", stdout)
		}
		if want := "debug1: sign: resolved alias alias=work@example.com"; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want it to hold %q", stderr, want)
		}
	})

	t.Run("sign.key", func(t *testing.T) {
		_, stderr, code := runWithInput(t, "hello\n", "sign")
		if code != 0 {
			t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
		}
	})

	t.Run("flag overrides sign.key", func(t *testing.T) {
		_, stderr, code := runWithInput(t, "hello\n", "sign", "-k", "other")
		if code != 1 || !strings.Contains(stderr, "no key matched") {
			t.Errorf("exit status = %d, stderr = %q, want the other key looked up", code, stderr)
		}
	})

	t.Run("unknown alias", func(t *testing.T) {
		stdout, stderr, code := runWithInput(t, "hello\n", "sign", "-k", "missing")
		if code != 2 {
			t.Errorf("exit status = %d, want 2", code)
		}
		if stdout != "" {
			t.Errorf("stdout = %q, want it empty", stdout)
		}
		if want := `invalid signing key: "missing" is neither a public key (`; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
		if want := ") nor an alias in config"; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})

	t.Run("unknown alias in sign.key", func(t *testing.T) {
		path := writeConfig(t, "[sign]\nkey = missing\n")
		_, stderr, code := runWithInput(t, "hello\n", "sign")
		if code != 1 {
			t.Errorf("exit status = %d, want 1", code)
		}
		if want := `invalid sign.key in config file "` + path + `": "missing" is neither`; !strings.Contains(stderr, want) {
			t.Errorf("stderr = %q, want %q", stderr, want)
		}
	})
}

func TestSignRejectsAnInvalidAlias(t *testing.T) {
	path := writeConfig(t, "[alias]\nmy work = "+otherKeyLine+"\n")
	_, stderr, code := runWithInput(t, "hello\n", "sign")
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	if want := `config file "` + path + `": line 2: invalid alias name "my work"`; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

func TestCheckResolvesAuthKeyAliases(t *testing.T) {
	f := newFixture(t, "file")
	writeConfig(t, "[alias]\nwork = "+f.keyLine()+"\nother = "+otherKeyLine+"\n")

	t.Run("alias", func(t *testing.T) {
		stdout, stderr, code := run(t,
			"check", "-v", "-f", f.data, "-s", f.signature, "--auth-key", "work",
		)
		if code != 0 {
			t.Fatalf("exit status = %d, want 0 (stderr: %s)", code, stderr)
		}
		if !strings.Contains(stdout, "authentication = valid") {
			t.Errorf("stdout = %q, want valid authentication", stdout)
		}
		if !strings.Contains(stderr, "debug1: check: resolved alias alias=work") {
			t.Errorf("stderr = %q, want the alias logged", stderr)
		}
	})

	t.Run("other key", func(t *testing.T) {
		_, stderr, code := run(t, "check", "-f", f.data, "-s", f.signature, "-k", "other")
		if code != 1 || !strings.Contains(stderr, "signature was created by public key") {
			t.Errorf("exit status = %d, stderr = %q, want a key mismatch", code, stderr)
		}
	})

	t.Run("unknown alias", func(t *testing.T) {
		_, stderr, code := run(t, "check", "-f", f.data, "-s", f.signature, "-k", "missing")
		if code != 2 || !strings.Contains(stderr, `"missing" is neither a public key`) {
			t.Errorf("exit status = %d, stderr = %q, want an invalid auth key", code, stderr)
		}
	})

	t.Run("direct key ignores config", func(t *testing.T) {
		writeConfig(t, "[invalid]\n")
		_, stderr, code := run(t,
			"check", "-f", f.data, "-s", f.signature, "-k", f.keyLine(),
		)
		if code != 0 {
			t.Errorf("exit status = %d, want 0 (stderr: %s)", code, stderr)
		}
	})

	t.Run("disabled auth ignores config", func(t *testing.T) {
		writeConfig(t, "[invalid]\n")
		_, stderr, code := run(t, "check", "-f", f.data, "-s", f.signature, "-K")
		if code != 0 {
			t.Errorf("exit status = %d, want 0 (stderr: %s)", code, stderr)
		}
	})

	t.Run("invalid config with another invalid flag", func(t *testing.T) {
		path := writeConfig(t, "[invalid]\n")
		_, stderr, code := run(t,
			"check", "-f", f.data, "-s", f.signature, "-k", "work", "-t", "nonsense",
		)
		if code != 2 {
			t.Errorf("exit status = %d, want 2", code)
		}
		for _, want := range []string{`invalid timestamp "nonsense"`, `config file "` + path + `"`} {
			if !strings.Contains(stderr, want) {
				t.Errorf("stderr = %q, want it to hold %q", stderr, want)
			}
		}
	})

	t.Run("invalid config", func(t *testing.T) {
		path := writeConfig(t, "[invalid]\n")
		_, stderr, code := run(t, "check", "-f", f.data, "-s", f.signature, "-k", "work")
		if code != 1 || !strings.Contains(stderr, `config file "`+path+`"`) {
			t.Errorf("exit status = %d, stderr = %q, want a config error", code, stderr)
		}
	})
}

// TestCheckRejectsAnUnsafeConfig covers the reason for the check: an alias
// decides which key check authenticates.
func TestCheckRejectsAnUnsafeConfig(t *testing.T) {
	f := newFixture(t, "file")
	path := writeConfig(t, "[alias]\nwork = "+f.keyLine()+"\n")
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := run(t, "check", "-f", f.data, "-s", f.signature, "-k", "work")
	if code != 1 {
		t.Errorf("exit status = %d, want 1", code)
	}
	if stdout != "" {
		t.Errorf("stdout = %q, want it empty", stdout)
	}
	if want := `unsafe permissions: "` + path + `" is writable by group or others (mode 0666)`; !strings.Contains(stderr, want) {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}
}

// writeRevoked writes files to the revoked directory of a config directory
// and returns the revoked directory.
func writeRevoked(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	revoked := filepath.Join(dir, "revoked")
	if err := os.Mkdir(revoked, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(revoked, name), []byte(content), 0o600); err != nil {
			t.Fatalf("writing revoked file: %v", err)
		}
	}
	return revoked
}

func TestVerifyRejectsARevokedKey(t *testing.T) {
	f := newFixture(t, "file")
	revoked := filepath.Join(f.dir, "revoked")
	if err := os.WriteFile(revoked, []byte("# keys\n"+f.keyLine()+" lost\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := run(t, "verify", "-a", f.allowed, "-r", revoked,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if code != 1 || stdout != "" {
		t.Errorf("exit status = %d, stdout = %q, want 1 and nothing", code, stdout)
	}
	want := `error: verify: signer public key is revoked: file="` + revoked + `" line=2`
	if strings.TrimSpace(stderr) != want {
		t.Errorf("stderr = %q, want %q", stderr, want)
	}

	stdout, _, code = run(t, "verify", "-j", "-a", f.allowed, "--revoked-keys-file", revoked,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	result, _ := decodeJSON(t, stdout)["result"].(map[string]any)
	if code != 1 || result["authentication"] != "invalid" || result["verification"] != "valid" {
		t.Errorf("exit status = %d, JSON = %q, want authentication invalid only", code, stdout)
	}
}

func TestVerifyAcceptsAKeyThatIsNotRevoked(t *testing.T) {
	f := newFixture(t, "file")
	revoked := filepath.Join(f.dir, "revoked")
	if err := os.WriteFile(revoked, []byte(otherKeyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := run(t, "verify", "-a", f.allowed, "-r", revoked,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if code != 0 {
		t.Errorf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
}

// Like ssh-keygen, fail verification if the revoked keys cannot be read.
func TestVerifyFailsOnUnreadableRevokedKeys(t *testing.T) {
	f := newFixture(t, "file")
	krl := filepath.Join(f.dir, "krl")
	malformed := filepath.Join(f.dir, "malformed")
	if err := os.WriteFile(krl, []byte("SSHKRL\n\x00\x00\x00\x00\x01"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(malformed, []byte(otherKeyLine+"\nnot a key\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	tests := map[string]struct{ path, want string }{
		"missing":   {filepath.Join(f.dir, "missing"), "failed to open revoked keys file"},
		"KRL":       {krl, `failed parsing revoked keys: file="` + krl + `": invalid KRL header`},
		"malformed": {malformed, `failed parsing revoked keys: file="` + malformed + `" line=2: invalid ssh public key`},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, code := run(t, "verify", "-a", f.allowed, "-r", tt.path,
				"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
			if code != 1 || stdout != "" {
				t.Errorf("exit status = %d, stdout = %q, want 1 and nothing", code, stdout)
			}
			if !strings.Contains(stderr, tt.want) {
				t.Errorf("stderr = %q, want it to hold %q", stderr, tt.want)
			}
		})
	}
}

func TestVerifyDefaultsToTheRevokedDirectory(t *testing.T) {
	f := newFixture(t, "file")
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	revoked := writeRevoked(t, dir, map[string]string{
		"10-other.conf":  otherKeyLine,
		"20-signer.conf": f.keyLine() + "\n",
		"30-ignored.txt": "garbage",
	})

	// The default applies with -a too.
	_, stderr, code := run(t, "verify", "-a", f.allowed,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	want := `signer public key is revoked: file="` + filepath.Join(revoked, "20-signer.conf") + `" line=1`
	if code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d, stderr = %q, want 1 and %q", code, stderr, want)
	}

	// An unrelated explicit list still leaves the configured revocation in effect.
	other := filepath.Join(f.dir, "other")
	if err := os.WriteFile(other, []byte(otherKeyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = run(t, "verify", "-a", f.allowed, "-r", other,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d with -r, stderr = %q, want 1 and %q", code, stderr, want)
	}
}

func TestVerifyReadsKRLsFromTheRevokedDirectory(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	f := newFixture(t, "file")
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	revoked := writeRevoked(t, dir, nil)
	pub := filepath.Join(f.dir, "key.pub")
	if err := os.WriteFile(pub, []byte(f.keyLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	krl := filepath.Join(revoked, "keys.krl")
	runProgram(t, "", keygen, "-k", "-f", krl, pub)

	_, stderr, code := run(t, "verify", "-a", f.allowed,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if want := fmt.Sprintf("signer public key is revoked: file=%q", krl); code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d, stderr = %q, want 1 and %q", code, stderr, want)
	}
}

func TestVerboseCountsKRLs(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	f := newFixture(t, "file")
	pub := filepath.Join(f.dir, "other.pub")
	if err := os.WriteFile(pub, []byte(otherKeyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	krl := filepath.Join(f.dir, "keys.krl")
	runProgram(t, "", keygen, "-k", "-f", krl, pub)

	_, stderr, code := run(t, "verify", "-vv", "-a", f.allowed, "-r", krl,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if want := "verify: parsed revoked keys files=1 keys=0 krls=1"; code != 0 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d, stderr = %q, want 0 and %q", code, stderr, want)
	}
}

func TestVerifyWithoutConfigDirectory(t *testing.T) {
	f := newFixture(t, "file")
	t.Setenv("HOME", "")
	t.Setenv("SSH_SIGN_CONFIG_DIR", "")
	args := []string{"verify", "-a", f.allowed, "-n", "file", "-f", f.data, "-s", f.signature}
	if _, stderr, code := run(t, args...); code != 1 || !strings.Contains(stderr, "set SSH_SIGN_CONFIG_DIR") {
		t.Errorf("verify exited %d: %q, want a missing config directory error", code, stderr)
	}
	t.Setenv("SSH_SIGN_CONFIG_DIR", t.TempDir())
	if _, stderr, code := run(t, args...); code != 0 {
		t.Errorf("verify exited %d: %q, want success with an explicit config directory", code, stderr)
	}
}

// An unreadable revoked directory fails verification, even with -a and -r.
func TestVerifyHintsAtAnUnreadableRevokedDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("root bypasses directory permissions")
	}
	f := newFixture(t, "file")
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	revoked := writeRevoked(t, dir, nil)
	if err := os.Chmod(revoked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(revoked, 0o700) })

	_, stderr, code := run(t, "verify", "-a", f.allowed,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	want := "permission denied (set SSH_SIGN_CONFIG_DIR to use another config directory)"
	if code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d, stderr = %q, want 1 and %q", code, stderr, want)
	}
}

// -a and -r are read up front, with the limit of the config directory files.
func TestVerifyBoundsExplicitPolicyFiles(t *testing.T) {
	f := newFixture(t, "file")
	large := filepath.Join(f.dir, "large")
	if err := os.WriteFile(large, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(large, 64<<20+1); err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ flag, want string }{
		{"-a", "signers files exceed 67108864 bytes in total at " + strconv.Quote(large)},
		{"-r", "revoked keys files exceed 67108864 bytes in total at " + strconv.Quote(large)},
	} {
		args := []string{"verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file"}
		if tt.flag == "-a" {
			args[2] = large
		} else {
			args = append(args, "-r", large)
		}
		_, stderr, code := run(t, args...)
		if code != 1 || !strings.Contains(stderr, tt.want) {
			t.Errorf("%s: exit status = %d, stderr = %q, want 1 and %q", tt.flag, code, stderr, tt.want)
		}
	}
}

// Configured revocations come before -r, whichever list matches.
func TestVerifyReportsConfiguredRevocationsFirst(t *testing.T) {
	f := newFixture(t, "file")
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	revoked := writeRevoked(t, dir, map[string]string{"a.conf": f.keyLine() + "\n"})
	explicit := filepath.Join(f.dir, "explicit")
	if err := os.WriteFile(explicit, []byte(f.keyLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := run(t, "verify", "-a", f.allowed, "-r", explicit,
		"-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	want := `signer public key is revoked: file="` + filepath.Join(revoked, "a.conf") + `" line=1`
	if code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d, stderr = %q, want 1 and %q", code, stderr, want)
	}
}

func TestVerifyWithoutARevokedDirectory(t *testing.T) {
	f := newFixture(t, "file")
	writeSigners(t, map[string]string{"a.conf": f.principal + " " + f.keyLine() + "\n"})

	_, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if code != 0 {
		t.Errorf("exit status = %d, want 0 (stderr: %s)", code, stderr)
	}
}

func TestVerifyFailsOnADanglingRevokedDirectory(t *testing.T) {
	f := newFixture(t, "file")
	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	target := writeRevoked(t, t.TempDir(), map[string]string{"keys.conf": f.keyLine() + "\n"})
	revoked := filepath.Join(dir, "revoked")
	if err := os.Symlink(target, revoked); err != nil {
		t.Fatal(err)
	}
	args := []string{"verify", "-a", f.allowed, "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal}
	_, stderr, code := run(t, args...)
	if code != 1 || !strings.Contains(stderr, "signer public key is revoked") {
		t.Fatalf("exit status = %d, stderr = %q, want the key revoked", code, stderr)
	}

	if err := os.Rename(target, target+".unavailable"); err != nil {
		t.Fatal(err)
	}
	_, stderr, code = run(t, args...)
	want := fmt.Sprintf("revoked directory %q: %q is a broken symlink", revoked, revoked)
	if code != 1 || !strings.Contains(stderr, want) {
		t.Errorf("exit status = %d, stderr = %q, want 1 and %q", code, stderr, want)
	}
}

func TestVerifyRevokedDirectoryWithTheSignersDirectory(t *testing.T) {
	f := newFixture(t, "file")
	signers := writeSigners(t, map[string]string{"a.conf": f.principal + " " + f.keyLine() + "\n"})
	writeRevoked(t, filepath.Dir(signers), map[string]string{"a.conf": f.keyLine() + "\n"})

	_, stderr, code := run(t, "verify", "-f", f.data, "-s", f.signature, "-n", "file", "-p", f.principal)
	if code != 1 || !strings.Contains(stderr, "signer public key is revoked") {
		t.Errorf("exit status = %d, stderr = %q, want the key revoked", code, stderr)
	}
}
