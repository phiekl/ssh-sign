// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package main

import (
	"bytes"
	"crypto/dsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/sshtest"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

func requireProgram(t *testing.T, name string) string {
	t.Helper()
	path, err := exec.LookPath(name)
	if err != nil {
		t.Skipf("%s is not installed", name)
	}
	return path
}

// requireKeyType skips unless ssh-keygen can generate keyType.
func requireKeyType(t *testing.T, keygen, keyType string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "probe")
	out, err := exec.Command(keygen, "-q", "-t", keyType, "-N", "", "-f", path).CombinedOutput()
	if err != nil {
		t.Skipf("%s cannot generate %s keys: %s", keygen, keyType, strings.TrimSpace(string(out)))
	}
}

// keygenSupportsTouchRequired probes for OpenSSH 10.7's SSHSIG changes
// using the ssh-keygen binary that runs the comparison.
func keygenSupportsTouchRequired(t *testing.T, keygen, keyLine string) bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "allowed_signers")
	writeAllowedSigner(t, path, "alice", "touch-required "+keyLine)
	_, code := runProgramStatus(t, "", keygen, "-Y", "match-principals", "-I", "alice", "-f", path)
	return code == 0
}

func runProgram(t *testing.T, stdin string, program string, args ...string) string {
	t.Helper()
	command := exec.Command(program, args...)
	command.Stdin = strings.NewReader(stdin)
	out, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("%s %v: %v: %s", program, args, err, out)
	}
	return string(out)
}

func runProgramStatus(t *testing.T, stdin string, program string, args ...string) (string, int) {
	t.Helper()
	command := exec.Command(program, args...)
	command.Stdin = strings.NewReader(stdin)
	out, err := command.CombinedOutput()
	if err == nil {
		return string(out), 0
	}
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("%s %v: %v: %s", program, args, err, out)
	}
	return string(out), exitErr.ExitCode()
}

func generateOpenSSHKey(t *testing.T, keygen, keyType, path string) string {
	t.Helper()
	args := []string{"-q", "-t", keyType, "-N", "", "-C", "interop@example.com", "-f", path}
	if keyType == "rsa" {
		args = append(args[:3], append([]string{"-b", "2048"}, args[3:]...)...)
	}
	runProgram(t, "", keygen, args...)
	publicKey, err := os.ReadFile(path + ".pub")
	if err != nil {
		t.Fatalf("reading public key: %v", err)
	}
	fields := strings.Fields(string(publicKey))
	if len(fields) < 2 {
		t.Fatalf("public key = %q, want type and blob", publicKey)
	}
	return fields[0] + " " + fields[1]
}

// dsaKeyLine returns a DSA public key, which x/crypto may no longer encode.
func dsaKeyLine(t *testing.T) string {
	t.Helper()
	var key dsa.PrivateKey
	if err := dsa.GenerateParameters(&key.Parameters, rand.Reader, dsa.L1024N160); err != nil {
		t.Fatal(err)
	}
	if err := dsa.GenerateKey(&key, rand.Reader); err != nil {
		t.Fatal(err)
	}
	return "ssh-dss " + base64.StdEncoding.EncodeToString(ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{"ssh-dss", key.P, key.Q, key.G, key.Y}))
}

// keygenReadsDSA reports whether keygen predates OpenSSH 10.0 or was built
// with DSA support.
func keygenReadsDSA(t *testing.T, keygen, line string) bool {
	t.Helper()
	path := filepath.Join(t.TempDir(), "dsa.pub")
	if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, code := runProgramStatus(t, "", keygen, "-l", "-f", path)
	return code == 0
}

// pureMLDSAKeyLine returns an ssh-mldsa-44 key as x/crypto encodes it.
func pureMLDSAKeyLine(t *testing.T) string {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}
	return "ssh-mldsa-44 " + base64.StdEncoding.EncodeToString(ssh.Marshal(struct {
		Name string
		Key  []byte
	}{"ssh-mldsa-44", key.PublicKey().Bytes()}))
}

func writeAllowedSigner(t *testing.T, path, principal, keyLine string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(principal+" "+keyLine+"\n"), 0o600); err != nil {
		t.Fatalf("writing allowed signers: %v", err)
	}
}

func startRealSSHAgent(t *testing.T) {
	t.Helper()
	agent := requireProgram(t, "ssh-agent")
	socket := filepath.Join(t.TempDir(), "agent.sock")
	out := runProgram(t, "", agent, "-a", socket, "-s")

	var pid string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "SSH_AGENT_PID=") {
			pid, _, _ = strings.Cut(strings.TrimPrefix(line, "SSH_AGENT_PID="), ";")
			break
		}
	}
	if pid == "" {
		t.Fatalf("ssh-agent output did not contain a PID: %q", out)
	}
	t.Setenv("SSH_AUTH_SOCK", socket)
	t.Setenv("SSH_AGENT_PID", pid)
	t.Cleanup(func() {
		command := exec.Command(agent, "-k")
		command.Env = os.Environ()
		_ = command.Run()
	})
}

func verifyWithOpenSSH(
	t *testing.T, keygen, allowed, signature, namespace, principal, data string,
) {
	t.Helper()
	runProgram(t, data, keygen,
		"-Y", "verify", "-f", allowed, "-I", principal, "-n", namespace, "-s", signature,
	)
}

// openSSHRefusesCA reports whether ssh-keygen -Y verify refuses a certificate
// signature for its CA signature algorithm. OpenSSH does not allow
// ssh-mldsa87-p384 CAs yet (as of openssh-portable ad8bbb130), while ssh-sign
// does. Other failures are fatal.
func openSSHRefusesCA(t *testing.T, keygen, caType, allowed, signature, principal, data string) bool {
	t.Helper()
	out, code := runProgramStatus(t, data, keygen, "-Y", "verify",
		"-f", allowed, "-I", principal, "-n", "file", "-s", signature)
	if code == 0 {
		return false
	}
	if caType != "mldsa87-p384" ||
		!strings.Contains(out, "certificate signed with disallowed algorithm "+sshsig.KeyAlgoMLDSA87P384) {
		t.Fatalf("ssh-keygen -Y verify exited %d: %s", code, out)
	}
	return true
}

func TestBidirectionalOpenSSHInterop(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	// OpenSSH 10.6 added mldsa44-ed25519, and later versions mldsa87-p384.
	for _, keyType := range []string{"ed25519", "rsa", "ecdsa", "mldsa44-ed25519", "mldsa87-p384"} {
		t.Run(keyType, func(t *testing.T) {
			if strings.HasPrefix(keyType, "mldsa") {
				requireKeyType(t, keygen, keyType)
			}
			dir := t.TempDir()
			key := filepath.Join(dir, "key")
			dataPath := filepath.Join(dir, "data")
			allowed := filepath.Join(dir, "allowed_signers")
			const data = "bidirectional interoperability\n"
			if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
				t.Fatalf("writing data: %v", err)
			}
			keyLine := generateOpenSSHKey(t, keygen, keyType, key)
			writeAllowedSigner(t, allowed, "interop@example.com", keyLine)

			runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)
			stdout, stderr, code := run(t, "verify",
				"-a", allowed, "-f", dataPath, "-s", dataPath+".sig",
				"-n", "file", "-p", "interop@example.com",
			)
			if code != 0 || !strings.Contains(stdout, "verification   = valid") {
				t.Fatalf("verifying OpenSSH signature: code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}

			runProgram(t, "", sshAdd, key)
			armored, stderr, code := run(t, "sign", "-f", dataPath, "-k", keyLine, "-n", "file")
			if code != 0 {
				t.Fatalf("signing through ssh-agent: code=%d stderr=%q", code, stderr)
			}
			ourSignature := filepath.Join(dir, "ours.sig")
			if err := os.WriteFile(ourSignature, []byte(armored), 0o600); err != nil {
				t.Fatalf("writing signature: %v", err)
			}
			verifyWithOpenSSH(t, keygen, allowed, ourSignature, "file", "interop@example.com", data)
		})
	}
}

func TestRSACertificateOpenSSHInterop(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	const data = "certificate interoperability\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	generateOpenSSHKey(t, keygen, "rsa", key)
	generateOpenSSHKey(t, keygen, "ed25519", ca)
	runProgram(t, "", keygen,
		"-q", "-s", ca, "-I", "interop", "-n", "interop@example.com", "-V", "-1m:+1h", key+".pub",
	)
	certificate, err := os.ReadFile(key + "-cert.pub")
	if err != nil {
		t.Fatalf("reading certificate: %v", err)
	}
	fields := strings.Fields(string(certificate))
	certificateLine := fields[0] + " " + fields[1]
	writeAllowedSigner(t, allowed, "interop@example.com", certificateLine)
	runProgram(t, "", sshAdd, key)

	armored, stderr, code := run(t, "sign", "-f", dataPath, "-k", certificateLine, "-n", "file")
	if code != 0 {
		t.Fatalf("certificate signing: code=%d stderr=%q", code, stderr)
	}
	signature := filepath.Join(dir, "ours.sig")
	if err := os.WriteFile(signature, []byte(armored), 0o600); err != nil {
		t.Fatalf("writing signature: %v", err)
	}
	if inspected, stderr, code := run(t, "inspect", "-s", signature); code != 0 ||
		!strings.Contains(inspected, "ssh-rsa-cert-v01@openssh.com") ||
		!strings.Contains(inspected, "rsa-sha2-512") {
		t.Fatalf("certificate signature metadata: code=%d stdout=%q stderr=%q", code, inspected, stderr)
	}
	verifyWithOpenSSH(t, keygen, allowed, signature, "file", "interop@example.com", data)

	openSSHSignature := dataPath + ".sig"
	runProgram(t, "", keygen,
		"-Y", "sign", "-f", key+"-cert.pub", "-n", "file", dataPath,
	)
	stdout, stderr, code := run(t, "verify",
		"-a", allowed, "-f", dataPath, "-s", openSSHSignature,
		"-n", "file", "-p", "interop@example.com",
	)
	if code != 0 || !strings.Contains(stdout, "verification   = valid") {
		t.Fatalf("verifying OpenSSH certificate signature: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
}

func TestSecurityKeyOpenSSHInterop(t *testing.T) {
	if os.Getenv("SSH_SIGN_TEST_SECURITY_KEY") == "" {
		t.Skip("set SSH_SIGN_TEST_SECURITY_KEY=1 with a FIDO authenticator attached")
	}
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	for _, keyType := range []string{"ed25519-sk", "ecdsa-sk"} {
		t.Run(keyType, func(t *testing.T) {
			dir := t.TempDir()
			key := filepath.Join(dir, "key")
			dataPath := filepath.Join(dir, "data")
			allowed := filepath.Join(dir, "allowed_signers")
			const data = "security-key interoperability\n"
			runProgram(t, "", keygen,
				"-q", "-t", keyType, "-O", "no-touch-required", "-N", "", "-f", key,
			)
			publicKey, err := os.ReadFile(key + ".pub")
			if err != nil {
				t.Fatalf("reading public key: %v", err)
			}
			fields := strings.Fields(string(publicKey))
			keyLine := fields[0] + " " + fields[1]
			writeAllowedSigner(t, allowed, "interop@example.com", keyLine)
			if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
				t.Fatalf("writing data: %v", err)
			}

			runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)
			if _, stderr, code := run(t, "verify",
				"-a", allowed, "-f", dataPath, "-s", dataPath+".sig",
				"-n", "file", "-p", "interop@example.com",
			); code != 0 {
				t.Fatalf("verifying OpenSSH security-key signature: code=%d stderr=%q", code, stderr)
			}

			runProgram(t, "", sshAdd, key)
			armored, stderr, code := run(t, "sign", "-f", dataPath, "-k", keyLine, "-n", "file")
			if code != 0 {
				t.Fatalf("security-key signing: code=%d stderr=%q", code, stderr)
			}
			signature := filepath.Join(dir, "ours.sig")
			if err := os.WriteFile(signature, []byte(armored), 0o600); err != nil {
				t.Fatalf("writing signature: %v", err)
			}
			verifyWithOpenSSH(t, keygen, allowed, signature, "file", "interop@example.com", data)
		})
	}
}

func TestAllowedSignersUnicodeAndControls(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)
	const data = "Unicode policy verification\n"
	for _, tt := range []struct {
		name     string
		value    string
		accepted bool
	}{
		{"accent", "Jos\u00e9", true},
		{"combining accent", "Jose\u0301", true},
		{"Chinese", "\u674e\u96f7", true},
		{"Arabic", "\u0639\u0644\u064a", true},
		{"symbol", "\U0001f511", true},
		{"nonbreaking space", "alice\u00a0smith", true},
		{"em space", "alice\u2003smith", true},
		{"escape", "alice\x1bsmith", false},
		{"DEL", "alice\x7fsmith", false},
		{"C1 control", "alice\u0085smith", false},
		{"direction override", "alice\u202esmith", false},
		{"zero width joiner", "alice\u200dsmith", false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			caseDir := t.TempDir()
			dataPath := filepath.Join(caseDir, "data")
			allowed := filepath.Join(caseDir, "allowed_signers")
			if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", tt.value, dataPath)
			line := "\"" + tt.value + "\" namespaces=\"" + tt.value + "\" " + keyLine + "\n"
			if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
				t.Fatal(err)
			}
			verifyWithOpenSSH(t, keygen, allowed, dataPath+".sig", tt.value, tt.value, data)
			_, stderr, code := run(t, "verify", "-a", allowed, "-f", dataPath,
				"-s", dataPath+".sig", "-n", tt.value, "-p", tt.value)
			if (code == 0) != tt.accepted {
				t.Fatalf("accepted = %v, want %v: %s", code == 0, tt.accepted, stderr)
			}
		})
	}
}

func TestAllowedSignersMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	const data = "allowed-signers differential test\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)
	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)

	// The signer controls the namespace; metacharacters are special only in the pattern.
	const starNamespace = "*xblocked"
	starData := filepath.Join(dir, "star-data")
	if err := os.WriteFile(starData, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", starNamespace, starData)

	tests := []struct {
		name         string
		line         string
		principal    string
		namespace    string
		ourTime      string
		openSSHTime  string
		wantAccepted bool
		// stricter marks an entry that only ssh-keygen should accept.
		stricter bool
	}{
		{
			name: "plain", line: "alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "tabs", line: "alice@example.com\t" + strings.Replace(keyLine, " ", "\t", 1),
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name:      "opaque quote and escapes in comment",
			line:      `alice@example.com ` + keyLine + ` owner "unfinished\\comment`,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "principal wildcard", line: "*@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "principal negation", line: "*@example.com,!alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "namespace wildcard", line: `alice@example.com namespaces="f*" ` + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "namespace negation", line: `alice@example.com namespaces="*,!file" ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "namespace negation over a literal star", namespace: starNamespace,
			line:      `alice@example.com namespaces="*x*,!*blocked" ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "namespace wildcard spans a literal star", namespace: starNamespace,
			line:      `alice@example.com namespaces="*blocked" ` + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name:      "inside validity window",
			line:      `alice@example.com valid-after="20260101Z",valid-before="20260201Z" ` + keyLine,
			principal: "alice@example.com", ourTime: "2026-01-15T00:00:00Z",
			openSSHTime: "20260115Z", wantAccepted: true,
		},
		{
			name: "before validity window", line: `alice@example.com valid-after="20260201Z" ` + keyLine,
			principal: "alice@example.com", ourTime: "2026-01-15T00:00:00Z",
			openSSHTime: "20260115Z", wantAccepted: false,
		},
		{
			name: "after validity window", line: `alice@example.com valid-before="20260101Z" ` + keyLine,
			principal: "alice@example.com", ourTime: "2026-01-15T00:00:00Z",
			openSSHTime: "20260115Z", wantAccepted: false,
		},

		// ssh-keygen rejects unquoted option values, including namespaces=*.
		{
			name: "unquoted option value", line: `alice@example.com namespaces=file ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "unquoted wildcard option value", line: `alice@example.com namespaces=* ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "unquoted validity option", line: `alice@example.com valid-after=20200101Z ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "empty unquoted option value", line: `alice@example.com namespaces= ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name: "empty quoted option value", line: `alice@example.com namespaces="" ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},

		// ssh-keygen ends the field at the first closing quote.
		{
			name: "quoted principal", line: `"alice@example.com" ` + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "quoted principal list", line: `"alice@example.com,bob@example.com" ` + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "spliced quoted principals", line: `"alice@example.com,bob","carol" ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},

		// Quotes must not disable exclusions.
		{
			name: "quoted negation", line: `*,!"alice@example.com" ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name:      "quoted negation of another principal",
			line:      `*,!"bob@example.com" ` + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "quoted principal escaping a quote", line: `"alice@example.com\"x" ` + keyLine,
			principal: `alice@example.com"x`, wantAccepted: false,
		},
		{
			name: "text after the closing quote", line: `"alice@example.com",bob ` + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},

		// Only OpenSSH's whitespace separates fields; U+00A0 stays in the field.
		{
			name:      "nonbreaking space after the principal",
			line:      "alice@example.com\u00a0 " + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name:      "nonbreaking space before the principal",
			line:      "\u00a0alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name:      "nonbreaking space in a validity option",
			line:      "alice@example.com valid-after=\"20200101\u00a0\" " + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},

		// ssh-keygen ignores option name case; ssh-sign requires lowercase.
		{
			name:      "uppercase option name",
			line:      `alice@example.com NAMESPACES="file" ` + keyLine,
			principal: "alice@example.com", wantAccepted: false, stricter: true,
		},

		// Reject stray CR and NUL bytes, even where ssh-keygen accepts the line.
		{
			name:      "carriage return after the principal",
			line:      "alice@example.com\r " + keyLine,
			principal: "alice@example.com", wantAccepted: false, stricter: true,
		},
		{
			name:      "carriage return before the key type",
			line:      "alice@example.com\r" + keyLine,
			principal: "alice@example.com", wantAccepted: false, stricter: true,
		},
		{
			name:      "carriage return inside the key",
			line:      "alice@example.com " + keyLine + "\rcomment",
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name:      "NUL hides a second principal",
			line:      "alice@example.com\x00,bob@example.com " + keyLine,
			principal: "bob@example.com", wantAccepted: false,
		},
		{
			name:      "NUL in an option value",
			line:      "alice@example.com namespaces=\"file,other\x00\" " + keyLine,
			principal: "alice@example.com", wantAccepted: false,
		},
		{
			name:      "NUL in the key comment",
			line:      "alice@example.com " + keyLine + " comment\x00more",
			principal: "alice@example.com", wantAccepted: false, stricter: true,
		},

		{
			name:      "principal pattern at the byte limit",
			line:      "alice,!" + strings.Repeat("x", 1022) + " " + keyLine,
			principal: "alice", wantAccepted: true,
		},
		{
			name:      "principal pattern over the byte limit",
			line:      "alice," + strings.Repeat("x", 1023) + " " + keyLine,
			principal: "alice", wantAccepted: false,
		},
		{
			name:      "namespace pattern at the byte limit",
			line:      `alice namespaces="file,` + strings.Repeat("x", 1022) + `" ` + keyLine,
			principal: "alice", wantAccepted: true,
		},
		{
			name:      "namespace pattern over the byte limit",
			line:      `alice namespaces="file,!` + strings.Repeat("x", 1023) + `" ` + keyLine,
			principal: "alice", wantAccepted: false,
		},

		// Empty pattern elements match only empty values.
		{
			name: "empty pattern in principals", line: "alice@example.com,,bob@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "empty pattern in namespaces", line: `alice@example.com namespaces="file,,x" ` + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},

		// Malformed lines must not prevent later entries from matching.
		{
			name: "cert-authority line before a usable one",
			line: "bob@example.com cert-authority " + keyLine + "\n" +
				"alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "unparseable line before a usable one",
			line: "this is not an entry\n" +
				"alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "unknown option before a usable one",
			line: `bob@example.com unknownopt="x" ` + keyLine + "\n" +
				"alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "DSA key before a usable one",
			line: "bob@example.com " + dsaKeyLine(t) + "\n" +
				"alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
		{
			name: "pure ML-DSA key before a usable one",
			line: "bob@example.com " + pureMLDSAKeyLine(t) + "\n" +
				"alice@example.com " + keyLine,
			principal: "alice@example.com", wantAccepted: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(allowed, []byte(tt.line+"\n"), 0o600); err != nil {
				t.Fatalf("writing allowed signers: %v", err)
			}
			namespace, signed := "file", dataPath
			if tt.namespace != "" {
				namespace, signed = tt.namespace, starData
			}
			ourArgs := []string{
				"verify", "-a", allowed, "-f", signed, "-s", signed + ".sig",
				"-n", namespace, "-p", tt.principal,
			}
			if tt.ourTime != "" {
				ourArgs = append(ourArgs, "-t", tt.ourTime)
			}
			_, _, ourCode := run(t, ourArgs...)

			openSSHArgs := []string{
				"-Y", "verify", "-f", allowed, "-I", tt.principal,
				"-n", namespace, "-s", signed + ".sig",
			}
			if tt.openSSHTime != "" {
				openSSHArgs = append(openSSHArgs, "-O", "verify-time="+tt.openSSHTime)
			}
			openSSHOutput, openSSHCode := runProgramStatus(t, data, keygen, openSSHArgs...)
			ourAccepted := ourCode == 0
			openSSHAccepted := openSSHCode == 0
			// Only cases marked stricter may differ from ssh-keygen.
			if wantOpenSSH := tt.wantAccepted || tt.stricter; openSSHAccepted != wantOpenSSH {
				t.Errorf("OpenSSH accepted = %v, want %v (OpenSSH output: %q)",
					openSSHAccepted, wantOpenSSH, openSSHOutput)
			}
			if ourAccepted != tt.wantAccepted {
				t.Errorf("accepted = %v, want %v", ourAccepted, tt.wantAccepted)
			}
		})
	}
}

// TestArmorMatchesOpenSSHByteForByte pins the signature file format itself:
// ed25519 signatures are deterministic, so signing the same data with the same
// key must produce exactly the bytes ssh-keygen writes.
func TestArmorMatchesOpenSSHByteForByte(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	dataPath := filepath.Join(dir, "data")
	const data = "byte-for-byte interoperability\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)

	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)
	want, err := os.ReadFile(dataPath + ".sig")
	if err != nil {
		t.Fatalf("reading OpenSSH signature: %v", err)
	}

	runProgram(t, "", sshAdd, key)
	stdout, stderr, code := run(t, "sign", "-f", dataPath, "-k", keyLine, "-n", "file")
	if code != 0 {
		t.Fatalf("signing through ssh-agent: code=%d stderr=%q", code, stderr)
	}
	if stdout != string(want) {
		t.Errorf("signature =\n%s\nwant ssh-keygen's\n%s", stdout, want)
	}
}

// TestSHA256OpenSSHInterop covers the hash algorithm ssh-keygen only uses when
// asked for it.
func TestSHA256OpenSSHInterop(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	const data = "sha256 interoperability\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)
	writeAllowedSigner(t, allowed, "interop@example.com", keyLine)

	runProgram(t, "", keygen,
		"-Y", "sign", "-f", key, "-n", "file", "-O", "hashalg=sha256", dataPath,
	)
	signature := dataPath + ".sig"

	stdout, stderr, code := run(t, "verify",
		"-a", allowed, "-f", dataPath, "-s", signature, "-n", "file", "-p", "interop@example.com",
	)
	if code != 0 || !strings.Contains(stdout, "verification   = valid") {
		t.Fatalf("verifying sha256 signature: code=%d stdout=%q stderr=%q", code, stdout, stderr)
	}
	if inspected, stderr, code := run(t, "inspect", "-s", signature); code != 0 ||
		!strings.Contains(inspected, "sha256") {
		t.Fatalf("sha256 signature metadata: code=%d stdout=%q stderr=%q", code, inspected, stderr)
	}
}

// signWithOpenSSHCertificate issues a certificate for key and signs dataPath
// with it through the agent, returning the certificate's key line and the
// signature path. Extra arguments go to ssh-keygen -s, e.g. -n and -V.
func signWithOpenSSHCertificate(
	t *testing.T, keygen, sshAdd, ca, key, dataPath, name string, extra ...string,
) (string, string) {
	t.Helper()
	args := append([]string{"-q", "-s", ca, "-I", name}, extra...)
	runProgram(t, "", keygen, append(args, key+".pub")...)
	certificate, err := os.ReadFile(key + "-cert.pub")
	if err != nil {
		t.Fatalf("reading certificate: %v", err)
	}
	fields := strings.Fields(string(certificate))
	// ssh-add loads key-cert.pub with the key, so the agent can sign with it.
	runProgram(t, "", sshAdd, "-q", key)
	signed := dataPath + "." + name
	if err := os.Link(dataPath, signed); err != nil {
		t.Fatalf("linking data: %v", err)
	}
	runProgram(t, "", keygen, "-Y", "sign", "-f", key+"-cert.pub", "-n", "file", signed)
	return fields[0] + " " + fields[1], signed + ".sig"
}

// sign -k accepts the fingerprints ssh-add -l prints. A key and its
// certificate share one, which sign refuses as ambiguous.
func TestSignByFingerprintMatchesSSHAdd(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)
	const data = "fingerprint selection test\n"
	const principal = "alice@example.com"

	fingerprintOf := func(t *testing.T, key string) string {
		t.Helper()
		fingerprint := strings.Fields(runProgram(t, "", keygen, "-lf", key+".pub"))[1]
		if listed := strings.Count(runProgram(t, "", sshAdd, "-l"), " "+fingerprint+" "); listed == 0 {
			t.Fatalf("ssh-add -l does not list %s", fingerprint)
		}
		return fingerprint
	}

	for _, keyType := range []string{"ed25519", "ecdsa", "rsa", "mldsa44-ed25519", "mldsa87-p384"} {
		t.Run(keyType, func(t *testing.T) {
			requireKeyType(t, keygen, keyType)
			dir := t.TempDir()
			key := filepath.Join(dir, "key")
			keyLine := generateOpenSSHKey(t, keygen, keyType, key)
			runProgram(t, "", sshAdd, "-q", key)
			armored, stderr, code := runWithInput(t, data, "sign", "-k", fingerprintOf(t, key))
			if code != 0 {
				t.Fatalf("sign exited %d: %s", code, stderr)
			}
			signature := filepath.Join(dir, "data.sig")
			allowed := filepath.Join(dir, "allowed_signers")
			if err := os.WriteFile(signature, []byte(armored), 0o600); err != nil {
				t.Fatal(err)
			}
			writeAllowedSigner(t, allowed, principal, keyLine)
			verifyWithOpenSSH(t, keygen, allowed, signature, "file", principal, data)
		})
	}

	t.Run("key and certificate", func(t *testing.T) {
		dir := t.TempDir()
		key := filepath.Join(dir, "key")
		ca := filepath.Join(dir, "ca")
		generateOpenSSHKey(t, keygen, "ed25519", key)
		generateOpenSSHKey(t, keygen, "ed25519", ca)
		runProgram(t, "", keygen, "-q", "-s", ca, "-I", "cert", "-n", principal, key+".pub")
		// ssh-add loads key-cert.pub with the key.
		runProgram(t, "", sshAdd, "-q", key)
		fingerprint := fingerprintOf(t, key)
		if listed := strings.Count(runProgram(t, "", sshAdd, "-l"), " "+fingerprint+" "); listed != 2 {
			t.Fatalf("ssh-add -l lists %s %d times, want 2", fingerprint, listed)
		}
		_, stderr, code := runWithInput(t, data, "sign", "-k", fingerprint)
		if code == 0 || !strings.Contains(stderr, "matches 2 agent keys") {
			t.Errorf("sign exited %d, stderr = %q, want an ambiguity error", code, stderr)
		}
	})
}

// OpenSSH releases up to 10.6 accept a CA signature with the legacy ssh-rsa
// SHA-1 algorithm. Later ones refuse it when a cert-authority entry matches,
// as ssh-sign does, but still accept the certificate elsewhere.
func TestSHA1RSACertificateMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	other := filepath.Join(dir, "other")
	ca := filepath.Join(dir, "ca")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	revoked := filepath.Join(dir, "revoked")
	const data = "SHA-1 CA signature test\n"
	const principal = "alice@example.com"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	generateOpenSSHKey(t, keygen, "ed25519", key)
	otherLine := generateOpenSSHKey(t, keygen, "ed25519", other)
	caLine := generateOpenSSHKey(t, keygen, "rsa", ca)
	certLine, certSig := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath,
		"cert", "-t", ssh.KeyAlgoRSA, "-n", principal)
	runProgram(t, "", keygen, "-Y", "sign", "-f", other, "-n", "file", dataPath)
	otherSig := dataPath + ".sig"
	writeAllowedSigner(t, allowed, principal, otherLine+"\n* cert-authority "+caLine)
	if err := os.WriteFile(revoked, []byte(certLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	_, stderr, code := run(t, "verify", "-a", allowed, "-f", dataPath, "-s", certSig, "-n", "file", "-p", principal)
	const want = `certificate signed with disallowed algorithm "ssh-rsa"`
	if code == 0 || !strings.Contains(stderr, want) {
		t.Errorf("verify exited %d, stderr = %q, want %q", code, stderr, want)
	}
	out, code := runProgramStatus(t, data, keygen, "-Y", "verify",
		"-f", allowed, "-I", principal, "-n", "file", "-s", certSig)
	if code == 0 {
		t.Logf("ssh-keygen accepts the SHA-1 CA signature")
	} else if !strings.Contains(out, "certificate signed with disallowed algorithm ssh-rsa") {
		t.Errorf("ssh-keygen -Y verify exited %d: %s", code, out)
	}

	for _, tt := range []struct {
		name    string
		ours    []string
		openSSH []string
	}{
		{
			name:    "check without a key",
			ours:    []string{"check", "-f", dataPath, "-s", certSig, "-K"},
			openSSH: []string{"-Y", "check-novalidate", "-n", "file", "-s", certSig},
		},
		{
			name: "revocation list",
			ours: []string{"verify", "-a", allowed, "-r", revoked, "-f", dataPath,
				"-s", otherSig, "-n", "file", "-p", principal},
			openSSH: []string{"-Y", "verify", "-f", allowed, "-r", revoked,
				"-I", principal, "-n", "file", "-s", otherSig},
		},
	} {
		t.Run(tt.name, func(t *testing.T) {
			runProgram(t, data, keygen, tt.openSSH...)
			if _, stderr, code := run(t, tt.ours...); code != 0 {
				t.Errorf("exited %d, stderr = %q", code, stderr)
			}
		})
	}
}

func TestMLDSACertificateMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	const mldsa, mldsa87 = "mldsa44-ed25519", "mldsa87-p384"
	for _, tt := range []struct{ subject, ca string }{
		{mldsa, "ed25519"},
		{mldsa, "rsa"},
		{mldsa, "ecdsa"},
		{mldsa, mldsa},
		{"ed25519", mldsa},
		{"rsa", mldsa},
		{"ecdsa", mldsa},
		{mldsa87, "ed25519"},
		{mldsa87, "rsa"},
		{mldsa87, "ecdsa"},
		{mldsa87, mldsa87},
		{"ed25519", mldsa87},
		{"rsa", mldsa87},
		{"ecdsa", mldsa87},
		{mldsa87, mldsa},
		{mldsa, mldsa87},
	} {
		t.Run(tt.subject+"/ca="+tt.ca, func(t *testing.T) {
			requireKeyType(t, keygen, tt.subject)
			requireKeyType(t, keygen, tt.ca)
			testMLDSACertificateInterop(t, keygen, sshAdd, tt.subject, tt.ca)
		})
	}
}

func testMLDSACertificateInterop(t *testing.T, keygen, sshAdd, subjectType, caType string) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	revoked := filepath.Join(dir, "revoked")
	const data = "ML-DSA certificate interoperability test\n"
	const principal = "mldsa-test@example.test"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	keyLine := generateOpenSSHKey(t, keygen, subjectType, key)
	caLine := generateOpenSSHKey(t, keygen, caType, ca)
	certLine, signature := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath,
		"mldsa", "-n", principal, "-V", "-1d:+1d")

	armored, stderr, code := run(t, "sign", "-k", certLine, "-f", dataPath, "-n", "file")
	if code != 0 {
		t.Fatalf("sign exited %d, stderr = %q", code, stderr)
	}
	ourSignature := filepath.Join(dir, "ours.sig")
	if err := os.WriteFile(ourSignature, []byte(armored), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, entry := range []string{"cert-authority " + caLine, certLine} {
		writeAllowedSigner(t, allowed, principal, entry)
		if openSSHRefusesCA(t, keygen, caType, allowed, ourSignature, principal, data) {
			t.Logf("ssh-keygen refuses the %s CA", caType)
		}
		stdout, stderr, code := run(t, "verify", "-a", allowed, "-f", dataPath,
			"-s", signature, "-n", "file", "-p", principal)
		if code != 0 || !strings.Contains(stdout, "verification   = valid") {
			t.Fatalf("verify exited %d, stdout = %q, stderr = %q", code, stdout, stderr)
		}
	}

	writeAllowedSigner(t, allowed, "*", "cert-authority "+caLine)
	_, _, code = run(t, "verify", "-a", allowed, "-f", dataPath, "-s", signature,
		"-n", "file", "-p", "other@example.test")
	if code != 1 {
		t.Errorf("verify with another principal exited %d, want 1", code)
	}
	for _, entry := range []struct{ key, diagnostic string }{
		{keyLine, "signer public key is revoked"},
		{caLine, "signer certificate authority is revoked"},
	} {
		if err := os.WriteFile(revoked, []byte(entry.key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		_, stderr, code := run(t, "verify", "-a", allowed, "-r", revoked,
			"-f", dataPath, "-s", signature, "-n", "file", "-p", principal)
		if code != 1 || !strings.Contains(stderr, entry.diagnostic) {
			t.Errorf("verify with revocation exited %d, stderr = %q, want %q", code, stderr, entry.diagnostic)
		}
	}
}

// Both tools report a name with a control character outside ASCII and do not
// move on to a later entry.
func TestFindPrincipalsNonASCIIControlMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)
	dir := t.TempDir()
	key, ca := filepath.Join(dir, "key"), filepath.Join(dir, "ca")
	dataPath, allowed := filepath.Join(dir, "data"), filepath.Join(dir, "allowed_signers")
	if err := os.WriteFile(dataPath, []byte("data\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	generateOpenSSHKey(t, keygen, "ed25519", key)
	caLine := generateOpenSSHKey(t, keygen, "ed25519", ca)
	const name = "alice\u0085smith"
	_, signature := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath, "cert", "-n", name+",bob")
	writeAllowedSigner(t, allowed, "a*", "cert-authority "+caLine+"\nbob cert-authority "+caLine)

	args := []string{"-Y", "find-principals", "-s", signature, "-f", allowed}
	want := runProgram(t, "", keygen, args...)
	if got, stderr, code := run(t, args...); code != 0 || got != want || want != name+"\n" {
		t.Errorf("find-principals exited %d with %q (stderr %q), ssh-keygen gives %q", code, got, stderr, want)
	}
}

func TestCertAuthorityMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	otherCA := filepath.Join(dir, "other-ca")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	const data = "cert-authority differential test\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	generateOpenSSHKey(t, keygen, "ed25519", key)
	caLine := generateOpenSSHKey(t, keygen, "ed25519", ca)
	generateOpenSSHKey(t, keygen, "ed25519", otherCA)

	const principals = "alice@example.com,bob@example.com"
	sign := func(name string, extra ...string) (string, string) {
		return signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath, name, extra...)
	}
	goodLine, good := sign("good", "-n", principals, "-V", "-1d:+1d")
	// The agent can refuse to sign with an expired or not-yet-valid certificate.
	// Exercise both cases by changing the verification time instead.
	now := time.Now().UTC()
	_, noPrincipals := sign("no-principals", "-V", "-1d:+1d")
	_, host := sign("host", "-h", "-n", principals, "-V", "-1d:+1d")
	_, starPrincipal := sign("star", "-n", "*", "-V", "-1d:+1d")
	_, foreign := signWithOpenSSHCertificate(t, keygen, sshAdd, otherCA, key, dataPath,
		"foreign", "-n", principals, "-V", "-1d:+1d")
	plain := filepath.Join(dir, "data.plain")
	if err := os.Link(dataPath, plain); err != nil {
		t.Fatalf("linking data: %v", err)
	}
	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", plain)
	plain += ".sig"
	byCA := filepath.Join(dir, "data.ca")
	if err := os.Link(dataPath, byCA); err != nil {
		t.Fatalf("linking data: %v", err)
	}
	runProgram(t, "", keygen, "-Y", "sign", "-f", ca, "-n", "file", byCA)
	byCA += ".sig"

	tests := []struct {
		name, line, principal, signature string
		wantAccepted                     bool
		verifyTime                       time.Time
		// stricter marks an entry that only ssh-keygen should accept.
		stricter bool
	}{
		{name: "listed principal", line: "alice@example.com cert-authority " + caLine,
			principal: "alice@example.com", signature: good, wantAccepted: true},
		{name: "wildcard line", line: "*@example.com cert-authority " + caLine,
			principal: "bob@example.com", signature: good, wantAccepted: true},
		{name: "principal not in the line", line: "alice@example.com cert-authority " + caLine,
			principal: "bob@example.com", signature: good},
		{name: "principal not in the certificate", line: "* cert-authority " + caLine,
			principal: "carol@example.com", signature: good},
		{name: "requested principal is not a pattern", line: "* cert-authority " + caLine,
			principal: "alice@*", signature: good},
		{name: "certificate principal is not a pattern", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: starPrincipal},
		{name: "expired certificate", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: good, verifyTime: now.Add(48 * time.Hour)},
		{name: "future certificate", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: good, verifyTime: now.Add(-48 * time.Hour)},
		{name: "no certificate principals", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: noPrincipals},
		{name: "host certificate", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: host},
		{name: "another CA", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: foreign},
		{name: "plain key signature", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: plain},
		{name: "signed by the CA key", line: "* cert-authority " + caLine,
			principal: "alice@example.com", signature: byCA},
		{name: "namespace allowed", line: `* cert-authority,namespaces="file" ` + caLine,
			principal: "alice@example.com", signature: good, wantAccepted: true},
		{name: "namespace denied", line: `* namespaces="git",cert-authority ` + caLine,
			principal: "alice@example.com", signature: good},
		{name: "entry expired", line: `* cert-authority,valid-before="20200101Z" ` + caLine,
			principal: "alice@example.com", signature: good},
		{name: "falls through to the certificate",
			line:      `* cert-authority,namespaces="git" ` + caLine + "\nalice@example.com " + goodLine,
			principal: "alice@example.com", signature: good, wantAccepted: true},
		{name: "falls through to the CA",
			line:      "carol@example.com cert-authority " + caLine + "\n* cert-authority " + caLine,
			principal: "alice@example.com", signature: good, wantAccepted: true},
		{name: "uppercase option", line: "* CERT-AUTHORITY " + caLine,
			principal: "alice@example.com", signature: good, stricter: true},
		{name: "repeated option", line: "* cert-authority,cert-authority " + caLine,
			principal: "alice@example.com", signature: good, stricter: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(allowed, []byte(tt.line+"\n"), 0o600); err != nil {
				t.Fatalf("writing allowed signers: %v", err)
			}
			ourArgs := []string{"verify", "-a", allowed, "-f", dataPath, "-s", tt.signature,
				"-n", "file", "-p", tt.principal}
			openSSHArgs := []string{"-Y", "verify", "-f", allowed, "-I", tt.principal,
				"-n", "file", "-s", tt.signature}
			if !tt.verifyTime.IsZero() {
				ourArgs = append(ourArgs, "-t", tt.verifyTime.Format(time.RFC3339))
				openSSHArgs = append(openSSHArgs, "-O", "verify-time="+tt.verifyTime.Format("20060102150405Z"))
			}
			_, _, ourCode := run(t, ourArgs...)
			openSSHOutput, openSSHCode := runProgramStatus(t, data, keygen, openSSHArgs...)
			if wantOpenSSH := tt.wantAccepted || tt.stricter; (openSSHCode == 0) != wantOpenSSH {
				t.Errorf("OpenSSH accepted = %v, want %v (OpenSSH output: %q)",
					openSSHCode == 0, wantOpenSSH, openSSHOutput)
			}
			if (ourCode == 0) != tt.wantAccepted {
				t.Errorf("accepted = %v, want %v", ourCode == 0, tt.wantAccepted)
			}
		})
	}

	// Older ssh-keygen versions list matches for each pattern in turn.
	legacy := !keygenSupportsTouchRequired(t, keygen, caLine)
	for _, tt := range []struct {
		principals, want, before107 string
	}{
		{"*", principals, principals},
		{"alice@example.com,carol@example.com", "alice@example.com", "alice@example.com"},
		{"bob*,alice*", principals, "bob@example.com,alice@example.com"},
		{"alice@example.com,*", principals, "alice@example.com," + principals},
		{"carol@example.com", "", ""},
		{"carol@example.com,,alice@example.com", "alice@example.com", ""},
		{"!alice@example.com", "", ""},
		{"!alice@example.com,*", "bob@example.com", principals},
		{"!alice@example.com,!bob@example.com,*", "", principals},
	} {
		t.Run("find-principals "+tt.principals, func(t *testing.T) {
			line := tt.principals + " cert-authority " + caLine + "\n"
			if err := os.WriteFile(allowed, []byte(line), 0o600); err != nil {
				t.Fatalf("writing allowed signers: %v", err)
			}
			stdout, _, ourCode := run(t, "verify", "-j", "-a", allowed, "-f", dataPath, "-s", good,
				"-n", "file")
			openSSHOutput, openSSHCode := runProgramStatus(t, "", keygen, "-Y", "find-principals",
				"-f", allowed, "-s", good)
			var got, found string
			if ourCode == 0 {
				result, _ := decodeJSON(t, stdout)["result"].(map[string]any)
				got, _ = result["principal"].(string)
			}
			if openSSHCode == 0 {
				found = strings.Join(strings.Fields(openSSHOutput), ",")
			}
			if got != tt.want || (ourCode == 0) != (tt.want != "") {
				t.Errorf("principals = %q, exit %d, want %q", got, ourCode, tt.want)
			}
			want := tt.want
			if legacy {
				want = tt.before107
			}
			if found != want {
				t.Errorf("OpenSSH found %q, want %q (output: %q)", found, want, openSSHOutput)
			}
		})
	}
}

func TestRevokedKeysMatchOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	other := filepath.Join(dir, "other")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	revoked := filepath.Join(dir, "revoked")
	const data = "revoked keys differential test\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)
	caLine := generateOpenSSHKey(t, keygen, "ed25519", ca)
	otherLine := generateOpenSSHKey(t, keygen, "ed25519", other)
	certLine, certSig := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath,
		"cert", "-n", "alice@example.com", "-V", "-1d:+1d", "-z", "40")
	_, renewedSig := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath,
		"renewed", "-n", "alice@example.com", "-V", "-1d:+1d", "-z", "41")
	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)
	plainSig := dataPath + ".sig"
	writeAllowedSigner(t, allowed, "alice@example.com", keyLine+"\n* cert-authority "+caLine)

	t.Run("configured and explicit KRLs", func(t *testing.T) {
		configDir := t.TempDir()
		t.Setenv("SSH_SIGN_CONFIG_DIR", configDir)
		revokedDir := writeRevoked(t, configDir, nil)
		configured := filepath.Join(revokedDir, "certificates.conf")
		explicit := filepath.Join(configDir, "extra.krl")
		for _, policy := range []struct{ path, spec string }{
			{configured, "serial: 40\n"},
			{explicit, "serial: 41\n"},
		} {
			spec := filepath.Join(t.TempDir(), "spec")
			if err := os.WriteFile(spec, []byte(policy.spec), 0o600); err != nil {
				t.Fatal(err)
			}
			runProgram(t, "", keygen, "-q", "-k", "-f", policy.path, "-s", ca+".pub", spec)
		}
		for _, tt := range []struct{ signature, source string }{
			{certSig, configured},
			{renewedSig, explicit},
		} {
			_, stderr, code := run(t, "verify", "-a", allowed, "-r", explicit,
				"-f", dataPath, "-s", tt.signature, "-n", "file", "-p", "alice@example.com")
			want := fmt.Sprintf("signer certificate is revoked: file=%q", tt.source)
			if code != 1 || !strings.Contains(stderr, want) {
				t.Errorf("verify exited %d with %q, want 1 and %q", code, stderr, want)
			}
		}
	})

	dsaLine := dsaKeyLine(t)
	legacy := !keygenSupportsTouchRequired(t, keygen, keyLine)
	tests := []struct {
		name, content string
		// revokedPlain and revokedCert report which signatures are rejected.
		revokedPlain, revokedCert bool
		// stricter marks content that only ssh-sign rejects.
		stricter bool
	}{
		{name: "empty"},
		{name: "signer key", content: keyLine + "\n", revokedPlain: true, revokedCert: true},
		{name: "certificate", content: certLine + "\n", revokedPlain: true, revokedCert: true},
		{name: "CA key", content: caLine + "\n", revokedCert: true},
		{name: "other key", content: otherLine + "\n"},
		{name: "comments and whitespace",
			content: "# revoked\n\n \t\n  # indented\n\t " + otherLine + "  lost laptop\n"},
		{name: "CRLF", content: otherLine + "\r\n" + keyLine + "\r\n", revokedPlain: true, revokedCert: true},
		{name: "no final newline", content: keyLine, revokedPlain: true, revokedCert: true},
		{name: "garbage", content: "garbage\n", revokedPlain: true, revokedCert: true},
		{name: "garbage after other key", content: otherLine + "\ngarbage\n",
			revokedPlain: true, revokedCert: true},
		{name: "type only", content: "ssh-ed25519\n", revokedPlain: true, revokedCert: true},
		// OpenSSH 10.0 stopped reading DSA keys, and none reads pure ML-DSA keys.
		{name: "DSA key", content: dsaLine + "\n", revokedPlain: true, revokedCert: true,
			stricter: keygenReadsDSA(t, keygen, dsaLine)},
		{name: "pure ML-DSA key", content: pureMLDSAKeyLine(t) + "\n", revokedPlain: true, revokedCert: true},
		{name: "no type", content: strings.Fields(otherLine)[1] + "\n",
			revokedPlain: true, revokedCert: true},
		{name: "type mismatch", content: "ssh-rsa " + strings.Fields(otherLine)[1] + "\n",
			revokedPlain: true, revokedCert: true},
		{name: "options", content: "cert-authority " + otherLine + "\n",
			revokedPlain: true, revokedCert: true},
		{name: "NUL starts a line", content: "\x00" + otherLine + "\n",
			revokedPlain: true, revokedCert: true, stricter: legacy},
		{name: "NUL in a comment", content: "# revoked\x00\n",
			revokedPlain: true, revokedCert: true, stricter: legacy},
		{name: "NUL after a key", content: otherLine + " comment\x00",
			revokedPlain: true, revokedCert: true, stricter: legacy},
	}

	check := func(t *testing.T, path string, signature string, wantRevoked, stricter bool) {
		t.Helper()
		_, _, ourCode := run(t, "verify", "-a", allowed, "-r", path, "-f", dataPath, "-s", signature,
			"-n", "file", "-p", "alice@example.com")
		openSSHOutput, openSSHCode := runProgramStatus(t, data, keygen, "-Y", "verify",
			"-f", allowed, "-r", path, "-I", "alice@example.com", "-n", "file", "-s", signature)
		if wantOpenSSH := !wantRevoked || stricter; (openSSHCode == 0) != wantOpenSSH {
			t.Errorf("OpenSSH accepted = %v, want %v (OpenSSH output: %q)",
				openSSHCode == 0, wantOpenSSH, openSSHOutput)
		}
		if (ourCode == 0) != !wantRevoked {
			t.Errorf("accepted = %v, want %v", ourCode == 0, !wantRevoked)
		}
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(revoked, []byte(tt.content), 0o600); err != nil {
				t.Fatalf("writing revoked keys: %v", err)
			}
			check(t, revoked, plainSig, tt.revokedPlain, tt.stricter)
			check(t, revoked, certSig, tt.revokedCert, tt.stricter)
		})
	}
	t.Run("missing file", func(t *testing.T) {
		check(t, filepath.Join(dir, "missing"), plainSig, true, false)
	})
	for _, tt := range []struct {
		name, spec, authority              string
		revokePlain, revokeCert, revokeNew bool
	}{
		{name: "KRL unrelated key", spec: otherLine},
		{name: "KRL signer key", spec: keyLine, revokePlain: true, revokeCert: true, revokeNew: true},
		{name: "KRL CA key", spec: caLine, revokeCert: true, revokeNew: true},
		{name: "KRL signer SHA1", spec: "sha1: " + keyLine, revokePlain: true, revokeCert: true, revokeNew: true},
		{name: "KRL CA SHA256", spec: "sha256: " + caLine, revokeCert: true, revokeNew: true},
		{name: "KRL certificate serial", spec: "serial: 40", authority: ca + ".pub", revokeCert: true},
		{name: "KRL certificate range", spec: "serial: 40-41", authority: ca + ".pub", revokeCert: true, revokeNew: true},
		{name: "KRL certificate key ID", spec: "id: cert", authority: ca + ".pub", revokeCert: true},
		{name: "KRL serial from another CA", spec: "serial: 40", authority: other + ".pub"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := filepath.Join(t.TempDir(), "spec")
			krl := filepath.Join(filepath.Dir(spec), "revoked.krl")
			if err := os.WriteFile(spec, []byte(tt.spec+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-q", "-k", "-f", krl}
			if tt.authority != "" {
				args = append(args, "-s", tt.authority)
			}
			runProgram(t, "", keygen, append(args, spec)...)
			check(t, krl, plainSig, tt.revokePlain, false)
			check(t, krl, certSig, tt.revokeCert, false)
			check(t, krl, renewedSig, tt.revokeNew, false)
		})
	}
	t.Run("KRL with reserved flags, empty sections and NUL terminators", func(t *testing.T) {
		record := func(kind byte, data []byte) []byte {
			return ssh.Marshal(struct {
				Type byte
				Data []byte
			}{kind, data})
		}
		extension := ssh.Marshal(struct {
			Name     string
			Critical bool
			Data     []byte
		}{Name: "optional@example.test\x00"})
		certificates := ssh.Marshal(struct{ CA, Reserved []byte }{})
		certificates = append(certificates, record(0x23, nil)...)
		certificates = append(certificates, record(0x23, ssh.Marshal(struct{ ID string }{"cert\x00"}))...)
		certificates = append(certificates, record(0x39, extension)...)
		header := ssh.Marshal(struct {
			Format                    uint32
			Version, Generated, Flags uint64
			Reserved, Comment         string
		}{Format: 1, Flags: 1, Comment: "comment\x00"})
		data := append([]byte("SSHKRL\n\x00"), header...)
		for _, kind := range []byte{2, 3, 5} {
			data = append(data, record(kind, nil)...)
		}
		data = append(data, record(255, extension)...)
		data = append(data, record(1, certificates)...)

		krl := filepath.Join(t.TempDir(), "revoked.krl")
		if err := os.WriteFile(krl, data, 0o600); err != nil {
			t.Fatal(err)
		}
		check(t, krl, plainSig, false, false)
		check(t, krl, certSig, true, false)
		check(t, krl, renewedSig, false, false)
	})
	// OpenSSH loads a certificate as a CA key, but it never matches a signer.
	t.Run("KRL with a certificate as CA key", func(t *testing.T) {
		blob, err := base64.StdEncoding.DecodeString(strings.Fields(certLine)[1])
		if err != nil {
			t.Fatal(err)
		}
		record := func(kind byte, data []byte) []byte {
			return ssh.Marshal(struct {
				Type byte
				Data []byte
			}{kind, data})
		}
		certificates := ssh.Marshal(struct{ CA, Reserved []byte }{CA: blob})
		certificates = append(certificates, record(0x23, ssh.Marshal(struct{ ID string }{"cert"}))...)
		header := ssh.Marshal(struct {
			Format                    uint32
			Version, Generated, Flags uint64
			Reserved, Comment         string
		}{Format: 1})
		data := append([]byte("SSHKRL\n\x00"), header...)
		data = append(data, record(1, certificates)...)

		krl := filepath.Join(t.TempDir(), "revoked.krl")
		if err := os.WriteFile(krl, data, 0o600); err != nil {
			t.Fatal(err)
		}
		check(t, krl, plainSig, false, false)
		check(t, krl, certSig, false, false)
	})
	// OpenSSH fails to load a KRL whose serial bitmap exceeds 2048 bytes.
	for _, tt := range []struct {
		name    string
		size    int
		revoked bool
	}{
		{name: "KRL largest serial bitmap", size: 2048},
		{name: "KRL oversized serial bitmap", size: 3000, revoked: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bits := make([]byte, tt.size)
			bits[0] = 1
			bitmap := ssh.Marshal(struct {
				Offset uint64
				Bits   []byte
			}{1000, bits})
			section := ssh.Marshal(struct {
				CA, Reserved []byte
				Type         byte
				Data         []byte
			}{Type: 0x22, Data: bitmap})
			header := ssh.Marshal(struct {
				Format                    uint32
				Version, Generated, Flags uint64
				Reserved, Comment         []byte
				Type                      byte
				Data                      []byte
			}{Format: 1, Type: 1, Data: section})
			krl := filepath.Join(t.TempDir(), "revoked.krl")
			if err := os.WriteFile(krl, append([]byte("SSHKRL\n\x00"), header...), 0o600); err != nil {
				t.Fatal(err)
			}
			check(t, krl, plainSig, tt.revoked, false)
			check(t, krl, certSig, tt.revoked, false)
		})
	}
}

// TestRevokedKeyTypesMatchOpenSSH revokes signers and CAs of each key type
// through text lists and KRLs.
func TestRevokedKeyTypesMatchOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	const mldsa, mldsa87 = "mldsa44-ed25519", "mldsa87-p384"
	for _, tt := range []struct{ subject, ca string }{
		{"ecdsa", "ecdsa"},
		{"rsa", "rsa"},
		{"ecdsa", "rsa"},
		{mldsa, mldsa},
		{mldsa, "ed25519"},
		{"ed25519", mldsa},
		{mldsa87, mldsa87},
		{mldsa87, "ed25519"},
		{"ed25519", mldsa87},
	} {
		t.Run(tt.subject+"/ca="+tt.ca, func(t *testing.T) {
			requireKeyType(t, keygen, tt.subject)
			requireKeyType(t, keygen, tt.ca)
			testRevokedKeyType(t, keygen, sshAdd, tt.subject, tt.ca)
		})
	}
}

func testRevokedKeyType(t *testing.T, keygen, sshAdd, subjectType, caType string) {
	t.Helper()
	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	const data = "revoked key types differential test\n"
	const principal = "alice@example.com"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	keyLine := generateOpenSSHKey(t, keygen, subjectType, key)
	caLine := generateOpenSSHKey(t, keygen, caType, ca)
	certLine, certSig := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath,
		"cert", "-n", principal, "-V", "-1d:+1d", "-z", "40")
	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)
	plainSig := dataPath + ".sig"
	writeAllowedSigner(t, allowed, principal, keyLine+"\n* cert-authority "+caLine)
	caRefused := openSSHRefusesCA(t, keygen, caType, allowed, certSig, principal, data)

	check := func(t *testing.T, path, signature string, wantRevoked bool) {
		t.Helper()
		_, stderr, ourCode := run(t, "verify", "-a", allowed, "-r", path, "-f", dataPath,
			"-s", signature, "-n", "file", "-p", principal)
		openSSHOutput, openSSHCode := runProgramStatus(t, data, keygen, "-Y", "verify",
			"-f", allowed, "-r", path, "-I", principal, "-n", "file", "-s", signature)
		// ssh-keygen refuses such a CA whatever the revocations.
		openSSHRefused := caRefused && signature == certSig
		if !openSSHRefused && (openSSHCode == 0) != !wantRevoked {
			t.Errorf("%s: OpenSSH accepted = %v, want %v (OpenSSH output: %q)",
				filepath.Base(signature), openSSHCode == 0, !wantRevoked, openSSHOutput)
		}
		if (ourCode == 0) != !wantRevoked || (wantRevoked && !strings.Contains(stderr, " is revoked: ")) {
			t.Errorf("%s: accepted = %v, want %v (stderr: %q)",
				filepath.Base(signature), ourCode == 0, !wantRevoked, stderr)
		}
	}

	for _, tt := range []struct {
		name, content             string
		revokedPlain, revokedCert bool
	}{
		{name: "text signer key", content: keyLine, revokedPlain: true, revokedCert: true},
		{name: "text certificate", content: certLine, revokedPlain: true, revokedCert: true},
		{name: "text CA key", content: caLine, revokedCert: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "revoked")
			if err := os.WriteFile(path, []byte(tt.content+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			check(t, path, plainSig, tt.revokedPlain)
			check(t, path, certSig, tt.revokedCert)
		})
	}
	for _, tt := range []struct {
		name, spec, authority     string
		revokedPlain, revokedCert bool
	}{
		{name: "KRL signer key", spec: keyLine, revokedPlain: true, revokedCert: true},
		{name: "KRL CA key", spec: caLine, revokedCert: true},
		{name: "KRL signer SHA1", spec: "sha1: " + keyLine, revokedPlain: true, revokedCert: true},
		{name: "KRL CA SHA256", spec: "sha256: " + caLine, revokedCert: true},
		{name: "KRL certificate serial", spec: "serial: 40", authority: ca + ".pub", revokedCert: true},
		{name: "KRL certificate key ID", spec: "id: cert", authority: ca + ".pub", revokedCert: true},
		{name: "KRL serial from another CA", spec: "serial: 40", authority: key + ".pub"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			spec := filepath.Join(t.TempDir(), "spec")
			krl := filepath.Join(filepath.Dir(spec), "revoked.krl")
			if err := os.WriteFile(spec, []byte(tt.spec+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			args := []string{"-q", "-k", "-f", krl}
			if tt.authority != "" {
				args = append(args, "-s", tt.authority)
			}
			runProgram(t, "", keygen, append(args, spec)...)
			check(t, krl, plainSig, tt.revokedPlain)
			check(t, krl, certSig, tt.revokedCert)
		})
	}
}

// rawKey is a public key with a fixed encoding.
type rawKey struct {
	keyType string
	blob    []byte
}

func (k rawKey) Type() string                      { return k.keyType }
func (k rawKey) Marshal() []byte                   { return k.blob }
func (rawKey) Verify([]byte, *ssh.Signature) error { return errors.New("not a signer") }

// TestCertificateEncodingMatchesOpenSSH swaps re-encoded and forged
// certificates into an OpenSSH signature; the signed data does not cover the
// public key.
func TestCertificateEncodingMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	ca := filepath.Join(dir, "ca")
	dataPath := filepath.Join(dir, "data")
	allowed := filepath.Join(dir, "allowed_signers")
	revoked := filepath.Join(dir, "revoked")
	const data = "certificate encoding differential test\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)
	caLine := generateOpenSSHKey(t, keygen, "ed25519", ca)
	certLine, certSig := signWithOpenSSHCertificate(t, keygen, sshAdd, ca, key, dataPath,
		"cert", "-n", "alice@example.com", "-V", "-1d:+1d")

	caPEM, err := os.ReadFile(ca)
	if err != nil {
		t.Fatalf("reading CA key: %v", err)
	}
	caSigner, err := ssh.ParsePrivateKey(caPEM)
	if err != nil {
		t.Fatalf("parsing CA key: %v", err)
	}
	armored, err := os.ReadFile(certSig)
	if err != nil {
		t.Fatalf("reading signature: %v", err)
	}
	sig, err := sshsig.SignatureRead(bytes.NewReader(armored))
	if err != nil {
		t.Fatalf("reading signature: %v", err)
	}
	original := sig.PublicKey.Marshal()
	cert, err := sshsig.CertificateDetails(sig.PublicKey)
	if err != nil || cert == nil {
		t.Fatalf("CertificateDetails() = %v, %v", cert, err)
	}

	// Encode the empty permit-pty payload as an encoded empty string.
	extensions := func(ptyPayload string) []byte {
		var tuples []byte
		for _, name := range slices.Sorted(maps.Keys(cert.Extensions)) {
			payload := cert.Extensions[name]
			if name == "permit-pty" {
				payload = ptyPayload
			}
			tuples = append(tuples, ssh.Marshal(struct{ N, P string }{name, payload})...)
		}
		return ssh.Marshal(struct{ B []byte }{tuples})
	}
	sigField := ssh.Marshal(struct{ B []byte }{ssh.Marshal(cert.Signature)})
	signed := original[:len(original)-len(sigField)]
	reencoded := bytes.Replace(signed, extensions(""), extensions("\x00\x00\x00\x00"), 1)
	if bytes.Equal(reencoded, signed) {
		t.Fatal("permit-pty extension not found")
	}
	tampered := append(slices.Clone(reencoded), sigField...)
	resig, err := caSigner.Sign(rand.Reader, reencoded)
	if err != nil {
		t.Fatalf("re-signing: %v", err)
	}
	resigned := append(slices.Clone(reencoded), ssh.Marshal(struct{ B []byte }{ssh.Marshal(resig)})...)

	writeSig := func(name string, blob []byte) string {
		sig.PublicKey = rawKey{keyType: cert.Type(), blob: blob}
		path := filepath.Join(dir, name+".sig")
		if err := os.WriteFile(path, sshsig.Armor(sig), 0o600); err != nil {
			t.Fatalf("writing signature: %v", err)
		}
		return path
	}
	lineOf := func(blob []byte) string {
		return cert.Type() + " " + base64.StdEncoding.EncodeToString(blob)
	}
	tamperedSig := writeSig("tampered", tampered)
	resignedSig := writeSig("resigned", resigned)
	resignWith := func(name string, change func(*ssh.Certificate)) string {
		changed := *cert
		change(&changed)
		if err := changed.SignCert(rand.Reader, caSigner); err != nil {
			t.Fatalf("re-signing: %v", err)
		}
		return writeSig(name, changed.Marshal())
	}
	withPrincipals := func(n int) func(*ssh.Certificate) {
		return func(c *ssh.Certificate) {
			c.ValidPrincipals = []string{"alice@example.com"}
			for i := 1; i < n; i++ {
				c.ValidPrincipals = append(c.ValidPrincipals, fmt.Sprintf("user%d@example.com", i))
			}
		}
	}
	maxPrincipalsSig := resignWith("256-principals", withPrincipals(256))
	tooManyPrincipalsSig := resignWith("257-principals", withPrincipals(257))
	nulKeyIDSig := resignWith("nul-key-id", func(c *ssh.Certificate) { c.KeyId = "cert\x00x" })
	nulPrincipalSig := resignWith("nul-principal", func(c *ssh.Certificate) {
		c.ValidPrincipals = append(c.ValidPrincipals, "bob\x00x")
	})
	// OpenSSH drops a final NUL byte, so this key ID is "cert".
	trailingNULSig := resignWith("trailing-nul", func(c *ssh.Certificate) {
		c.KeyId = "cert\x00"
		c.ValidPrincipals = []string{"alice@example.com\x00"}
	})
	krlSpec := filepath.Join(dir, "krl-spec")
	if err := os.WriteFile(krlSpec, []byte("id: cert\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	runProgram(t, "", keygen, "-q", "-k", "-f", krlSpec+".krl", "-s", ca+".pub", krlSpec)
	keyIDKRL, err := os.ReadFile(krlSpec + ".krl")
	if err != nil {
		t.Fatal(err)
	}

	// A forged revoked certificate names another key under the CA's signature.
	forged := *cert
	forged.Key, _, _, _, err = ssh.ParseAuthorizedKey(
		[]byte(generateOpenSSHKey(t, keygen, "ed25519", filepath.Join(dir, "other"))))
	if err != nil {
		t.Fatalf("parsing other key: %v", err)
	}
	forgedLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(&forged)))

	tests := []struct {
		name, allowed, revoked, signature string
		wantAccepted                      bool
	}{
		{name: "original", allowed: "* cert-authority " + caLine, signature: certSig, wantAccepted: true},
		{name: "re-encoded without re-signing", allowed: "* cert-authority " + caLine,
			signature: tamperedSig},
		{name: "re-encoded and re-signed", allowed: "* cert-authority " + caLine,
			signature: resignedSig, wantAccepted: true},
		{name: "re-encoded entry matches itself", allowed: "alice@example.com " + lineOf(resigned),
			signature: resignedSig, wantAccepted: true},
		{name: "re-encoded entry differs from the original",
			allowed: "alice@example.com " + certLine, signature: resignedSig},
		{name: "256 principals", allowed: "* cert-authority " + caLine,
			signature: maxPrincipalsSig, wantAccepted: true},
		{name: "257 principals", allowed: "* cert-authority " + caLine,
			signature: tooManyPrincipalsSig},
		{name: "NUL in the key ID", allowed: "* cert-authority " + caLine, signature: nulKeyIDSig},
		{name: "NUL in a principal", allowed: "* cert-authority " + caLine, signature: nulPrincipalSig},
		{name: "trailing NULs", allowed: "alice@example.com cert-authority " + caLine,
			signature: trailingNULSig, wantAccepted: true},
		{name: "trailing NUL in a revoked key ID", allowed: "* cert-authority " + caLine,
			revoked: string(keyIDKRL), signature: trailingNULSig},
		{name: "forged revoked certificate", allowed: "* cert-authority " + caLine,
			revoked: forgedLine + "\n", signature: certSig},
		{name: "forged revoked certificate, plain key", allowed: "alice@example.com " + keyLine,
			revoked: forgedLine + "\n", signature: filepath.Join(dir, "plain.sig")},
	}
	plainData := filepath.Join(dir, "plain")
	if err := os.WriteFile(plainData, []byte(data), 0o600); err != nil {
		t.Fatalf("writing data: %v", err)
	}
	runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", plainData)
	if err := os.Rename(plainData+".sig", filepath.Join(dir, "plain.sig")); err != nil {
		t.Fatal(err)
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(allowed, []byte(tt.allowed+"\n"), 0o600); err != nil {
				t.Fatalf("writing allowed signers: %v", err)
			}
			ourArgs := []string{"verify", "-a", allowed, "-f", dataPath, "-s", tt.signature,
				"-n", "file", "-p", "alice@example.com"}
			openSSHArgs := []string{"-Y", "verify", "-f", allowed, "-I", "alice@example.com",
				"-n", "file", "-s", tt.signature}
			if tt.revoked != "" {
				if err := os.WriteFile(revoked, []byte(tt.revoked), 0o600); err != nil {
					t.Fatalf("writing revoked keys: %v", err)
				}
				ourArgs = append(ourArgs, "-r", revoked)
				openSSHArgs = append(openSSHArgs, "-r", revoked)
			}
			_, ourErr, ourCode := run(t, ourArgs...)
			openSSHOutput, openSSHCode := runProgramStatus(t, data, keygen, openSSHArgs...)
			if (openSSHCode == 0) != tt.wantAccepted {
				t.Errorf("OpenSSH accepted = %v, want %v (OpenSSH output: %q)",
					openSSHCode == 0, tt.wantAccepted, openSSHOutput)
			}
			if (ourCode == 0) != tt.wantAccepted {
				t.Errorf("accepted = %v, want %v (stderr: %q)", ourCode == 0, tt.wantAccepted, ourErr)
			}
		})
	}
}

// TestMLDSA87P384EncodingMatchesOpenSSH compares how both tools read the
// P-384 half of ssh-mldsa87-p384 keys and signatures.
func TestMLDSA87P384EncodingMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	requireKeyType(t, keygen, "mldsa87-p384")

	dir := t.TempDir()
	key := filepath.Join(dir, "key")
	dataPath := filepath.Join(dir, "data")
	const data = "ML-DSA-87 encoding differential test\n"
	if err := os.WriteFile(dataPath, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	keyLine := generateOpenSSHKey(t, keygen, "mldsa87-p384", key)

	// Find a signature where r or s needs a zero byte to stay positive.
	var sig *sshsig.Signature
	var mldsaSig []byte
	var ec struct{ R, S *big.Int }
	var highBit *big.Int
	for range 20 {
		runProgram(t, "", keygen, "-Y", "sign", "-f", key, "-n", "file", dataPath)
		armored, err := os.ReadFile(dataPath + ".sig")
		if err != nil {
			t.Fatal(err)
		}
		os.Remove(dataPath + ".sig")
		if sig, err = sshsig.SignatureRead(bytes.NewReader(armored)); err != nil {
			t.Fatal(err)
		}
		mldsaSig = sig.Signature.Blob[:mldsa.MLDSA87SignatureSize]
		if err := ssh.Unmarshal(sig.Signature.Blob[len(mldsaSig):], &ec); err != nil {
			t.Fatal(err)
		}
		if ec.R.BitLen()%8 == 0 || ec.S.BitLen()%8 == 0 {
			highBit = ec.R
			if ec.R.BitLen()%8 != 0 {
				highBit = ec.S
			}
			break
		}
	}
	if highBit == nil {
		t.Fatal("no signature with a high bit set in r or s")
	}
	n := elliptic.P384().Params().N
	str := func(b []byte) []byte { return ssh.Marshal(struct{ B []byte }{b}) }
	mpint := func(i *big.Int) []byte { return ssh.Marshal(struct{ I *big.Int }{i}) }
	padTo := func(i *big.Int, size int) []byte { return str(i.FillBytes(make([]byte, size))) }
	// replace re-encodes r or s, whichever is old.
	replace := func(old *big.Int, encoded []byte) []byte {
		r, s := mpint(ec.R), mpint(ec.S)
		if old == ec.R {
			r = encoded
		} else {
			s = encoded
		}
		return slices.Concat(mldsaSig, r, s)
	}
	signatures := map[string][]byte{
		"as signed":       sig.Signature.Blob,
		"padded r":        replace(ec.R, str(append([]byte{0, 0}, ec.R.Bytes()...))),
		"padded s":        replace(ec.S, str(append([]byte{0, 0}, ec.S.Bytes()...))),
		"r of 2049 bytes": replace(ec.R, padTo(ec.R, 2049)),
		"r of 2050 bytes": replace(ec.R, padTo(ec.R, 2050)),
		"n - s":           replace(ec.S, mpint(new(big.Int).Sub(n, ec.S))),
		"unpadded":        replace(highBit, str(highBit.Bytes())),
		"r + n":           replace(ec.R, mpint(new(big.Int).Add(ec.R, n))),
		"zero r":          replace(ec.R, str(nil)),
		"trailing byte":   slices.Concat(sig.Signature.Blob, []byte{0}),
		"missing s":       slices.Concat(mldsaSig, mpint(ec.R)),
		"short ml-dsa":    sig.Signature.Blob[1:],
		"only ml-dsa sig": mldsaSig,
	}
	for name, blob := range signatures {
		t.Run("signature/"+name, func(t *testing.T) {
			sig.Signature.Blob = blob
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".sig")
			if err := os.WriteFile(path, sshsig.Armor(sig), 0o600); err != nil {
				t.Fatal(err)
			}
			_, openssh := runProgramStatus(t, data, keygen,
				"-Y", "check-novalidate", "-n", "file", "-s", path)
			_, _, ours := run(t, "check", "-f", dataPath, "-s", path, "-K")
			if (openssh == 0) != (ours == 0) || (name == "as signed" && ours != 0) {
				t.Errorf("ssh-keygen exited %d, ssh-sign %d", openssh, ours)
			}
		})
	}

	blob, err := base64.StdEncoding.DecodeString(strings.Fields(keyLine)[1])
	if err != nil {
		t.Fatal(err)
	}
	var wire struct {
		Name string
		Key  []byte
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		t.Fatal(err)
	}
	mldsaKey := wire.Key[:mldsa.MLDSA87PublicKeySize]
	var point struct{ P []byte }
	if err := ssh.Unmarshal(wire.Key[len(mldsaKey):], &point); err != nil {
		t.Fatal(err)
	}
	p := point.P
	odd := p[len(p)-1] & 1
	offCurve := slices.Clone(p)
	offCurve[len(offCurve)-1] ^= 1
	keyWith := func(inner ...[]byte) []byte {
		return ssh.Marshal(struct {
			Name string
			Key  []byte
		}{wire.Name, slices.Concat(append([][]byte{mldsaKey}, inner...)...)})
	}
	keys := map[string][]byte{
		"as generated":   blob,
		"compressed":     keyWith(str(append([]byte{2 + odd}, p[1:49]...))),
		"hybrid":         keyWith(str(append([]byte{6 + odd}, p[1:]...))),
		"off curve":      keyWith(str(offCurve)),
		"infinity":       keyWith(str([]byte{0})),
		"empty point":    keyWith(str(nil)),
		"padded point":   keyWith(str(append([]byte{0}, p...))),
		"short point":    keyWith(str(p[:len(p)-1])),
		"trailing":       keyWith(str(p), []byte{0}),
		"missing point":  keyWith(),
		"trailing outer": slices.Concat(blob, []byte{0, 0, 0, 0}),
	}
	mldsaKey = mldsaKey[1:]
	keys["short ml-dsa"] = keyWith(str(p))
	for name, blob := range keys {
		t.Run("key/"+name, func(t *testing.T) {
			line := wire.Name + " " + base64.StdEncoding.EncodeToString(blob)
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-")+".pub")
			if err := os.WriteFile(path, []byte(line+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			_, openssh := runProgramStatus(t, "", keygen, "-l", "-f", path)
			_, err := sshsig.ParsePublicKeyLine(line)
			if (openssh == 0) != (err == nil) || (name == "as generated" && err != nil) {
				t.Errorf("ssh-keygen -l exited %d, ParsePublicKeyLine() error = %v", openssh, err)
			}
		})
	}
}

// rsaSHA512Signer signs with rsa-sha2-512, which an RSA certificate signer
// does not select by itself.
type rsaSHA512Signer struct{ ssh.AlgorithmSigner }

func (s rsaSHA512Signer) Sign(random io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(random, data, ssh.KeyAlgoRSASHA512)
}

// TestSmallRSAKeysMatchOpenSSH compares RSA keys under OpenSSH's 1024-bit
// minimum. GODEBUG lets Go use such keys. ssh-sign must refuse them itself.
func TestSmallRSAKeysMatchOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	t.Setenv("GODEBUG", "rsa1024min=0")

	dir := t.TempDir()
	const data = "small RSA key differential test\n"
	const principal = "alice@example.com"
	dataPath := filepath.Join(dir, "data")
	write := func(name, content string) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	write("data", data)
	rsaSigner := func(bits int) ssh.Signer {
		t.Helper()
		key, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		return signer
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	alice, err := ssh.NewSignerFromKey(edKey)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(dir, "ca")
	caLine := generateOpenSSHKey(t, keygen, "ed25519", ca)
	caPEM, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	edCA, err := ssh.ParsePrivateKey(caPEM)
	if err != nil {
		t.Fatal(err)
	}
	small, small1023, rsa1024 := rsaSigner(768), rsaSigner(1023), rsaSigner(1024)
	line := func(pk ssh.PublicKey) string {
		return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	}
	certify := func(key ssh.PublicKey, authority ssh.Signer) *ssh.Certificate {
		t.Helper()
		cert := &ssh.Certificate{Key: key, CertType: ssh.UserCert, KeyId: "cert", Serial: 40,
			ValidPrincipals: []string{principal}, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, authority); err != nil {
			t.Fatal(err)
		}
		return cert
	}
	// sshsig.Sign applies no key policy, unlike sign.
	sign := func(name string, signer ssh.Signer) string {
		t.Helper()
		sig, err := sshsig.Sign(strings.NewReader(data), signer, sshsig.HashSHA512, "file")
		if err != nil {
			t.Fatal(err)
		}
		return write(name, string(sshsig.Armor(sig)))
	}
	smallCA, err := ssh.NewSignerWithAlgorithms(small.(ssh.AlgorithmSigner), []string{ssh.KeyAlgoRSASHA512})
	if err != nil {
		t.Fatal(err)
	}
	smallCert, err := ssh.NewCertSigner(certify(small.PublicKey(), edCA), small)
	if err != nil {
		t.Fatal(err)
	}
	dsaCA, err := sshtest.NewDSASigner()
	if err != nil {
		t.Fatal(err)
	}
	fromDSA := certify(small.PublicKey(), dsaCA)
	fromSmallCA := certify(alice.PublicKey(), smallCA)
	fromSmallCASigner, err := ssh.NewCertSigner(fromSmallCA, alice)
	if err != nil {
		t.Fatal(err)
	}
	aliceSig := sign("alice.sig", alice)
	aliceLine := principal + " " + line(alice.PublicKey())
	smallLine := principal + " " + line(small.PublicKey())

	record := func(kind byte, data []byte) []byte {
		return ssh.Marshal(struct {
			Type byte
			Data []byte
		}{kind, data})
	}
	krl := func(name string, kind byte, section []byte) string {
		header := ssh.Marshal(struct {
			Format                    uint32
			Version, Generated, Flags uint64
			Reserved, Comment         string
		}{Format: 1})
		return write(name, "SSHKRL\n\x00"+string(header)+string(record(kind, section)))
	}
	smallCASection := ssh.Marshal(struct{ CA, Reserved []byte }{CA: small.PublicKey().Marshal()})
	smallCASection = append(smallCASection, record(0x23, ssh.Marshal(struct{ ID string }{"other"}))...)

	type smallRSACase struct {
		name, allowed, signature, revoked string
		accept                            bool
		// stderr is part of ssh-sign's refusal.
		stderr string
		// since10_3 marks a label OpenSSH before 10.3 does not know.
		since10_3 bool
	}
	tests := []smallRSACase{
		{name: "1024-bit signer", allowed: principal + " " + line(rsa1024.PublicKey()),
			signature: sign("rsa1024.sig", rsa1024), accept: true},
		{name: "1023-bit signer", allowed: principal + " " + line(small1023.PublicKey()),
			signature: sign("small1023.sig", small1023), stderr: "RSA key size 1023 is below the minimum of 1024"},
		{name: "768-bit signer", allowed: smallLine,
			signature: sign("small.sig", small), stderr: "RSA key size 768 is below the minimum of 1024"},
		{name: "certificate of a 768-bit key", allowed: "* cert-authority " + caLine,
			signature: sign("small_cert.sig", rsaSHA512Signer{smallCert.(ssh.AlgorithmSigner)}),
			stderr:    "RSA key size 768 is below the minimum of 1024"},
		{name: "certificate from a 768-bit CA", allowed: "* cert-authority " + line(small.PublicKey()),
			signature: sign("small_ca.sig", fromSmallCASigner),
			stderr:    "certificate CA key: RSA key size 768 is below the minimum of 1024"},
		// ssh-keygen skips the entry as an invalid key.
		{name: "768-bit entry before the signer", allowed: smallLine + "\n" + aliceLine,
			signature: aliceSig, accept: true},
		{name: "768-bit entry after the signer", allowed: aliceLine + "\n" + smallLine,
			signature: aliceSig, accept: true},
		// ssh-keygen skips keys refused for their length in a text list.
		{name: "text list with a 768-bit key", allowed: aliceLine, signature: aliceSig,
			revoked: write("revoked_small", line(small.PublicKey())+"\n"), accept: true},
		{name: "text list with a certificate of a 768-bit key", allowed: aliceLine, signature: aliceSig,
			revoked: write("revoked_small_cert", line(smallCert.PublicKey())+"\n"), accept: true},
		// ssh-keygen reads the declared type before the key.
		{name: "text list with a 768-bit certificate of an unknown type", allowed: aliceLine,
			signature: aliceSig, stderr: "unknown key type",
			revoked: write("revoked_small_cert_unknown",
				"ssh-unknown "+strings.Fields(line(smallCert.PublicKey()))[1]+"\n")},
		// ssh-keygen reads the subject key before the CA key.
		{name: "text list with a certificate of a 768-bit key from a DSA CA", allowed: aliceLine,
			signature: aliceSig, accept: true,
			revoked: write("revoked_small_cert_dsa", line(fromDSA)+"\n")},
		{name: "text list with a certificate from a 768-bit CA", allowed: aliceLine, signature: aliceSig,
			revoked: write("revoked_small_ca", line(fromSmallCA)+"\n"),
			stderr:  "certificate CA key: RSA key size 768 is below the minimum of 1024"},
		// OpenSSH keeps explicit KRL keys as opaque blobs.
		{name: "KRL with a 768-bit key", allowed: aliceLine, signature: aliceSig,
			revoked: krl("small_key.krl", 2, ssh.Marshal(struct{ Key []byte }{small.PublicKey().Marshal()})),
			accept:  true},
		{name: "KRL with a 768-bit CA", allowed: aliceLine, signature: aliceSig,
			revoked: krl("small_ca.krl", 1, smallCASection),
			stderr:  "RSA key size 768 is below the minimum of 1024"},
	}
	// ssh-keygen compares a known declared type with the key's only after
	// skipping a key refused for its length.
	for i, label := range []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512, ssh.CertAlgoRSASHA256v01, ssh.CertAlgoRSASHA512v01,
		"webauthn-sk-ecdsa-sha2-nistp256@openssh.com", "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com",
	} {
		since10_3 := label == "webauthn-sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
		tests = append(tests, smallRSACase{name: "text list with a 768-bit certificate named " + label,
			allowed: aliceLine, signature: aliceSig, accept: true, since10_3: since10_3,
			revoked: write(fmt.Sprintf("revoked_small_cert_label%d", i),
				label+" "+strings.Fields(line(smallCert.PublicKey()))[1]+"\n")},
			smallRSACase{name: "text list with a 768-bit key named " + label,
				allowed: aliceLine, signature: aliceSig, accept: true, since10_3: since10_3,
				revoked: write(fmt.Sprintf("revoked_small_label%d", i),
					label+" "+strings.Fields(line(small.PublicKey()))[1]+"\n")})
	}
	// ssh-keygen checks the length right after decoding e and n, and refuses
	// a malformed e or n first.
	e, n := big.NewInt(65537).Bytes(), append([]byte{0}, small.PublicKey().(ssh.CryptoPublicKey).CryptoPublicKey().(*rsa.PublicKey).N.Bytes()...)
	var certFields struct {
		Name  string
		Nonce []byte
		E, N  *big.Int
		Rest  []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(smallCert.PublicKey().Marshal(), &certFields); err != nil {
		t.Fatal(err)
	}
	badType := append([]byte{}, certFields.Rest...)
	badType[8+3] = 3 // serial (8 bytes), then the uint32 type
	rsaFields := func(name string, cert bool, e, n, rest []byte) []byte {
		blob := ssh.Marshal(struct{ Name string }{name})
		if cert {
			blob = append(blob, ssh.Marshal(struct{ Nonce []byte }{certFields.Nonce})...)
		}
		blob = append(blob, ssh.Marshal(struct{ E, N []byte }{e, n})...)
		return append(blob, rest...)
	}
	for i, tt := range []struct {
		name, label string
		blob        []byte
		accept      bool
	}{
		{"key with trailing data", ssh.KeyAlgoRSA, rsaFields(ssh.KeyAlgoRSA, false, e, n, []byte("junk")), true},
		{"key encoded as rsa-sha2-256", ssh.KeyAlgoRSA, rsaFields(ssh.KeyAlgoRSASHA256, false, e, n, nil), true},
		{"certificate of type 3", ssh.CertAlgoRSAv01, rsaFields(ssh.CertAlgoRSAv01, true, e, n, badType), true},
		{"certificate encoded as rsa-sha2-512", ssh.CertAlgoRSAv01,
			rsaFields(ssh.CertAlgoRSASHA512v01, true, e, n, certFields.Rest), true},
		{"certificate with a negative exponent", ssh.CertAlgoRSAv01,
			rsaFields(ssh.CertAlgoRSAv01, true, []byte{0x81, 0, 1}, n, certFields.Rest), false},
		{"key with an overlong exponent", ssh.KeyAlgoRSA,
			rsaFields(ssh.KeyAlgoRSA, false, append(make([]byte, 2049), e...), n, nil), false},
		{"key with a negative modulus", ssh.KeyAlgoRSA, rsaFields(ssh.KeyAlgoRSA, false, e, n[1:], nil), false},
	} {
		row := smallRSACase{name: "text list with a 768-bit " + tt.name, allowed: aliceLine,
			signature: aliceSig, accept: tt.accept,
			revoked: write(fmt.Sprintf("revoked_rsa_fields%d", i),
				tt.label+" "+base64.StdEncoding.EncodeToString(tt.blob)+"\n")}
		if !tt.accept {
			row.stderr = "failed parsing revoked keys"
		}
		tests = append(tests, row)
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			allowed := write("allowed_signers", tt.allowed+"\n")
			ourArgs := []string{"verify", "-a", allowed, "-f", dataPath, "-s", tt.signature,
				"-n", "file", "-p", principal}
			openSSHArgs := []string{"-Y", "verify", "-f", allowed, "-I", principal,
				"-n", "file", "-s", tt.signature}
			if tt.revoked != "" {
				ourArgs = append(ourArgs, "-r", tt.revoked)
				openSSHArgs = append(openSSHArgs, "-r", tt.revoked)
			}
			_, stderr, ourCode := run(t, ourArgs...)
			openSSHOutput, openSSHCode := runProgramStatus(t, data, keygen, openSSHArgs...)
			if (openSSHCode == 0) != tt.accept && !(tt.since10_3 && openSSHCode != 0) {
				t.Errorf("OpenSSH accepted = %v, want %v (output: %q)", openSSHCode == 0, tt.accept, openSSHOutput)
			}
			if (ourCode == 0) != tt.accept || !strings.Contains(stderr, tt.stderr) {
				t.Errorf("accepted = %v, want %v (stderr: %q, want %q)", ourCode == 0, tt.accept, stderr, tt.stderr)
			}
			if tt.revoked != "" {
				return
			}
			_, stderr, ourCode = run(t, "check", "-K", "-f", dataPath, "-s", tt.signature)
			openSSHOutput, openSSHCode = runProgramStatus(t, data, keygen,
				"-Y", "check-novalidate", "-n", "file", "-s", tt.signature)
			wantCheck := tt.accept || tt.signature == aliceSig
			if (openSSHCode == 0) != wantCheck {
				t.Errorf("OpenSSH check accepted = %v, want %v (output: %q)", openSSHCode == 0, wantCheck, openSSHOutput)
			}
			if (ourCode == 0) != wantCheck || !strings.Contains(stderr, tt.stderr) {
				t.Errorf("check accepted = %v, want %v (stderr: %q, want %q)", ourCode == 0, wantCheck, stderr, tt.stderr)
			}
		})
	}
}

// TestSecurityKeyRequirements uses real authenticator signatures. The SSHSIG
// signed data stays the same when the key is presented in a user certificate.
func TestSecurityKeyRequirements(t *testing.T) {
	const data = "hello\n"
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	caLine := sshsig.PublicKeyString(ca.PublicKey())
	for _, tt := range []struct {
		name, armored, options, critical string
		direct, fallback                 bool
		wantError                        string
	}{
		{name: "default", armored: sshtest.SKNoTouch},
		{name: "missing touch", armored: sshtest.SKNoTouch, options: "touch-required", wantError: "user presence"},
		{name: "touch", armored: sshtest.SKTouched, options: "touch-required"},
		{name: "no touch", armored: sshtest.SKNoTouch, options: "no-touch-required"},
		{name: "missing verification", armored: sshtest.SKTouched, options: "verify-required", wantError: "user verification"},
		{name: "no verification", armored: sshtest.SKTouched, options: "no-verify-required"},
		{name: "both", armored: sshtest.SKVerified, options: "touch-required,verify-required"},
		{name: "CA requires touch", armored: sshtest.SKNoTouch, options: "cert-authority,touch-required", wantError: "user presence"},
		{name: "certificate requires verification", armored: sshtest.SKTouched, options: "cert-authority",
			critical: "verify-required", wantError: "user verification"},
		{name: "entry cannot waive certificate requirement", armored: sshtest.SKTouched,
			options: "cert-authority,no-verify-required", critical: "verify-required", wantError: "user verification"},
		{name: "verified certificate", armored: sshtest.SKVerified, options: "cert-authority", critical: "verify-required"},
		{name: "direct certificate", armored: sshtest.SKTouched, direct: true, critical: "verify-required"},
		{name: "unsupported critical option", armored: sshtest.SKVerified, options: "cert-authority",
			critical: "force-command", wantError: "unsupported critical option"},
		{name: "later entry", armored: sshtest.SKNoTouch, options: "touch-required", fallback: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			sig, err := sshsig.SignatureRead(strings.NewReader(tt.armored))
			if err != nil {
				t.Fatal(err)
			}
			key := sshsig.PublicKeyString(sig.PublicKey)
			if tt.direct || strings.Contains(tt.options, "cert-authority") {
				cert := &ssh.Certificate{
					Key: sig.PublicKey, CertType: ssh.UserCert,
					ValidPrincipals: []string{"alice"}, ValidBefore: ssh.CertTimeInfinity,
				}
				if tt.critical != "" {
					cert.CriticalOptions = map[string]string{tt.critical: ""}
				}
				if err := sshtest.SignCert(cert, ca); err != nil {
					t.Fatal(err)
				}
				sig.PublicKey = cert
				key = caLine
				if tt.direct {
					key = sshsig.PublicKeyString(cert)
				}
			}
			dir := t.TempDir()
			allowed, signature := filepath.Join(dir, "allowed"), filepath.Join(dir, "sig")
			if err := os.WriteFile(signature, sshsig.Armor(sig), 0o600); err != nil {
				t.Fatal(err)
			}
			entry := tt.options + " " + key
			if tt.fallback {
				entry += "\nalice " + key
			}
			writeAllowedSigner(t, allowed, "alice", entry)
			file := filepath.Join(dir, "data")
			if err := os.WriteFile(file, []byte(data), 0o600); err != nil {
				t.Fatal(err)
			}
			out, stderr, code := run(t, "verify", "-j", "-a", allowed, "-s", signature,
				"-p", "alice", "-n", "file", "-f", file)
			result, _ := decodeJSON(t, out)["result"].(map[string]any)
			if (code == 0) != (tt.wantError == "") || !strings.Contains(out, tt.wantError) ||
				result["verification"] != "valid" {
				t.Errorf("verify exited %d, stdout = %q, stderr = %q, want error %q", code, out, stderr, tt.wantError)
			}
			find := []string{"-Y", "find-principals", "-s", signature, "-f", allowed}
			found, stderr, code := run(t, find...)
			wantFound := tt.critical != "force-command"
			if (code == 0) != wantFound || wantFound && found != "alice\n" {
				t.Errorf("find-principals exited %d, stdout = %q, stderr = %q", code, found, stderr)
			}
			t.Run("OpenSSH", func(t *testing.T) {
				keygen := requireProgram(t, "ssh-keygen")
				if !keygenSupportsTouchRequired(t, keygen, caLine) {
					t.Skip("ssh-keygen lacks OpenSSH 10.7 security key options")
				}
				out, code := runProgramStatus(t, data, keygen, "-Y", "verify", "-f", allowed,
					"-s", signature, "-I", "alice", "-n", "file")
				if (code == 0) != (tt.wantError == "") {
					t.Errorf("ssh-keygen -Y verify exited %d: %s", code, out)
				}
				out, code = runProgramStatus(t, "", keygen, find...)
				if (code == 0) != wantFound || wantFound && out != found {
					t.Errorf("ssh-keygen -Y find-principals exited %d: %s", code, out)
				}
			})
		})
	}
}
