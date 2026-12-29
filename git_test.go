// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// gitRepo is a repository whose Git commands use only its own configuration.
type gitRepo struct {
	git, dir, tmp, allowed string
}

func newGitRepo(t *testing.T) *gitRepo {
	t.Helper()
	root := t.TempDir()
	r := &gitRepo{
		git:     requireProgram(t, "git"),
		dir:     filepath.Join(root, "repo"),
		tmp:     filepath.Join(root, "tmp"),
		allowed: filepath.Join(root, "allowed_signers"),
	}
	for _, dir := range []string{r.dir, r.tmp} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// An inherited variable such as GIT_DIR would redirect the commands to
	// another repository.
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, "GIT_") {
			t.Setenv(name, "") // Restores the variable after the test.
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("TMPDIR", r.tmp)
	r.run(t, "init", "-q")
	for key, value := range map[string]string{
		"user.name":                  "Alice",
		"user.email":                 "alice@example.com",
		"gpg.format":                 "ssh",
		"gpg.ssh.program":            binary,
		"gpg.ssh.allowedSignersFile": r.allowed,
	} {
		r.run(t, "config", key, value)
	}
	return r
}

func (r *gitRepo) try(t *testing.T, args ...string) (string, int) {
	t.Helper()
	return runProgramStatus(t, "", r.git, append([]string{"-C", r.dir}, args...)...)
}

func (r *gitRepo) run(t *testing.T, args ...string) string {
	t.Helper()
	out, code := r.try(t, args...)
	if code != 0 {
		t.Fatalf("git %v exited %d: %s", args, code, out)
	}
	return out
}

func (r *gitRepo) allow(t *testing.T, lines string) {
	t.Helper()
	if err := os.WriteFile(r.allowed, []byte(lines+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// signature returns Git's view of the signature on HEAD using program: the
// status, signer, key, fingerprint and trust level.
func (r *gitRepo) signature(t *testing.T, program string, config ...string) string {
	t.Helper()
	args := []string{"-c", "gpg.ssh.program=" + program}
	for _, c := range config {
		args = append(args, "-c", c)
	}
	return strings.TrimSpace(r.run(t, append(args, "log", "-1", "--format=%G?|%GS|%GK|%GF|%GT")...))
}

// checkNoSignatureFiles fails if signing left files behind. Git itself leaves
// .git_signing_key_tmp* files, as of 2.47.
func (r *gitRepo) checkNoSignatureFiles(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(r.tmp)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), ".git_signing_key_tmp") {
			t.Errorf("temporary file %q left behind", e.Name())
		}
	}
}

func TestGitSigning(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)

	for _, keyType := range []string{"ed25519", "rsa", "ecdsa", "mldsa44-ed25519", "mldsa87-p384"} {
		t.Run(keyType, func(t *testing.T) {
			requireKeyType(t, keygen, keyType)
			r := newGitRepo(t)
			key := filepath.Join(t.TempDir(), "key")
			keyLine := generateOpenSSHKey(t, keygen, keyType, key)
			runProgram(t, "", sshAdd, "-q", key)
			r.allow(t, "alice@example.com "+keyLine)

			for name, signingKey := range map[string]string{
				"file": key + ".pub", "literal": "key::" + keyLine,
			} {
				r.run(t, "config", "user.signingkey", signingKey)
				r.run(t, "commit", "-q", "-S", "--allow-empty", "-m", name)
				r.run(t, "tag", "-s", "-m", name, name)
				r.checkNoSignatureFiles(t)

				got, want := r.signature(t, binary), r.signature(t, keygen)
				if !strings.HasPrefix(want, "G|alice@example.com|SHA256:") {
					t.Fatalf("%s: signature with ssh-keygen = %q, want a good one", name, want)
				}
				if got != want {
					t.Errorf("%s: signature = %q, ssh-keygen gives %q", name, got, want)
				}
				for _, verify := range [][]string{{"verify-commit", "HEAD"}, {"verify-tag", name}} {
					got := r.run(t, verify...)
					want := r.run(t, append([]string{"-c", "gpg.ssh.program=" + keygen}, verify...)...)
					if got != want {
						t.Errorf("%s: git %v = %q, want %q", name, verify, got, want)
					}
				}
			}
		})
	}
}

// TestGitVerificationMatchesOpenSSH compares what Git reports for a commit
// under various allowed signers files.
func TestGitVerificationMatchesOpenSSH(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	sshAdd := requireProgram(t, "ssh-add")
	startRealSSHAgent(t)
	r := newGitRepo(t)
	dir := t.TempDir()
	key, ca := filepath.Join(dir, "key"), filepath.Join(dir, "ca")
	keyLine := generateOpenSSHKey(t, keygen, "ed25519", key)
	caLine := generateOpenSSHKey(t, keygen, "ed25519", ca)
	runProgram(t, "", keygen, "-q", "-s", ca, "-I", "cert",
		"-n", "alice@example.com,bob@example.com", key+".pub")
	// ssh-add loads key-cert.pub with the key.
	runProgram(t, "", sshAdd, "-q", key)
	revoked := filepath.Join(dir, "revoked")
	if err := os.WriteFile(revoked, []byte(keyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	r.run(t, "commit", "-q", "-S"+key+".pub", "--allow-empty", "-m", "key")
	r.run(t, "branch", "key")
	r.run(t, "commit", "-q", "-S"+key+"-cert.pub", "--allow-empty", "-m", "certificate")
	r.run(t, "branch", "certificate")

	// A commit whose contents no longer match its signature.
	raw := r.run(t, "cat-file", "commit", "key")
	tamperedFile := filepath.Join(dir, "commit")
	if err := os.WriteFile(tamperedFile, []byte(strings.Replace(raw, "\n\nkey\n", "\n\nother\n", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run(t, "branch", "tampered", strings.TrimSpace(r.run(t, "hash-object", "-t", "commit", "-w", tamperedFile)))

	for _, tt := range []struct {
		name, branch, allowed, status, config string
		legacyOrder                           bool
	}{
		{name: "exact", branch: "key", allowed: "alice@example.com " + keyLine, status: "G"},
		{name: "pattern", branch: "key", allowed: "*@example.com " + keyLine, status: "G"},
		{name: "pattern list", branch: "key", allowed: "bob@example.com,alice@example.com " + keyLine, status: "G"},
		{name: "leading empty pattern", branch: "key", allowed: ",alice@example.com " + keyLine, status: "U"},
		{name: "unknown key", branch: "key", allowed: "alice@example.com " + caLine, status: "U"},
		{name: "namespace", branch: "key", allowed: `alice@example.com namespaces="git" ` + keyLine, status: "G"},
		{name: "other namespace", branch: "key", allowed: `alice@example.com namespaces="file" ` + keyLine, status: "B"},
		{name: "expired", branch: "key", allowed: `alice@example.com valid-before="20200101Z" ` + keyLine, status: "U"},
		{name: "not yet valid", branch: "key", allowed: `alice@example.com valid-after="20990101Z" ` + keyLine, status: "U"},
		{name: "in validity window", branch: "key",
			allowed: `alice@example.com valid-after="20200101Z",valid-before="20990101Z" ` + keyLine, status: "G"},
		{name: "tampered", branch: "tampered", allowed: "alice@example.com " + keyLine, status: "B"},
		{name: "tampered, unknown key", branch: "tampered", allowed: "alice@example.com " + caLine, status: "B"},
		{name: "revoked", branch: "key", allowed: "alice@example.com " + keyLine, status: "B",
			config: "gpg.ssh.revocationFile=" + revoked},
		{name: "certificate authority", branch: "certificate",
			allowed: "*@example.com cert-authority " + caLine, status: "G"},
		{name: "certificate principal order", branch: "certificate",
			allowed: "bob*,alice* cert-authority " + caLine, status: "G", legacyOrder: true},
		{name: "certificate for other principal", branch: "certificate",
			allowed: "carol@example.com cert-authority " + caLine, status: "U"},
		{name: "certificate of revoked key", branch: "certificate",
			allowed: "*@example.com cert-authority " + caLine, status: "B",
			config: "gpg.ssh.revocationFile=" + revoked},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r.allow(t, tt.allowed)
			r.run(t, "checkout", "-q", tt.branch)
			var config []string
			if tt.config != "" {
				config = append(config, tt.config)
			}
			want := r.signature(t, keygen, config...)
			if !strings.HasPrefix(want, tt.status+"|") {
				t.Errorf("signature with ssh-keygen = %q, want status %s", want, tt.status)
			}
			if tt.legacyOrder && !keygenSupportsTouchRequired(t, keygen, keyLine) {
				// Before 10.7 the pattern order selected Bob.
				want = strings.Replace(want, "|bob@example.com|", "|alice@example.com|", 1)
			}
			if got := r.signature(t, binary, config...); got != want {
				t.Errorf("signature = %q, ssh-keygen gives %q", got, want)
			}

			exit := func(program string) int {
				args := []string{"-c", "gpg.ssh.program=" + program}
				if tt.config != "" {
					args = append(args, "-c", tt.config)
				}
				_, code := r.try(t, append(args, "verify-commit", "HEAD")...)
				return code
			}
			if got, want := exit(binary), exit(keygen); got != want {
				t.Errorf("git verify-commit exited %d, %d with ssh-keygen", got, want)
			}
		})
	}
}

func TestGitLocalVerifyTime(t *testing.T) {
	r := newGitRepo(t)
	key := startAgent(t)
	t.Setenv("GIT_COMMITTER_DATE", "2022-10-13T23:59:52Z")
	r.run(t, "commit", "-q", "-Skey::"+key, "--allow-empty", "-m", "signed")

	for _, zone := range []string{"<-05>5", "America/New_York"} {
		t.Run(zone, func(t *testing.T) {
			if zone == "America/New_York" {
				if _, err := time.LoadLocation(zone); err != nil {
					t.Skipf("time zone %q is unavailable: %v", zone, err)
				}
			}
			t.Setenv("TZ", zone)
			// Git supplies local wall time. Reading it as UTC would put
			// this commit before the expiry time.
			r.allow(t, `alice valid-before="20221013220000Z" `+key)
			if got := r.signature(t, binary); !strings.HasPrefix(got, "U|") {
				t.Errorf("expired signer = %q, want unknown", got)
			}
			r.allow(t, `alice valid-after="20221013235951Z",valid-before="20221013235953Z" `+key)
			r.run(t, "verify-commit", "HEAD")

			// Local policy timestamps must use the same zone as Git.
			r.allow(t, `alice valid-before="20221013210000" `+key)
			r.run(t, "verify-commit", "HEAD")
		})
	}
}

func TestGitUnixEpoch(t *testing.T) {
	r := newGitRepo(t)
	key := startAgent(t)
	t.Setenv("GIT_COMMITTER_DATE", "@0 +0000")
	t.Setenv("GIT_AUTHOR_DATE", "@0 +0000")
	r.run(t, "commit", "-q", "-Skey::"+key, "--allow-empty", "-m", "epoch")
	r.allow(t, "alice@example.com "+key)
	r.run(t, "verify-commit", "HEAD")

	// Git 2.47 passes an empty argument in place of -Overify-time
	// before -r. The revocation file must still be read.
	revoked := filepath.Join(t.TempDir(), "revoked")
	if err := os.WriteFile(revoked, []byte(key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run(t, "config", "gpg.ssh.revocationFile", revoked)
	out, code := r.try(t, "verify-commit", "HEAD")
	if code == 0 || !strings.Contains(out, "signer public key is revoked") {
		t.Errorf("verify-commit exited %d: %q, want a revoked key", code, out)
	}

	r.allow(t, "other@example.com "+otherKeyLine)
	if got := r.signature(t, binary); !strings.HasPrefix(got, "U|") {
		t.Errorf("signature = %q, want an unknown signer", got)
	}
}

func TestGitConfiguredSigningKeys(t *testing.T) {
	r := newGitRepo(t)
	key := startAgent(t)
	r.allow(t, "alice@example.com "+key)
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	if err != nil {
		t.Fatal(err)
	}
	r.run(t, "config", "user.signingkey", "@ssh-sign")
	for _, ref := range []string{key, ssh.FingerprintSHA256(pk), "work"} {
		writeConfig(t, "[sign]\nkey = "+ref+"\n[alias]\nwork = "+key+"\n")
		r.run(t, "commit", "-q", "-S", "--allow-empty", "-m", "signed")
		r.run(t, "verify-commit", "HEAD")
	}

	writeConfig(t, "[alias]\nwork = "+key+"\n")
	r.run(t, "commit", "-q", "-S@ssh-sign:work", "--allow-empty", "-m", "override")
	r.run(t, "verify-commit", "HEAD")
	for ref, want := range map[string]string{
		"@ssh-sign":         "missing sign.key",
		"@ssh-sign:missing": "unknown signing key alias",
		"@ssh-sign:":        "unknown signing key alias",
	} {
		out, code := r.try(t, "commit", "-q", "-S"+ref, "--allow-empty", "-m", "invalid")
		if code == 0 || !strings.Contains(out, want) {
			t.Errorf("signing with %q exited %d: %s, want %q", ref, code, out, want)
		}
	}
}

func TestGitConfiguredSigners(t *testing.T) {
	r := newGitRepo(t)
	key := startAgent(t)
	signers := writeSigners(t, map[string]string{
		"personal.conf": "alice@example.com " + key,
		"work.conf":     "alice@work.example " + key,
		"other.conf":    "other@example.com " + otherKeyLine,
	})
	dir := filepath.Dir(signers)
	if err := os.WriteFile(filepath.Join(dir, "config"), []byte("[alias]\nwork = "+key+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.run(t, "config", "user.signingkey", "@ssh-sign:work")
	r.run(t, "commit", "-q", "-S", "--allow-empty", "-m", "signed")
	r.run(t, "tag", "-s", "-m", "release", "release")
	for ref, principal := range map[string]string{
		"@ssh-sign":               "alice@example.com",
		"@ssh-sign:work":          "alice@work.example",
		"@ssh-sign:other,work":    "alice@work.example",
		"@ssh-sign:work,personal": "alice@work.example",
		"@ssh-sign:personal,work": "alice@example.com",
	} {
		r.run(t, "config", "gpg.ssh.allowedSignersFile", ref)
		r.run(t, "verify-commit", "HEAD")
		r.run(t, "verify-tag", "release")
		if got := r.signature(t, binary); !strings.HasPrefix(got, "G|"+principal+"|") {
			t.Errorf("signature with %q = %q, want %s", ref, got, principal)
		}
	}
	for _, names := range []string{"other", "", "work,", "work,,personal", "../work", "work,missing"} {
		r.run(t, "config", "gpg.ssh.allowedSignersFile", "@ssh-sign:"+names)
		if out, code := r.try(t, "verify-commit", "HEAD"); code == 0 {
			t.Errorf("verified with %q: %s", names, out)
		}
	}
	writeRevoked(t, dir, map[string]string{"keys.conf": key})
	r.run(t, "config", "gpg.ssh.allowedSignersFile", "@ssh-sign:work")
	if out, code := r.try(t, "verify-tag", "release"); code == 0 || !strings.Contains(out, "signer public key is revoked") {
		t.Errorf("verify-tag exited %d: %s, want revoked key", code, out)
	}
}

func TestGitLogUnknownSigner(t *testing.T) {
	r := newGitRepo(t)
	key := startAgent(t)
	r.run(t, "commit", "-q", "-Skey::"+key, "--allow-empty", "-m", "signed")
	r.allow(t, "other@example.com "+otherKeyLine)
	writeSigners(t, map[string]string{
		"personal.conf": "other@example.com " + otherKeyLine,
		"work.conf":     "other@work.example " + otherKeyLine,
	})

	want := "ssh-sign: no allowed signers entry matches this signing key"
	for _, ref := range []string{r.allowed, "@ssh-sign"} {
		out := r.run(t, "-c", "gpg.ssh.allowedSignersFile="+ref, "log", "-1", "--show-signature", "--format=%G?")
		if !strings.Contains(out, "\n"+want+"\n") || !strings.HasSuffix(out, "U\n") {
			t.Errorf("git log with %q = %q, want %q and status U", ref, out, want)
		}
	}
}

func TestGitWithoutAllowedSigners(t *testing.T) {
	r := newGitRepo(t)
	key := startAgent(t)
	r.run(t, "commit", "-q", "-Skey::"+key, "--allow-empty", "-m", "signed")
	// Git mistakes "usage:" anywhere in stderr for an outdated ssh-keygen.
	r.run(t, "config", "gpg.ssh.allowedSignersFile", "usage:missing")
	out, code := r.try(t, "verify-commit", "HEAD")
	if code == 0 || !strings.Contains(out, "failed to open allowed signers file") || strings.Contains(out, "usage:") {
		t.Errorf("verify-commit exited %d: %q, want the missing file error", code, out)
	}

	r.run(t, "config", "gpg.ssh.allowedSignersFile", "@ssh-sign")

	want := `missing allowed signers: add *.conf files to "` + writeSigners(t, nil) + `"`
	if out, code := r.try(t, "verify-commit", "HEAD"); code == 0 || !strings.Contains(out, want) {
		t.Errorf("verify-commit exited %d: %q, want %q", code, out, want)
	}
}

// Configured revocations apply to Git too, unlike with ssh-keygen.
func TestGitAppliesConfiguredRevocations(t *testing.T) {
	r := newGitRepo(t)
	keyLine := startAgent(t)
	r.allow(t, "alice@example.com "+keyLine)
	r.run(t, "config", "user.signingkey", "key::"+keyLine)
	r.run(t, "commit", "-q", "-S", "--allow-empty", "-m", "signed")
	r.run(t, "verify-commit", "HEAD")

	dir := t.TempDir()
	t.Setenv("SSH_SIGN_CONFIG_DIR", dir)
	if err := os.Mkdir(filepath.Join(dir, "revoked"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "revoked", "keys.conf"), []byte(keyLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, code := r.try(t, "verify-commit", "HEAD")
	if code == 0 || !strings.Contains(out, "signer public key is revoked") {
		t.Errorf("git verify-commit exited %d: %q, want a revoked key", code, out)
	}

	t.Setenv("HOME", "")
	out, code = r.try(t, "verify-commit", "HEAD")
	if code == 0 || !strings.Contains(out, "signer public key is revoked") {
		t.Errorf("git verify-commit without HOME exited %d: %q, want a revoked key", code, out)
	}
}

// Git hooks, for example, run with GIT_DIR set, which overrides git -C.
func TestGitRepoIgnoresEnvironment(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "outside")
	t.Setenv("GIT_DIR", outside)
	t.Setenv("GIT_WORK_TREE", t.TempDir())
	r := newGitRepo(t)
	if _, err := os.Stat(outside); !os.IsNotExist(err) {
		t.Errorf("Git used the repository in GIT_DIR (%v)", err)
	}
	if _, err := os.Stat(filepath.Join(r.dir, ".git")); err != nil {
		t.Errorf("Git did not create the test repository: %v", err)
	}
}

func TestGitSigningErrors(t *testing.T) {
	keygen := requireProgram(t, "ssh-keygen")
	key := filepath.Join(t.TempDir(), "key")
	generateOpenSSHKey(t, keygen, "ed25519", key)

	for _, tt := range []struct {
		name, signingKey, want string
	}{
		{"private key", key, "contains a private key"},
		{"not in agent", key + ".pub", "no key matched"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			r := newGitRepo(t)
			startAgent(t)
			r.run(t, "config", "user.signingkey", tt.signingKey)
			out, code := r.try(t, "commit", "-q", "-S", "--allow-empty", "-m", "signed")
			if code == 0 || !strings.Contains(out, tt.want) {
				t.Errorf("git commit exited %d: %q, want %q", code, out, tt.want)
			}
			// Git says this, hiding the cause, when stderr contains "usage:".
			if strings.Contains(out, "is needed for ssh signing") {
				t.Errorf("git commit printed %q, want ssh-sign's error", out)
			}
			r.checkNoSignatureFiles(t)
		})
	}
}

func TestKeygenSign(t *testing.T) {
	keyLine := startAgent(t)
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	data := write("data", "hello\n")
	key := write("key.pub", "# comment\n\n"+keyLine+" alice\n")

	stdout, stderr, code := run(t, "-Y", "sign", "-n", "git", "-f", key, "-U", data)
	if code != 0 || stdout != "" || stderr != "" {
		t.Fatalf("code=%d stdout=%q stderr=%q, want silent success", code, stdout, stderr)
	}
	signature, err := os.ReadFile(data + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	want, _, _ := run(t, "sign", "-n", "git", "-k", keyLine, "-f", data)
	if string(signature) != want {
		t.Errorf("signature = %q, want sign's output %q", signature, want)
	}

	// An existing signature is neither replaced nor removed.
	_, stderr, code = run(t, "-Y", "sign", "-n", "git", "-f", key, data)
	if code != 1 || !strings.Contains(stderr, "file exists") {
		t.Errorf("code=%d stderr=%q, want an existing file error", code, stderr)
	}
	if after, err := os.ReadFile(data + ".sig"); err != nil || string(after) != string(signature) {
		t.Errorf("existing signature changed to %q (%v)", after, err)
	}

	for name, content := range map[string]string{
		"empty": "", "comments": "# none\n\n", "invalid": "ssh-ed25519 AAAA\n",
	} {
		t.Run(name, func(t *testing.T) {
			other := write("other", "hello\n")
			_, stderr, code := run(t, "-Y", "sign", "-n", "git", "-f", write(name+".pub", content), other)
			if code != 1 || !strings.Contains(stderr, "public key file") {
				t.Errorf("code=%d stderr=%q, want a public key file error", code, stderr)
			}
			if _, err := os.Stat(other + ".sig"); !os.IsNotExist(err) {
				t.Errorf("signature file exists after failure (%v)", err)
			}
		})
	}
}

// The signature belongs next to the data file even when cleaning the path
// lexically would name another directory.
func TestKeygenSignThroughSymlink(t *testing.T) {
	keyLine := startAgent(t)
	root := t.TempDir()
	dir := filepath.Join(root, "real")
	if err := os.MkdirAll(filepath.Join(dir, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "sub"), filepath.Join(root, "link")); err != nil {
		t.Skipf("cannot create a symlink: %v", err)
	}
	key := filepath.Join(root, "key.pub")
	for path, content := range map[string]string{
		filepath.Join(dir, "data"): "hello\n", key: keyLine + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// filepath.Join would clean this path.
	data := root + "/link/../data"
	signature := filepath.Join(dir, "data.sig")

	_, stderr, code := run(t, "-Y", "sign", "-n", "git", "-f", key, data)
	if code != 0 {
		t.Fatalf("code=%d stderr=%q, want success", code, stderr)
	}
	if _, err := os.Stat(filepath.Join(root, "data.sig")); !os.IsNotExist(err) {
		t.Errorf("signature file exists in the wrong directory (%v)", err)
	}
	if err := os.Remove(signature); err != nil {
		t.Errorf("no signature file next to the data: %v", err)
	}

	// The sandbox must allow removal from the same directory. Another agent
	// lacks the key, which fails after the sandbox starts.
	startAgent(t)
	_, stderr, code = run(t, "-Y", "sign", "-n", "git", "-f", key, data)
	if code != 1 || !strings.Contains(stderr, "no key matched") {
		t.Errorf("code=%d stderr=%q, want a missing key error", code, stderr)
	}
	if _, err := os.Stat(signature); !os.IsNotExist(err) {
		t.Errorf("signature file exists after failure (%v)", err)
	}
}

// blockingAgent reports a signing request and waits for test cleanup.
type blockingAgent struct {
	agent.Agent
	signing chan struct{}
	release <-chan struct{}
}

func (a blockingAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	close(a.signing)
	<-a.release
	return a.Agent.Sign(key, data)
}

// An interrupted signature, such as a declined touch, leaves no file behind.
func TestKeygenSignInterrupted(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no Unix signals")
	}
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			// Under nohup or a background shell the test may inherit
			// an ignored signal. Install a handler so exec resets it
			// to the default in the child, then restore the test's state.
			if signal.Ignored(sig) {
				signal.Notify(make(chan os.Signal, 1), sig)
				defer signal.Ignore(sig)
			}
			testKeygenSignInterrupted(t, sig, "")
		})
	}
	for sig, name := range map[os.Signal]string{
		syscall.SIGINT: "INT", syscall.SIGHUP: "HUP", syscall.SIGTERM: "TERM",
	} {
		t.Run("ignored "+sig.String(), func(t *testing.T) {
			testKeygenSignInterrupted(t, sig, name)
		})
	}
}

// testKeygenSignInterrupted sends sig during signing. If ignored is nonempty,
// the shell ignores that signal by name before starting ssh-sign.
func testKeygenSignInterrupted(t *testing.T, sig os.Signal, ignored string) {
	_, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: private}); err != nil {
		t.Fatal(err)
	}
	public, err := ssh.NewPublicKey(private.Public())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	listener, err := net.Listen("unix", filepath.Join(dir, "agent.sock"))
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	signing := make(chan struct{})
	release := make(chan struct{})
	releaseAgent := sync.OnceFunc(func() { close(release) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		if conn, err := listener.Accept(); err == nil {
			defer func() { _ = conn.Close() }()
			_ = agent.ServeAgent(blockingAgent{keyring, signing, release}, conn)
		}
	}()
	defer func() {
		_ = listener.Close()
		releaseAgent()
		<-done
	}()
	t.Setenv("SSH_AUTH_SOCK", listener.Addr().String())

	data, key := filepath.Join(dir, "data"), filepath.Join(dir, "key.pub")
	for path, content := range map[string][]byte{
		data: []byte("hello\n"), key: ssh.MarshalAuthorizedKey(public),
	} {
		if err := os.WriteFile(path, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{binary, "-Y", "sign", "-n", "git", "-f", key, data}
	if ignored != "" {
		args = append([]string{"sh", "-c", `trap "" "$0" && exec "$@"`, ignored}, args...)
	}
	command := exec.Command(args[0], args[1:]...)
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if command.ProcessState == nil {
			_ = command.Process.Kill()
			_ = command.Wait()
		}
	}()
	timer := time.AfterFunc(10*time.Second, func() { _ = command.Process.Kill() })
	defer timer.Stop()
	select {
	case <-signing:
	case <-time.After(10 * time.Second):
		t.Fatal("the agent was not asked to sign")
	}
	if err := command.Process.Signal(sig); err != nil {
		t.Fatal(err)
	}
	// Go keeps SIGINT and SIGHUP ignored if the parent ignored them.
	// SIGTERM still interrupts signing and requires cleanup.
	if ignored != "" && sig != syscall.SIGTERM {
		releaseAgent()
		if err := command.Wait(); err != nil {
			t.Errorf("exit = %v, want success", err)
		}
		if _, err := os.Stat(data + ".sig"); err != nil {
			t.Errorf("no signature file after an ignored signal: %v", err)
		}
		return
	}
	if err := command.Wait(); err == nil || command.ProcessState.ExitCode() != 1 {
		t.Errorf("exit = %v, want status 1", err)
	}
	if _, err := os.Stat(data + ".sig"); !os.IsNotExist(err) {
		t.Errorf("signature file exists after an interrupt (%v)", err)
	}
}

func TestKeygenUsageErrors(t *testing.T) {
	for _, tt := range []struct {
		name, want string
		args       []string
	}{
		{"no operation", "missing operation", nil},
		{"unsupported operation", `unsupported operation "match-principals"`, []string{"match-principals"}},
		{"unsupported option", "unsupported option -q", []string{"sign", "-q"}},
		{"option of another operation", "unsupported option -I", []string{"sign", "-I", "alice"}},
		{"missing value", "option -n requires a value", []string{"sign", "-n"}},
		{"empty value", "option -n requires a value", []string{"sign", "-n", ""}},
		{"repeated option", "option -n given more than once", []string{"sign", "-n", "git", "-n", "file"}},
		{"missing option", "missing option -f", []string{"sign", "-n", "git", "data"}},
		{"missing file", "expected one file to sign", []string{"sign", "-n", "git", "-f", "key.pub"}},
		{"several files", "expected one file to sign", []string{"sign", "-n", "git", "-f", "key.pub", "a", "b"}},
		{"stdin", "expected one file to sign", []string{"sign", "-n", "git", "-f", "key.pub", "-"}},
		{"operand", `unexpected argument "data"`, []string{"check-novalidate", "-n", "git", "-s", "sig", "data"}},
		{"missing principal", "missing option -I", []string{"verify", "-n", "git", "-f", "allowed", "-s", "sig"}},
		{"other -O option", `unsupported option -O "print-pubkey"`,
			[]string{"check-novalidate", "-n", "git", "-s", "sig", "-Oprint-pubkey"}},
		{"invalid time", "invalid verify-time",
			[]string{"check-novalidate", "-n", "git", "-s", "sig", "-Overify-time=now"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			stdout, stderr, code := run(t, append([]string{"-Y"}, tt.args...)...)
			if code != 2 || stdout != "" || !strings.Contains(stderr, tt.want) {
				t.Errorf("code=%d stdout=%q stderr=%q, want status 2 and %q", code, stdout, stderr, tt.want)
			}
			if strings.Contains(stderr, "usage:") {
				t.Errorf("stderr=%q contains \"usage:\", which makes Git hide the error", stderr)
			}
		})
	}
}

func TestKeygenVerifyChecksNamespace(t *testing.T) {
	f := newFixture(t, "file")
	for name, args := range map[string][]string{
		"verify":           {"-Y", "verify", "-n", "git", "-f", f.allowed, "-I", f.principal, "-s", f.signature},
		"check-novalidate": {"-Y", "check-novalidate", "-n", "git", "-s", f.signature},
	} {
		t.Run(name, func(t *testing.T) {
			stdout, stderr, code := runWithInput(t, "hello\n", args...)
			if code != 1 || stdout != "Could not verify signature.\n" ||
				!strings.Contains(stderr, `namespace "file" (expected "git")`) {
				t.Errorf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
		})
	}
}

// Exercise the exact argument order even on versions of Git that omit
// the empty argument.
func TestKeygenEmptyVerifyTime(t *testing.T) {
	f := newFixture(t, "git")
	revoked := filepath.Join(f.dir, "revoked")
	if err := os.WriteFile(revoked, []byte(f.keyLine()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, stderr, code := runWithInput(t, "hello\n", "-Y", "verify", "-n", "git",
		"-f", f.allowed, "-I", f.principal, "-s", f.signature, "", "-r", revoked)
	if code != 1 || !strings.Contains(stderr, "signer public key is revoked") {
		t.Errorf("verify exited %d: %q, want a revoked key", code, stderr)
	}
}
