// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"pxy.se/go/ssh-sign/internal/sshtest"
)

func newEd25519Key() (ssh.PublicKey, ed25519.PrivateKey, error) {
	_, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	signer, err := ssh.NewSignerFromKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	return signer.PublicKey(), privateKey, nil
}

type failingListAgent struct {
	agent.Agent
}

func (f failingListAgent) Signers() ([]ssh.Signer, error) {
	return nil, errors.New("list failed")
}

type failingSignAgent struct {
	agent.Agent
}

func (f failingSignAgent) Sign(ssh.PublicKey, []byte) (*ssh.Signature, error) {
	return nil, errors.New("sign failed")
}

func listenAgent(t *testing.T, served agent.Agent) string {
	t.Helper()
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = conn.Close() }()
				_ = agent.ServeAgent(served, conn)
			}()
		}
	}()
	return socket
}

func TestConnectAgentFailures(t *testing.T) {
	t.Run("missing environment", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", "")
		if _, _, err := ConnectAgent(nil); err == nil || !strings.Contains(err.Error(), "not set") {
			t.Fatalf("ConnectAgent() error = %v, want SSH_AUTH_SOCK error", err)
		}
	})

	t.Run("missing socket", func(t *testing.T) {
		t.Setenv("SSH_AUTH_SOCK", filepath.Join(t.TempDir(), "missing.sock"))
		if _, _, err := ConnectAgent(nil); err == nil || !strings.Contains(err.Error(), "failed to connect") {
			t.Fatalf("ConnectAgent() error = %v, want connection error", err)
		}
	})
}

func TestAgentSignerFailures(t *testing.T) {
	key := newSigner(t).PublicKey()

	t.Run("listing", func(t *testing.T) {
		if _, err := AgentSigner(nil, nil, failingListAgent{}, key); err == nil ||
			!strings.Contains(err.Error(), "failed listing keys") {
			t.Fatalf("AgentSigner() error = %v, want listing error", err)
		}
	})

	t.Run("empty", func(t *testing.T) {
		if _, err := AgentSigner(nil, nil, agent.NewKeyring(), key); err == nil ||
			!strings.Contains(err.Error(), "no keys found") {
			t.Fatalf("AgentSigner() error = %v, want empty-agent error", err)
		}
	})

	t.Run("unmatched", func(t *testing.T) {
		keyring := agent.NewKeyring()
		_, privateKey, err := newEd25519Key()
		if err != nil {
			t.Fatalf("generating key: %v", err)
		}
		if err := keyring.Add(agent.AddedKey{PrivateKey: privateKey}); err != nil {
			t.Fatalf("adding key: %v", err)
		}
		if _, err := AgentSigner(nil, nil, keyring, key); err == nil || !strings.Contains(err.Error(), "no key matched") {
			t.Fatalf("AgentSigner() error = %v, want unmatched-key error", err)
		}
	})
}

func TestAgentDisconnectDuringListing(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", socket)
	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := AgentSigner(nil, conn, client, newSigner(t).PublicKey()); err == nil ||
		!strings.Contains(err.Error(), "failed listing keys") {
		t.Fatalf("AgentSigner() error = %v, want disconnect error", err)
	}
}

func TestAgentMalformedReplyDuringListing(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	defer func() { _ = listener.Close() }()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		_, _ = conn.Write([]byte{0, 0, 0, 1, 0xff})
	}()

	t.Setenv("SSH_AUTH_SOCK", socket)
	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := AgentSigner(nil, conn, client, newSigner(t).PublicKey()); err == nil ||
		!strings.Contains(err.Error(), "failed listing keys") {
		t.Fatalf("AgentSigner() error = %v, want malformed-reply error", err)
	}
}

func TestNonresponsiveAgentCanBeInterruptedByClosingConnection(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", socket)
	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	serverConn := <-accepted
	defer func() { _ = serverConn.Close() }()

	done := make(chan error, 1)
	go func() {
		_, err := AgentSigner(nil, conn, client, newSigner(t).PublicKey())
		done <- err
	}()
	_ = conn.Close()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("AgentSigner() returned nil after its connection was closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("AgentSigner() remained blocked after its connection was closed")
	}
}

func TestWedgedAgentTimesOutWhileListing(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Skipf("cannot listen on a unix socket: %v", err)
	}
	defer func() { _ = listener.Close() }()
	accepted := make(chan net.Conn, 1)
	go func() {
		conn, err := listener.Accept()
		if err == nil {
			accepted <- conn
		}
	}()

	t.Setenv("SSH_AUTH_SOCK", socket)
	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()
	serverConn := <-accepted
	defer func() { _ = serverConn.Close() }()

	done := make(chan error, 1)
	go func() {
		_, err := agentSigner(nil, conn, client, newSigner(t).PublicKey(), 100*time.Millisecond)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "no reply while listing keys") {
			t.Fatalf("agentSigner() error = %v, want a timeout", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("agentSigner() remained blocked on an agent that answers nothing")
	}
}

func TestAgentSignerClearsTheDeadline(t *testing.T) {
	publicKey, privateKey, err := newEd25519Key()
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: privateKey}); err != nil {
		t.Fatalf("adding key: %v", err)
	}
	t.Setenv("SSH_AUTH_SOCK", listenAgent(t, keyring))

	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()

	signer, err := agentSigner(nil, conn, client, publicKey, 50*time.Millisecond)
	if err != nil {
		t.Fatalf("agentSigner() error = %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := SignatureCreate(signer, "file", strings.NewReader("data\n")); err != nil {
		t.Errorf("SignatureCreate() error = %v, want the deadline cleared", err)
	}
}

func TestAgentSigningFailureIsReturned(t *testing.T) {
	publicKey, privateKey, err := newEd25519Key()
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: privateKey}); err != nil {
		t.Fatalf("adding key: %v", err)
	}
	socket := listenAgent(t, failingSignAgent{Agent: keyring})
	t.Setenv("SSH_AUTH_SOCK", socket)

	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()
	signer, err := AgentSigner(nil, conn, client, publicKey)
	if err != nil {
		t.Fatalf("AgentSigner() error = %v", err)
	}
	if _, err := SignatureCreate(signer, "file", strings.NewReader("data\n")); err == nil ||
		!strings.Contains(err.Error(), "failed to sign challenge") {
		t.Fatalf("SignatureCreate() error = %v, want signing error", err)
	}
}

func TestAgentLogsItsProgress(t *testing.T) {
	publicKey, privateKey, err := newEd25519Key()
	if err != nil {
		t.Fatalf("generating key: %v", err)
	}
	keyring := agent.NewKeyring()
	if err := keyring.Add(agent.AddedKey{PrivateKey: privateKey}); err != nil {
		t.Fatalf("adding key: %v", err)
	}
	socket := listenAgent(t, keyring)
	t.Setenv("SSH_AUTH_SOCK", socket)

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: levelDebug3}))

	conn, client, err := ConnectAgent(log)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := AgentSigner(log, conn, client, publicKey); err != nil {
		t.Fatalf("AgentSigner() error = %v", err)
	}

	for _, want := range []string{socket, "keys=1", ssh.FingerprintSHA256(publicKey)} {
		if !strings.Contains(buf.String(), want) {
			t.Errorf("agent logged %q, want it to mention %q", buf.String(), want)
		}
	}
}

func TestAgentAcceptsNoLogger(t *testing.T) {
	t.Setenv("SSH_AUTH_SOCK", listenAgent(t, agent.NewKeyring()))
	conn, client, err := ConnectAgent(nil)
	if err != nil {
		t.Fatalf("ConnectAgent() error = %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := AgentSigner(nil, conn, client, newSigner(t).PublicKey()); err == nil {
		t.Fatal("AgentSigner() error = nil, want an empty-agent error")
	}
}

func TestAgentSignerByFingerprint(t *testing.T) {
	plain, plainKey, err := newEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	other, otherKey, err := newEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	certified, certifiedKey, err := newEd25519Key()
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{Key: certified, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity}
	if err := sshtest.SignCert(cert, newSigner(t)); err != nil {
		t.Fatal(err)
	}
	keyring := func(t *testing.T, keys ...agent.AddedKey) agent.Agent {
		t.Helper()
		k := agent.NewKeyring()
		for _, key := range keys {
			if err := k.Add(key); err != nil {
				t.Fatal(err)
			}
		}
		return k
	}

	t.Run("plain key", func(t *testing.T) {
		a := keyring(t, agent.AddedKey{PrivateKey: otherKey}, agent.AddedKey{PrivateKey: plainKey})
		signer, err := AgentSignerByFingerprint(nil, nil, a, ssh.FingerprintSHA256(plain))
		if err != nil || !PublicKeyEqual(signer.PublicKey(), plain) {
			t.Fatalf("AgentSignerByFingerprint() = %v, %v, want the plain key", signer, err)
		}
	})

	// OpenSSH gives a certificate the fingerprint of its key.
	t.Run("certificate", func(t *testing.T) {
		a := keyring(t, agent.AddedKey{PrivateKey: otherKey},
			agent.AddedKey{PrivateKey: certifiedKey, Certificate: cert})
		signer, err := AgentSignerByFingerprint(nil, nil, a, ssh.FingerprintSHA256(certified))
		if err != nil || !PublicKeyEqual(signer.PublicKey(), cert) {
			t.Fatalf("AgentSignerByFingerprint() = %v, %v, want the certificate", signer, err)
		}
	})

	t.Run("key and certificate", func(t *testing.T) {
		a := keyring(t, agent.AddedKey{PrivateKey: certifiedKey},
			agent.AddedKey{PrivateKey: certifiedKey, Certificate: cert})
		_, err := AgentSignerByFingerprint(nil, nil, a, ssh.FingerprintSHA256(certified))
		const want = "matches 2 agent keys (ssh-ed25519, ssh-ed25519-cert-v01@openssh.com)"
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("AgentSignerByFingerprint() error = %v, want %q", err, want)
		}
	})

	t.Run("unmatched", func(t *testing.T) {
		a := keyring(t, agent.AddedKey{PrivateKey: plainKey})
		_, err := AgentSignerByFingerprint(nil, nil, a, ssh.FingerprintSHA256(other))
		if err == nil || !strings.Contains(err.Error(), "no key matched fingerprint") {
			t.Fatalf("AgentSignerByFingerprint() error = %v, want an unmatched-key error", err)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		a := keyring(t, agent.AddedKey{PrivateKey: plainKey})
		fp := ssh.FingerprintSHA256(plain)
		for _, invalid := range []string{
			"SHA256:", "SHA256:abc", fp + "=", fp[:len(fp)-1], "sha256:" + fp[7:],
			fp + "\n", " " + fp, fp[:20] + "\n" + fp[20:], fp[:20] + "\r" + fp[20:],
			ssh.FingerprintLegacyMD5(plain), "MD5:" + ssh.FingerprintLegacyMD5(plain),
		} {
			if _, err := AgentSignerByFingerprint(nil, nil, a, invalid); err == nil ||
				!strings.Contains(err.Error(), "invalid fingerprint") {
				t.Errorf("AgentSignerByFingerprint(%q) error = %v, want an invalid fingerprint error", invalid, err)
			}
		}
	})
}

// listedAgent offers signers as they are, without encoding their keys as the
// SSH agent protocol does.
type listedAgent struct {
	agent.Agent
	signers []ssh.Signer
}

func (a listedAgent) Signers() ([]ssh.Signer, error) { return a.signers, nil }

// x/crypto cannot name the subject keys of these certificates.
func TestAgentOffersACertificateXCryptoCannotName(t *testing.T) {
	for name, line := range map[string]string{
		"P-384 security key": goldenSKECDSA384Cert,
		"ML-DSA-87":          readTestdata(t, "mldsa87-p384-cert.pub"),
	} {
		pk, err := ParsePublicKeyLine(line)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := CertificateDetails(pk)
		if err != nil {
			t.Fatal(err)
		}
		plain := newSigner(t)
		offered := []ssh.Signer{
			certificateTestSigner{newSigner(t), cert}, certificateTestSigner{newSigner(t), cert.Key}, plain,
		}
		for _, tt := range []struct {
			name    string
			signers []ssh.Signer
			want    ssh.PublicKey
			wantErr string
		}{
			{"another key", offered, plain.PublicKey(), ""},
			{"the certificate", offered[:1], cert, ""},
			{"key and certificate", offered, cert.Key, "matches 2 agent keys (" + pk.Type() + ", " + cert.Key.Type() + ")"},
		} {
			a := listedAgent{signers: tt.signers}
			t.Run(name+"/"+tt.name+"/public key", func(t *testing.T) {
				signer, err := AgentSigner(nil, nil, a, tt.want)
				if err != nil || !PublicKeyEqual(signer.PublicKey(), tt.want) {
					t.Errorf("AgentSigner() = %v, %v, want the requested key", signer, err)
				}
			})
			t.Run(name+"/"+tt.name+"/fingerprint", func(t *testing.T) {
				signer, err := AgentSignerByFingerprint(nil, nil, a, OpenSSHFingerprint(tt.want))
				if tt.wantErr != "" {
					if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
						t.Errorf("AgentSignerByFingerprint() error = %v, want %q", err, tt.wantErr)
					}
					return
				}
				if err != nil || !PublicKeyEqual(signer.PublicKey(), tt.want) {
					t.Errorf("AgentSignerByFingerprint() = %v, %v, want the requested key", signer, err)
				}
			})
		}
		t.Run(name+"/log", func(t *testing.T) {
			var buf bytes.Buffer
			log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: levelDebug3}))
			if _, err := AgentSigner(log, nil, listedAgent{signers: offered}, plain.PublicKey()); err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{pk.Type(), ssh.FingerprintSHA256(pk)} {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("agent logged %q, want it to mention %q", buf.String(), want)
				}
			}
		})
	}
}

// Both lookups must refuse a certificate that no CA signed.
func TestAgentOffersAnUnsignedCertificate(t *testing.T) {
	const want = "certificate signature is missing"
	cert := testCertificate(t, ssh.UserCert, 0, ssh.CertTimeInfinity)
	cert.Signature = nil
	plain := newSigner(t)
	a := listedAgent{signers: []ssh.Signer{certificateTestSigner{newSigner(t), cert}, plain}}
	if signer, err := AgentSigner(nil, nil, a, cert); signer != nil || err == nil || err.Error() != want {
		t.Errorf("AgentSigner() = %v, %v, want error %q", signer, err, want)
	}
	if signer, err := AgentSignerByFingerprint(nil, nil, a, OpenSSHFingerprint(cert)); signer != nil || err == nil || err.Error() != want {
		t.Errorf("AgentSignerByFingerprint() = %v, %v, want error %q", signer, err, want)
	}
	if _, err := AgentSignerByFingerprint(nil, nil, a, OpenSSHFingerprint(plain.PublicKey())); err != nil {
		t.Errorf("AgentSignerByFingerprint(another key) error = %v", err)
	}
}

func TestCheckFingerprint(t *testing.T) {
	pk := newSigner(t).PublicKey()
	if err := CheckFingerprint(ssh.FingerprintSHA256(pk)); err != nil {
		t.Errorf("CheckFingerprint() error = %v", err)
	}
	if err := CheckFingerprint(PublicKeyString(pk)); err == nil {
		t.Error("CheckFingerprint(public key) error = nil, want an error")
	}
}
