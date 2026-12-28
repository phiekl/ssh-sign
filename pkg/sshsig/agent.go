// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Bound noninteractive agent operations. Signing may wait for user input.
const agentTimeout = 30 * time.Second

// ConnectAgent connects to SSH_AUTH_SOCK. log may be nil.
func ConnectAgent(log *slog.Logger) (net.Conn, agent.Agent, error) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if sock == "" {
		return nil, nil, fmt.Errorf("SSH_AUTH_SOCK is not set, an ssh-agent is required for signing")
	}
	debug(log, levelDebug1, "agent: connecting", "socket", sock, "timeout", agentTimeout)

	conn, err := net.DialTimeout("unix", sock, agentTimeout)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to connect to %q: %w", sock, err)
	}
	debug(log, levelDebug1, "agent: connected", "socket", sock)

	return conn, agent.NewClient(conn), nil
}

// AgentSigner finds pk, timing out key listing but not signing.
// A nil conn disables the deadline; log may also be nil.
func AgentSigner(
	log *slog.Logger, conn net.Conn, a agent.Agent, pk ssh.PublicKey,
) (ssh.Signer, error) {
	pk, err := selectableKey(pk)
	if err != nil {
		return nil, err
	}
	return agentSigner(log, conn, a, pk, agentTimeout)
}

// selectableKey returns pk as encodable does, and refuses a certificate that
// has no CA signature.
func selectableKey(pk ssh.PublicKey) (ssh.PublicKey, error) {
	if cert, ok := pk.(*ssh.Certificate); ok {
		if err := checkCertificateSigned(cert); err != nil {
			return nil, err
		}
	}
	return encodable(pk)
}

func agentSigner(
	log *slog.Logger, conn net.Conn, a agent.Agent, pk ssh.PublicKey, timeout time.Duration,
) (ssh.Signer, error) {
	signers, err := listAgentSigners(log, conn, a, timeout)
	if err != nil {
		return nil, err
	}
	return selectAgentSigner(log, signers, pk)
}

// AgentSignerByFingerprint finds the agent key with the SHA256 fingerprint
// that ssh-add -l prints. It refuses a fingerprint that matches several keys,
// such as a key and its certificate.
func AgentSignerByFingerprint(
	log *slog.Logger, conn net.Conn, a agent.Agent, fingerprint string,
) (ssh.Signer, error) {
	return agentSignerByFingerprint(log, conn, a, fingerprint, agentTimeout)
}

func agentSignerByFingerprint(
	log *slog.Logger, conn net.Conn, a agent.Agent, fingerprint string, timeout time.Duration,
) (ssh.Signer, error) {
	if err := CheckFingerprint(fingerprint); err != nil {
		return nil, err
	}
	signers, err := listAgentSigners(log, conn, a, timeout)
	if err != nil {
		return nil, err
	}
	var matches []ssh.PublicKey
	for _, s := range signers {
		if OpenSSHFingerprint(s.PublicKey()) == fingerprint {
			matches = append(matches, s.PublicKey())
		}
	}
	switch len(matches) {
	case 0:
		return nil, fmt.Errorf("no key matched fingerprint %q", fingerprint)
	case 1:
		pk, err := selectableKey(matches[0])
		if err != nil {
			return nil, err
		}
		return selectAgentSigner(log, signers, pk)
	}
	types := make([]string, len(matches))
	for i, pk := range matches {
		types[i] = NewPublicKeyInfo(pk).Format
	}
	return nil, fmt.Errorf("fingerprint %q matches %d agent keys (%s), select one by its public key",
		fingerprint, len(matches), strings.Join(types, ", "))
}

// CheckFingerprint requires a SHA256 fingerprint as ssh-keygen -l prints it.
func CheckFingerprint(fingerprint string) error {
	digest, ok := strings.CutPrefix(fingerprint, fingerprintPrefix)
	// The length check refuses the line breaks that the decoder skips.
	if _, err := base64.RawStdEncoding.Strict().DecodeString(digest); !ok || err != nil ||
		len(digest) != base64.RawStdEncoding.EncodedLen(sha256.Size) {
		return fmt.Errorf("invalid fingerprint %q, want %s followed by unpadded base64",
			fingerprint, fingerprintPrefix)
	}
	return nil
}

const fingerprintPrefix = "SHA256:"

// OpenSSHFingerprint returns the SHA256 fingerprint OpenSSH prints for pk. A
// certificate has the fingerprint of its key. The result is empty for a key that
// cannot be encoded, as in PublicKeyEqual.
func OpenSSHFingerprint(pk ssh.PublicKey) string {
	pk, err := encodable(pk)
	if err != nil {
		return ""
	}
	if cert, err := unwrapCertificate(pk); err == nil && cert != nil {
		pk = cert.Key
	}
	if checkKeyLabel(pk) != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pk)
}

// listAgentSigners lists the agent's keys within timeout.
func listAgentSigners(
	log *slog.Logger, conn net.Conn, a agent.Agent, timeout time.Duration,
) ([]ssh.Signer, error) {
	var deadline time.Time
	if conn != nil {
		deadline = time.Now().Add(timeout)
		if err := conn.SetDeadline(deadline); err != nil {
			return nil, fmt.Errorf("failed setting agent deadline: %w", err)
		}
		defer func() { _ = conn.SetDeadline(time.Time{}) }()
	}

	debug(log, levelDebug2, "agent: listing keys", "timeout", timeout)
	signers, err := a.Signers()
	if err != nil {
		// The client does not preserve the underlying timeout error.
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			return nil, fmt.Errorf("no reply while listing keys within %s", timeout)
		}
		return nil, fmt.Errorf("failed listing keys: %w", err)
	}
	debug(log, levelDebug2, "agent: listed keys", "keys", len(signers))
	for i, s := range signers {
		// Reading a listed certificate's type directly can panic.
		key := NewPublicKeyInfo(s.PublicKey())
		debug(log, levelDebug3, "agent: offered key",
			"index", i, "type", key.Format, "fingerprint", key.Fingerprint,
		)
	}

	if len(signers) == 0 {
		return nil, fmt.Errorf("no keys found")
	}
	return signers, nil
}

// selectAgentSigner returns the listed signer for pk.
func selectAgentSigner(log *slog.Logger, signers []ssh.Signer, pk ssh.PublicKey) (ssh.Signer, error) {
	// OpenSSH agents may ignore RSA-SHA2 flags when asked to sign using a
	// certificate key blob. Rebuild the certificate signer over the listed
	// underlying RSA key so algorithm selection is sent for that plain key.
	if cert, _ := unwrapCertificate(pk); cert != nil && cert.Key.Type() == ssh.KeyAlgoRSA {
		for _, s := range signers {
			if !PublicKeyEqual(cert.Key, s.PublicKey()) {
				continue
			}
			algorithmSigner, ok := s.(ssh.AlgorithmSigner)
			if !ok {
				return nil, fmt.Errorf("RSA signer does not support selecting a SHA-2 algorithm")
			}
			// Unlike ssh.NewCertSigner, keep pk's encoding, which the CA signed.
			certSigner := certificateSigner{AlgorithmSigner: algorithmSigner, pk: pk}
			debug(log, levelDebug1, "agent: matched certificate key",
				"type", cert.Type(), "fingerprint", ssh.FingerprintSHA256(cert.Key),
			)
			return certSigner, nil
		}
	}

	for _, s := range signers {
		if PublicKeyEqual(pk, s.PublicKey()) {
			debug(log, levelDebug1, "agent: matched key",
				"type", pk.Type(), "fingerprint", ssh.FingerprintSHA256(pk),
			)
			return s, nil
		}
	}

	return nil, fmt.Errorf(
		"no key matched %q", strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk))),
	)
}

// certificateSigner signs with a plain key as the certificate pk.
type certificateSigner struct {
	ssh.AlgorithmSigner
	pk ssh.PublicKey
}

func (s certificateSigner) PublicKey() ssh.PublicKey { return s.pk }
