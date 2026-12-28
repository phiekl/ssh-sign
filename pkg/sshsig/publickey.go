// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"math/big"
	"strings"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/helper"
)

// PublicKeyEqual checks if two public keys are the same. A key that cannot be
// encoded, such as a nil key or an incomplete certificate, equals no key. Neither
// does a key whose encoding names another type than its Type.
func PublicKeyEqual(pk1, pk2 ssh.PublicKey) bool {
	return equalEncodings(publicKeyEncoding(pk1), publicKeyEncoding(pk2))
}

// PublicKeyMatcher captures pk's encoding for comparisons with multiple keys.
// It compares them as PublicKeyEqual does.
func PublicKeyMatcher(pk ssh.PublicKey) func(ssh.PublicKey) bool {
	// Marshal may return the key's own bytes, as agent.Key does.
	blob := bytes.Clone(publicKeyEncoding(pk))
	return func(other ssh.PublicKey) bool {
		return equalEncodings(blob, publicKeyEncoding(other))
	}
}

// equalEncodings never matches two keys that both lack an encoding.
func equalEncodings(a, b []byte) bool {
	return len(a) != 0 && bytes.Equal(a, b)
}

// publicKeyEncoding returns nil for a key that cannot be encoded. It may return
// shared bytes. Its callers must not mutate them.
func publicKeyEncoding(pk ssh.PublicKey) []byte {
	pk, err := encodable(pk)
	if err != nil {
		return nil
	}
	if key, ok := pk.(*Certificate); ok {
		return key.blob
	}
	blob, err := labelledKeyBlob(pk)
	if err != nil {
		return nil
	}
	return blob
}

// minRSAKeySize is OpenSSH's SSH_RSA_MINIMUM_MODULUS_SIZE.
const minRSAKeySize = 1024

// KeySizeError reports an RSA key below OpenSSH's minimum size, which OpenSSH
// reads as SSH_ERR_KEY_LENGTH.
type KeySizeError struct {
	Size int
}

func (e *KeySizeError) Error() string {
	return fmt.Sprintf("RSA key size %d is below the minimum of %d", e.Size, minRSAKeySize)
}

// CheckKeySize refuses an RSA key below OpenSSH's minimum size, or a
// certificate of or from one. OpenSSH cannot parse such keys, and Go's own
// limit can be lifted with GODEBUG. Only a key or certificate subject that is
// too small gives a *KeySizeError.
func CheckKeySize(pk ssh.PublicKey) error {
	cert, err := unwrapCertificate(pk)
	if err != nil {
		return err
	}
	if cert == nil {
		return checkRSAKeySize(pk)
	}
	return checkCertificateKeySizes(cert)
}

func checkCertificateKeySizes(cert *ssh.Certificate) error {
	if err := checkRSAKeySize(cert.Key); err != nil {
		return err
	}
	return checkCAKeySize(cert)
}

func checkCAKeySize(cert *ssh.Certificate) error {
	if err := checkRSAKeySize(cert.SignatureKey); err != nil {
		// OpenSSH reports a bad CA key as SSH_ERR_KEY_CERT_INVALID_SIGN_KEY.
		return fmt.Errorf("certificate CA key: %v", err)
	}
	return nil
}

func checkRSAKeySize(pk ssh.PublicKey) error {
	switch pk.(type) {
	case *ssh.Certificate, *Certificate:
		// The Type of an incomplete certificate can panic.
		return nil
	}
	if isNilKey(pk) {
		return nil
	}
	if err := checkPlainKey(pk); err != nil {
		return err
	}
	if pk.Type() != ssh.KeyAlgoRSA {
		return nil
	}
	return checkRSABlob(pk.Marshal())
}

// checkRSABlob applies OpenSSH's checks on the e and n fields of an RSA key or
// certificate blob, ending with the key length.
func checkRSABlob(blob []byte) error {
	n, isRSA := rsaBlobModulus(blob)
	switch {
	case !isRSA:
		return nil
	case n == nil:
		return fmt.Errorf("invalid RSA key")
	}
	return checkRSAModulusSize(n)
}

// rsaBlobNames are the names OpenSSH decodes as RSA keys, mapped to whether
// they are certificates.
var rsaBlobNames = map[string]bool{
	ssh.KeyAlgoRSA:           false,
	ssh.KeyAlgoRSASHA256:     false,
	ssh.KeyAlgoRSASHA512:     false,
	ssh.CertAlgoRSAv01:       true,
	ssh.CertAlgoRSASHA256v01: true,
	ssh.CertAlgoRSASHA512v01: true,
}

// rsaBlobModulus decodes n from an RSA key or certificate blob as OpenSSH
// does. n is nil if OpenSSH would refuse e or n before checking the length.
func rsaBlobModulus(blob []byte) (n *big.Int, isRSA bool) {
	var name struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(blob, &name) != nil {
		return nil, false
	}
	cert, isRSA := rsaBlobNames[name.Name]
	if !isRSA {
		return nil, false
	}
	rest := name.Rest
	if cert {
		var nonce struct {
			Nonce []byte
			Rest  []byte `ssh:"rest"`
		}
		if ssh.Unmarshal(rest, &nonce) != nil {
			return nil, true
		}
		rest = nonce.Rest
	}
	var key struct {
		E, N []byte
		Rest []byte `ssh:"rest"`
	}
	if ssh.Unmarshal(rest, &key) != nil || !isBignum2(key.E) || !isBignum2(key.N) {
		return nil, true
	}
	return new(big.Int).SetBytes(key.N), true
}

// isBignum2 applies the checks of OpenSSH's sshbuf_get_bignum2, which refuses
// negative and overlong values.
func isBignum2(b []byte) bool {
	const maxBytes = 16384 / 8 // SSHBUF_MAX_BIGNUM
	if len(b) > 0 && b[0]&0x80 != 0 {
		return false
	}
	return len(b) <= maxBytes || len(b) == maxBytes+1 && b[0] == 0
}

func checkRSAModulusSize(n *big.Int) error {
	if size := n.BitLen(); size < minRSAKeySize {
		return &KeySizeError{Size: size}
	}
	return nil
}

// PlainPublicKeyBlob returns the wire form of pk or of its certificate subject.
func PlainPublicKeyBlob(pk ssh.PublicKey) ([]byte, error) {
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	if key, ok := pk.(*Certificate); ok {
		return key.cert.Key.Marshal(), nil
	}
	cert, err := CertificateDetails(pk)
	if err != nil {
		return nil, err
	}
	if cert != nil {
		pk = cert.Key
	}
	pk, err = normalizeSecurityKeyApplication(pk)
	if err != nil {
		return nil, err
	}
	return labelledKeyBlob(pk)
}

// ParsePublicKeyLine parses a string like "[type] <data> [comment ...]" similar
// to ssh.ParseAuthorizedKey(), but only cares about the data field.
func ParsePublicKeyLine(pkLine string) (ssh.PublicKey, error) {
	// pkLine should contain "[type] <data> [comment ...]". If "type" was
	// required here, ssh.ParseAuthorizedKey() could have been used instead.
	tokens := strings.Fields(pkLine)
	if len(tokens) == 0 {
		return nil, fmt.Errorf("%s contains no usable non-space tokens", QuoteToken(pkLine))
	}

	pkEnc := tokens[0]
	keyType := ""
	// Every key type contains a dash (e.g. ssh-ed25519), while base64 does not.
	if strings.Contains(pkEnc, "-") {
		if len(tokens) < 2 {
			return nil, fmt.Errorf("no pubkey token found in %s", QuoteToken(pkLine))
		}
		keyType = pkEnc
		pkEnc = tokens[1]
	}

	pk, err := ParsePublicKey(pkEnc)
	if err != nil {
		return nil, err
	}
	// Require the stated key type to match, as in allowed-signers parsing.
	if keyType != "" && pk.Type() != keyType {
		return nil, fmt.Errorf(
			"key type mismatch: defined %s but parsed %q", QuoteToken(keyType), pk.Type(),
		)
	}
	return pk, nil
}

// ParsePublicKey parses the data field of a public key line into a ssh.PublicKey.
func ParsePublicKey(pkEnc string) (ssh.PublicKey, error) {
	pkDec, err := base64.StdEncoding.DecodeString(pkEnc)
	if err != nil {
		return nil, fmt.Errorf("failed decoding %s: %w", QuoteToken(pkEnc), err)
	}

	pk, err := parseKeyBlob(pkDec)
	if err != nil {
		// The parser error may repeat a large decoded algorithm name.
		// QuoteToken limits only the encoded key.
		return nil, fmt.Errorf(
			"failed parsing pubkey %s: %w", QuoteToken(pkEnc), boundedError(err),
		)
	}
	if err := certificateSigned(pk); err != nil {
		return nil, fmt.Errorf("pubkey %s: %w", QuoteToken(pkEnc), err)
	}
	return pk, nil
}

// ParsePublicKeyBlob is ParsePublicKey for a key in wire format.
func ParsePublicKeyBlob(blob []byte) (ssh.PublicKey, error) {
	pk, err := parseKeyBlob(blob)
	if err != nil {
		return nil, boundedError(err)
	}
	if err := certificateSigned(pk); err != nil {
		return nil, err
	}
	return pk, nil
}

// certificateSigned rejects a certificate the CA did not sign, like ssh-keygen.
func certificateSigned(pk ssh.PublicKey) error {
	if key, ok := pk.(*Certificate); ok {
		return key.signatureValid()
	}
	return nil
}

// PublicKeyString converts a public key to its authorized_keys format. The
// result is empty for a key that cannot be encoded, as in PublicKeyEqual.
func PublicKeyString(pk ssh.PublicKey) string {
	pk, err := encodable(pk)
	if err != nil || checkKeyLabel(pk) != nil {
		return ""
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
}

// PublicKeyInfo is a human-readable representation of a ssh.PublicKey.
type PublicKeyInfo struct {
	Format      string  `json:"format"`
	Blob        string  `json:"blob"`
	Fingerprint string  `json:"fingerprint"`
	Application *string `json:"application,omitempty"`
}

// NewPublicKeyInfo populates a new PublicKeyInfo. The result is empty for a key
// that cannot be encoded, as in PublicKeyEqual.
func NewPublicKeyInfo(pk ssh.PublicKey) PublicKeyInfo {
	pk, err := encodable(pk)
	if err != nil || checkKeyLabel(pk) != nil {
		return PublicKeyInfo{}
	}
	return PublicKeyInfo{
		Format:      pk.Type(),
		Blob:        base64.StdEncoding.EncodeToString(pk.Marshal()),
		Fingerprint: ssh.FingerprintSHA256(pk),
		Application: securityKeyApplication(pk),
	}
}

// securityKeyApplication reads the application embedded in a FIDO public key.
func securityKeyApplication(pk ssh.PublicKey) *string {
	if cert, _ := unwrapCertificate(pk); cert != nil {
		pk = cert.Key
	}
	keyType := pk.Type()
	if !isSecurityKey(keyType) {
		return nil
	}
	application, err := readSecurityKeyApplication(keyType, pk.Marshal())
	if err != nil {
		return nil
	}
	return &application
}

func readSecurityKeyApplication(keyType string, blob []byte) (string, error) {
	switch keyType {
	case ssh.KeyAlgoSKED25519:
		var wire struct {
			Name        string
			Key         []byte
			Application string
		}
		err := ssh.Unmarshal(blob, &wire)
		return wire.Application, err
	case ssh.KeyAlgoSKECDSA256:
		var wire struct {
			Name        string
			Curve       string
			Key         []byte
			Application string
		}
		err := ssh.Unmarshal(blob, &wire)
		return wire.Application, err
	}
	return "", fmt.Errorf("unsupported security key type %q", keyType)
}

// normalizeSecurityKeyApplication gives FIDO keys the same application and
// plain key encoding that OpenSSH uses for verification and revocation.
func normalizeSecurityKeyApplication(pk ssh.PublicKey) (ssh.PublicKey, error) {
	keyType := pk.Type()
	if !isSecurityKey(keyType) {
		return pk, nil
	}
	blob := pk.Marshal()
	application, err := readSecurityKeyApplication(keyType, blob)
	if err != nil {
		return nil, err
	}
	if !helper.ValidCString(application) {
		return nil, fmt.Errorf("security key application contains a NUL byte")
	}
	normalized := helper.CString(application)
	if normalized == application {
		return pk, nil
	}
	// The application is the final SSH string in both security key formats.
	prefix := blob[:len(blob)-4-len(application)]
	return ssh.ParsePublicKey(append(bytes.Clone(prefix), ssh.Marshal(struct{ Application string }{normalized})...))
}
