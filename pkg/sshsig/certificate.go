// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package sshsig

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/helper"
)

// certificateSuffix ends the original OpenSSH certificate key types.
const certificateSuffix = "-cert-v01@openssh.com"

func isCertificateType(keyType string) bool {
	_, hybrid := hybridCertKeyType(keyType)
	return hybrid || keyType == ssh.CertAlgoMLDSA44Ed25519 || strings.HasSuffix(keyType, certificateSuffix)
}

// CertificateValidAt requires a user certificate with a valid CA signature,
// valid at the given time, with ValidAfter inclusive and ValidBefore exclusive.
// Plain keys are ignored, as is a nil *ssh.Certificate. It does not check the
// certificate principals.
func CertificateValidAt(pk ssh.PublicKey, at time.Time) error {
	cert, err := signedCertificate(pk)
	if err != nil || cert == nil {
		return err
	}
	if cert.CertType != ssh.UserCert {
		return fmt.Errorf(
			"certificate is not a user certificate (type %d)", cert.CertType,
		)
	}

	unix := at.Unix()
	if after := int64(cert.ValidAfter); after < 0 || unix < after {
		return fmt.Errorf(
			"certificate is not valid until %s", certificateTime(cert.ValidAfter),
		)
	}
	before := int64(cert.ValidBefore)
	if cert.ValidBefore != uint64(ssh.CertTimeInfinity) && (unix >= before || before < 0) {
		return fmt.Errorf("certificate expired %s", certificateTime(cert.ValidBefore))
	}
	return nil
}

// CertificateSignatureValid checks the certificate's CA signature independently
// of signer trust and the certificate validity window. Plain keys are ignored.
func CertificateSignatureValid(pk ssh.PublicKey) error {
	_, err := signedCertificate(pk)
	return err
}

func signedCertificate(pk ssh.PublicKey) (*ssh.Certificate, error) {
	if cert, ok := pk.(*ssh.Certificate); ok && cert == nil {
		return nil, nil
	}
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	if key, ok := pk.(*Certificate); ok {
		return key.cert, key.signatureValid()
	}
	cert, err := unwrapCertificate(pk)
	if err != nil || cert == nil {
		return nil, err
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		if err := checkCertificateFields(cert); err != nil {
			return nil, err
		}
	}
	return cert, certificateSignatureValid(pk, cert)
}

// Certificate is an immutable SSH public key that preserves the certificate
// encoding signed by its CA. Obtain a Certificate through AsCertificate or by
// parsing a key. The zero value is invalid. Use CertificateDetails to obtain
// an editable copy.
type Certificate struct {
	cert *ssh.Certificate
	blob []byte

	checkSignature sync.Once
	signatureErr   error
}

// signatureValid checks the CA signature once, as the encoding is fixed.
func (k *Certificate) signatureValid() error {
	k.checkSignature.Do(func() { k.signatureErr = certificateSignatureValid(k, k.cert) })
	return k.signatureErr
}

func (k *Certificate) Type() string {
	if keyType := k.cert.Key.Type(); isHybridKeyType(keyType) {
		return keyType + hybridCertSuffix
	}
	return k.cert.Type()
}

func (k *Certificate) Marshal() []byte { return bytes.Clone(k.blob) }

func (k *Certificate) Verify(data []byte, sig *ssh.Signature) error {
	return verifySignature(k.cert.Key, data, sig)
}

// encodedMLDSACertificate adapts a caller-owned certificate for encoding.
type encodedMLDSACertificate struct {
	*ssh.Certificate
	blob []byte
}

func (k *encodedMLDSACertificate) Type() string { return k.Key.Type() + hybridCertSuffix }

func (k *encodedMLDSACertificate) Marshal() []byte { return bytes.Clone(k.blob) }

// isNilKey reports whether pk is nil or holds a nil pointer, such as a nil
// *agent.Key, whose methods panic.
func isNilKey(pk ssh.PublicKey) bool {
	if pk == nil {
		return true
	}
	v := reflect.ValueOf(pk)
	return v.Kind() == reflect.Pointer && v.IsNil()
}

// checkPublicKey refuses a key that parsing never returns and whose Type or
// Marshal can panic. This is a nil key, a key that cannot be encoded, or a
// certificate without a plain subject key. Encoding a certificate also needs
// checkCertificateKeys.
func checkPublicKey(pk ssh.PublicKey) error {
	switch key := pk.(type) {
	case *Certificate:
		// Its keys were parsed.
		if key == nil || key.cert == nil {
			return errors.New("certificate has no key")
		}
		return nil
	case *ssh.Certificate:
		if key == nil {
			return errors.New("certificate has no key")
		}
		return checkSubjectKey(key.Key)
	}
	if isNilKey(pk) {
		return errors.New("a public key is required")
	}
	return checkCryptoKey(pk)
}

func checkSubjectKey(pk ssh.PublicKey) error {
	switch pk.(type) {
	case *ssh.Certificate, *Certificate:
		return errors.New("certificate key is a certificate")
	}
	if isNilKey(pk) {
		return errors.New("certificate has no key")
	}
	if err := checkPlainKey(pk); err != nil {
		return fmt.Errorf("certificate key: %w", err)
	}
	return nil
}

// checkPlainKey refuses a key that checkCryptoKey or checkKeyLabel refuses.
func checkPlainKey(pk ssh.PublicKey) error {
	if err := checkCryptoKey(pk); err != nil {
		return err
	}
	return checkKeyLabel(pk)
}

// checkCryptoKey refuses the keys that x/crypto panics for when it names or
// encodes them. These are a nil or empty key, an RSA key without a modulus, and
// an ECDSA key whose point is not on its curve or whose curve has no SSH name.
// A caller can create one, or change a valid key through its CryptoPublicKey.
func checkCryptoKey(pk ssh.PublicKey) error {
	key, ok := pk.(ssh.CryptoPublicKey)
	if !ok {
		return nil
	}
	switch key := key.CryptoPublicKey().(type) {
	case *ecdsa.PublicKey:
		//lint:ignore SA1019 Bytes panics for a nil coordinate.
		if key == nil || key.X == nil || key.Y == nil {
			return errors.New("invalid ECDSA key")
		}
		switch key.Curve {
		case elliptic.P256(), elliptic.P384(), elliptic.P521():
		default:
			return errors.New("invalid ECDSA key: unsupported curve")
		}
		if _, err := key.Bytes(); err != nil {
			return fmt.Errorf("invalid ECDSA key: %w", err)
		}
	case *rsa.PublicKey:
		if key == nil || key.N == nil {
			return errors.New("invalid RSA key")
		}
	case *mldsa.PublicKey, *ssh.CompositePublicKey:
		if v := reflect.ValueOf(key); v.IsNil() || v.Elem().IsZero() {
			return errors.New("invalid ML-DSA key")
		}
	}
	return nil
}

// sshPackage is the import path of x/crypto's own key types.
var sshPackage = reflect.TypeFor[ssh.Certificate]().PkgPath()

// namesItsType reports whether the encoding of pk always names its Type, which
// holds for x/crypto's own keys. A caller's type can wrap one and name another.
func namesItsType(pk ssh.PublicKey) bool {
	t := reflect.TypeOf(pk)
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.PkgPath() == sshPackage
}

// checkKeyLabel refuses a key whose encoding names another type than its Type,
// as an agent.Key or a caller's own key type can. It does not encode the keys
// that namesItsType accepts.
func checkKeyLabel(pk ssh.PublicKey) error {
	if namesItsType(pk) {
		return nil
	}
	_, err := labelledKeyBlob(pk)
	return err
}

// labelledKeyBlob is pk.Marshal with the check that checkKeyLabel makes.
func labelledKeyBlob(pk ssh.PublicKey) ([]byte, error) {
	blob := pk.Marshal()
	if namesItsType(pk) {
		return blob, nil
	}
	var wire struct {
		Name string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &wire); err != nil {
		return nil, err
	}
	if keyType := pk.Type(); wire.Name != keyType {
		return nil, fmt.Errorf("key type %s does not match its encoding %s",
			QuoteToken(keyType), QuoteToken(wire.Name))
	}
	return blob, nil
}

// encodable returns pk in a form whose Type and Marshal do not panic, as those
// of a certificate do when it is incomplete or x/crypto cannot name its key.
func encodable(pk ssh.PublicKey) (ssh.PublicKey, error) {
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return pk, nil
	}
	if err := checkCertificateKeys(cert); err != nil {
		return nil, err
	}
	if !isHybridKeyType(cert.Key.Type()) {
		return pk, nil
	}
	blob, err := marshalMLDSACertificate(cert)
	if err != nil {
		return nil, fmt.Errorf("encoding certificate: %w", err)
	}
	return &encodedMLDSACertificate{Certificate: cert, blob: blob}, nil
}

// parseKeyBlob parses a public key and keeps the encoding of a certificate.
// It copies blob first, as x/crypto/ssh keys can alias their input.
func parseKeyBlob(blob []byte) (ssh.PublicKey, error) {
	blob = bytes.Clone(blob)
	pk, err := parsePublicKeyBlob(blob)
	if err != nil {
		return nil, err
	}
	if cert, ok := pk.(*ssh.Certificate); ok {
		return &Certificate{cert: cert, blob: blob}, nil
	}
	return pk, nil
}

// OpenSSH limits both the number of principals and the bytes in each name.
const (
	maxCertificatePrincipals = 256
	maxPrincipalLength       = 65536
)

// checkCertificateFields applies OpenSSH's certificate type and string checks.
// A final NUL byte is kept in the signed fields; see CertificateKeyID.
func checkCertificateFields(cert *ssh.Certificate) error {
	if cert.CertType != ssh.UserCert && cert.CertType != ssh.HostCert {
		return fmt.Errorf("unsupported certificate type %d", cert.CertType)
	}
	if !helper.ValidCString(cert.KeyId) {
		return fmt.Errorf("certificate key ID contains a NUL byte")
	}
	if len(cert.ValidPrincipals) > maxCertificatePrincipals {
		return fmt.Errorf("certificate has more than %d principals", maxCertificatePrincipals)
	}
	for _, principal := range cert.ValidPrincipals {
		if len(principal) > maxPrincipalLength {
			return fmt.Errorf("certificate principal exceeds %d bytes", maxPrincipalLength)
		}
		if !helper.ValidCString(principal) {
			return fmt.Errorf("certificate principal contains a NUL byte")
		}
	}
	return nil
}

// CertificateVerifyRequired reports whether a certificate requires FIDO
// user verification. It rejects critical options SSHSIG cannot enforce.
// Call it when trusting a CA, as direct trust bypasses this policy.
func CertificateVerifyRequired(pk ssh.PublicKey) (bool, error) {
	cert, err := unwrapCertificate(pk)
	if err != nil || cert == nil || len(cert.CriticalOptions) == 0 {
		return false, err
	}
	value, ok := cert.CriticalOptions["verify-required"]
	if !ok || value != "" || len(cert.CriticalOptions) != 1 {
		return false, fmt.Errorf("unsupported critical option in certificate")
	}
	if _, ok := pk.(*ssh.Certificate); ok {
		return true, nil
	}
	// The decoded map cannot distinguish an empty payload from a nested
	// empty SSH string. OpenSSH requires the payload itself to be empty.
	_, _, wire, err := readCertificateWire(publicKeyEncoding(pk))
	if err != nil {
		return false, fmt.Errorf("reading certificate critical options: %w", err)
	}
	want := ssh.Marshal(struct{ Name, Data string }{"verify-required", ""})
	if !bytes.Equal(wire.CriticalOptions, want) {
		return false, fmt.Errorf("unsupported critical option in certificate")
	}
	return true, nil
}

// CertificateKeyID returns the key ID as OpenSSH reads it, up to a NUL byte.
func CertificateKeyID(cert *ssh.Certificate) string {
	return helper.CString(cert.KeyId)
}

// CertificatePrincipals returns the principals as OpenSSH reads them, each up
// to a NUL byte.
func CertificatePrincipals(cert *ssh.Certificate) []string {
	principals := make([]string, len(cert.ValidPrincipals))
	for i, principal := range cert.ValidPrincipals {
		principals[i] = helper.CString(principal)
	}
	return principals
}

// checkCertificateKeys validates the keys needed to encode cert.
func checkCertificateKeys(cert *ssh.Certificate) error {
	if err := checkPublicKey(cert); err != nil {
		return err
	}
	switch keyType := cert.Key.Type(); keyType {
	case ssh.KeyAlgoMLDSA44, ssh.KeyAlgoMLDSA65, ssh.KeyAlgoMLDSA87:
		// x/crypto can encode these, although parsing refuses them.
	default:
		if !supportedKeyTypes[keyType] {
			return fmt.Errorf("unsupported certificate key type %s", QuoteToken(keyType))
		}
	}
	switch ca := cert.SignatureKey.(type) {
	case *ssh.Certificate, *Certificate:
	default:
		if isNilKey(ca) {
			return errors.New("certificate signature is missing")
		}
		if err := checkPlainKey(ca); err != nil {
			return fmt.Errorf("certificate CA key: %w", err)
		}
		if !isCertificateType(ca.Type()) {
			return nil
		}
	}
	return errors.New("certificate signature key is a certificate")
}

// checkCertificateSigned validates the fields needed to verify cert.
func checkCertificateSigned(cert *ssh.Certificate) error {
	if err := checkCertificateKeys(cert); err != nil {
		return err
	}
	if cert.Signature == nil {
		return errors.New("certificate signature is missing")
	}
	return nil
}

// certificateSignatureValid checks the CA signature over pk's encoding of
// cert, as ssh-keygen does when parsing a certificate. ssh.CertChecker would
// also reject critical options.
func certificateSignatureValid(pk ssh.PublicKey, cert *ssh.Certificate) error {
	if err := checkCertificateSigned(cert); err != nil {
		return err
	}
	// OpenSSH decodes the subject key before the CA key.
	if err := checkRSAKeySize(cert.Key); err != nil {
		return err
	}
	if keyType := cert.SignatureKey.Type(); !supportedKeyTypes[keyType] {
		return fmt.Errorf("unsupported certificate signature algorithm %q", keyType)
	}
	if err := checkCAKeySize(cert); err != nil {
		return err
	}
	encoded, err := encodable(pk)
	if err != nil {
		return err
	}
	blob := encoded.Marshal()
	// The signature is the last field. Its encoding is canonical, since the
	// parser rejects trailing data within it.
	sigField := ssh.Marshal(struct{ Signature []byte }{ssh.Marshal(cert.Signature)})
	if !bytes.HasSuffix(blob, sigField) {
		return fmt.Errorf("certificate signature is malformed")
	}
	signed := blob[:len(blob)-len(sigField)]
	if err := verifySignature(cert.SignatureKey, signed, cert.Signature); err != nil {
		return fmt.Errorf("certificate signature is invalid: %w", boundedError(err))
	}
	return nil
}

// AsCertificate returns pk as an immutable certificate, or nil for a plain key.
// It returns an error for malformed certificate encodings.
func AsCertificate(pk ssh.PublicKey) (*Certificate, error) {
	var blob []byte
	switch key := pk.(type) {
	case *Certificate:
		return key, nil
	case *ssh.Certificate:
		if key == nil {
			return nil, nil
		}
		if err := checkCertificateSigned(key); err != nil {
			return nil, err
		}
		encoded, err := encodable(key)
		if err != nil {
			return nil, err
		}
		blob = encoded.Marshal()
	case nil:
		return nil, nil
	default:
		if err := checkPublicKey(pk); err != nil {
			return nil, err
		}
		if !isCertificateType(pk.Type()) {
			return nil, checkKeyLabel(pk)
		}
		var err error
		if blob, err = labelledKeyBlob(pk); err != nil {
			return nil, fmt.Errorf("certificate is unparseable: %w", boundedError(err))
		}
	}
	parsed, err := parseKeyBlob(blob)
	if err != nil {
		return nil, fmt.Errorf("certificate is unparseable: %w", boundedError(err))
	}
	if cert, ok := parsed.(*Certificate); ok {
		return cert, nil
	}
	return nil, fmt.Errorf("certificate type %s did not parse as a certificate", QuoteToken(pk.Type()))
}

// CertificateDetails returns a concrete certificate as-is, or an editable copy
// of the certificate another public key holds. It returns nil for plain keys.
// For ML-DSA subjects, use the immutable Certificate for Type and Marshal.
func CertificateDetails(pk ssh.PublicKey) (*ssh.Certificate, error) {
	cert, ok := pk.(*ssh.Certificate)
	if pk == nil || ok && cert == nil {
		return nil, nil
	}
	if err := checkPublicKey(pk); err != nil {
		return nil, err
	}
	if ok {
		// Parsing applies these checks to the other certificates.
		if err := checkCertificateFields(cert); err != nil {
			return nil, err
		}
		return cert, nil
	}
	if key, ok := pk.(*Certificate); ok {
		return cloneCertificate(key.cert)
	}
	if !isCertificateType(pk.Type()) {
		return nil, checkKeyLabel(pk)
	}
	blob, err := labelledKeyBlob(pk)
	if err != nil {
		return nil, fmt.Errorf("certificate is unparseable: %w", boundedError(err))
	}
	parsed, err := parsePublicKeyBlob(bytes.Clone(blob))
	if err != nil {
		return nil, fmt.Errorf("certificate is unparseable: %w", boundedError(err))
	}
	switch key := parsed.(type) {
	case *ssh.Certificate:
		cert = key
	case *Certificate:
		cert = key.cert
	default:
		return nil, fmt.Errorf(
			"certificate type %s did not parse as a certificate", QuoteToken(pk.Type()),
		)
	}
	return cert, nil
}

// cloneCertificate copies the fields a caller could change in place,
// including the keys, whose CryptoPublicKey shares their data.
func cloneCertificate(cert *ssh.Certificate) (*ssh.Certificate, error) {
	clone := *cert
	var err error
	if clone.Key, err = parseAnyPublicKeyBlob(cert.Key.Marshal()); err != nil {
		return nil, err
	}
	if clone.SignatureKey, err = parseAnyPublicKeyBlob(cert.SignatureKey.Marshal()); err != nil {
		return nil, err
	}
	clone.Nonce = bytes.Clone(cert.Nonce)
	clone.ValidPrincipals = slices.Clone(cert.ValidPrincipals)
	clone.CriticalOptions = maps.Clone(cert.CriticalOptions)
	clone.Extensions = maps.Clone(cert.Extensions)
	clone.ExtraData = maps.Clone(cert.ExtraData)
	clone.Reserved = bytes.Clone(cert.Reserved)
	if cert.Signature != nil {
		sig := *cert.Signature
		sig.Blob = bytes.Clone(sig.Blob)
		sig.Rest = bytes.Clone(sig.Rest)
		clone.Signature = &sig
	}
	return &clone, nil
}

// unwrapCertificate returns the certificate pk holds, without checking the
// fields of a *ssh.Certificate, which do not affect its key types. Unlike
// CertificateDetails, it shares a parsed certificate, which must not be changed.
func unwrapCertificate(pk ssh.PublicKey) (*ssh.Certificate, error) {
	switch key := pk.(type) {
	case *ssh.Certificate:
		if err := checkPublicKey(key); err != nil {
			return nil, err
		}
		return key, nil
	case *Certificate:
		if err := checkPublicKey(key); err != nil {
			return nil, err
		}
		return key.cert, nil
	case *encodedMLDSACertificate:
		return key.Certificate, nil
	}
	return CertificateDetails(pk)
}

// checkCertificate is CertificateDetails' check, without parsing a certificate
// parsed here again.
func checkCertificate(pk ssh.PublicKey) error {
	cert, err := unwrapCertificate(pk)
	if err != nil || cert == nil {
		return err
	}
	return checkCertificateFields(cert)
}

// certificateTime renders a certificate timestamp for an error message.
func certificateTime(seconds uint64) string {
	if seconds > 1<<63-1 {
		return "never"
	}
	return time.Unix(int64(seconds), 0).UTC().Format(time.RFC3339)
}
