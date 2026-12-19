// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package flow implements the ssh-sign commands.
package flow

import (
	"fmt"
	"io"
	"log/slog"
	"time"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/pkg/cli"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

// CheckOpts configures Check. SignatureFile and VerifyFile are required.
type CheckOpts struct {
	AuthKey       string
	Log           *slog.Logger
	Namespace     string
	NoAuthKey     bool
	NoNamespace   bool
	SignatureFile io.Reader
	Timestamp     time.Time
	VerifyFile    io.Reader
}

// CheckResult holds the results of Check.
type CheckResult struct {
	Authentication string `json:"authentication"`
	Designation    string `json:"designation"`
	Verification   string `json:"verification"`
}

func (r CheckResult) String() string {
	return cli.ResultFormatKV(-15, " ", "= ", r.fields()...)
}

func (r CheckResult) ColorString() string {
	return cli.ResultFormatKVColor(-15, " ", "= ", r.fields()...)
}

func (r CheckResult) fields() []cli.Field {
	return []cli.Field{
		cli.StatusKV("authentication", r.Authentication),
		cli.StatusKV("designation", r.Designation),
		cli.StatusKV("verification", r.Verification),
	}
}

// Check verifies a signature with optional key and namespace checks.
// It reports all independent failures and may return a result with errors.
func Check(opts *CheckOpts) (*CheckResult, []error) {
	res, _, errs := CheckWithKey(opts)
	return res, errs
}

// CheckWithKey is like Check but also returns the public key in the signature.
// The key is unauthenticated when NoAuthKey is set or authentication fails.
func CheckWithKey(opts *CheckOpts) (*CheckResult, ssh.PublicKey, []error) {
	var errs []error
	var err error
	var pk ssh.PublicKey
	if opts == nil {
		return nil, nil, []error{fmt.Errorf("options are required")}
	}

	if err := requireReader(opts.SignatureFile, "signature file"); err != nil {
		return nil, nil, []error{err}
	}
	if err := requireReader(opts.VerifyFile, "verify file"); err != nil {
		return nil, nil, []error{err}
	}

	if err := CheckAuthKey(opts.AuthKey, opts.NoAuthKey); err != nil {
		errs = append(errs, err)
	}
	if err := CheckNamespace(opts.Namespace, opts.NoNamespace); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return nil, nil, errs
	}

	if !opts.NoAuthKey {
		pk, err = sshsig.ParsePublicKeyLine(opts.AuthKey)
		if err != nil {
			return nil, nil, append(errs, fmt.Errorf("invalid authentication key: %w", err))
		}
		cli.Debug(opts.Log, cli.LevelDebug2, "check: expecting", keyAttr("key", pk))
	}

	sig, err := sshsig.SignatureRead(opts.SignatureFile)
	if err != nil {
		return nil, nil, append(errs, err)
	}
	debugSignature(opts.Log, "check", sig)

	timestamp := opts.Timestamp
	if timestamp.IsZero() {
		timestamp = time.Now()
	}

	var res CheckResult
	var verificationErr error
	if opts.NoAuthKey {
		// -K skips signer authentication and the certificate validity window.
		res.Authentication = "disabled"
		verificationErr = sshsig.CertificateSignatureValid(sig.PublicKey)
	} else {
		// Report key mismatches and certificate errors independently.
		res.Authentication = "valid"
		if !sshsig.PublicKeyEqual(pk, sig.PublicKey) {
			res.Authentication = "invalid"
			errs = append(errs, fmt.Errorf(
				"signature was created by public key %q (expected %q)",
				sshsig.PublicKeyString(sig.PublicKey), sshsig.PublicKeyString(pk),
			))
		}
		if err := sshsig.CertificateValidAt(sig.PublicKey, timestamp); err != nil {
			res.Authentication = "invalid"
			errs = append(errs, fmt.Errorf("signature %w", err))
		}
	}

	if opts.NoNamespace {
		res.Designation = "disabled"
	} else if opts.Namespace == sig.Namespace {
		res.Designation = "valid"
	} else {
		res.Designation = "invalid"
		errs = append(errs, fmt.Errorf(
			"signature contains namespace %q (expected %q)", sig.Namespace, opts.Namespace,
		))
	}

	if verificationErr == nil {
		verificationErr = sshsig.SignatureVerify(opts.VerifyFile, sig)
	}
	switch err := verificationErr; {
	case err == nil:
		res.Verification = "valid"
	case sshsig.IsReadError(err):
		// A read failure leaves verification undecided.
		return nil, nil, append(errs, fmt.Errorf("failed reading data to verify: %w", err))
	default:
		res.Verification = "invalid"
		errs = append(errs, err)
	}
	cli.Debug(opts.Log, cli.LevelDebug1, "check: checked",
		"authentication", res.Authentication,
		"designation", res.Designation,
		"verification", res.Verification,
	)

	return &res, sig.PublicKey, errs
}
