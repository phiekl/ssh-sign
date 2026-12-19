// Copyright 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

package cmd

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"golang.org/x/crypto/ssh"
	"pxy.se/go/ssh-sign/internal/args"
	"pxy.se/go/ssh-sign/internal/config"
	"pxy.se/go/ssh-sign/internal/helper"
	"pxy.se/go/ssh-sign/pkg/cli"
	"pxy.se/go/ssh-sign/pkg/flow"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

type SignCommand struct {
	commandOpts flow.SignOpts

	dataFile string
	signKey  string
}

func (c *SignCommand) Run(log *slog.Logger) (fmt.Stringer, []error) {
	c.commandOpts.Log = log

	// Like check, read the config only when it is needed.
	var err error
	cfg := &config.Config{}
	if c.signKey == "" || mayBeAlias(c.signKey) {
		if cfg, err = loadConfig(log); err != nil {
			return nil, []error{err}
		}
	}

	var pk ssh.PublicKey
	var fingerprint, alias string
	switch {
	case c.signKey != "":
		pk, fingerprint, alias, err = resolveSignKey(cfg, c.signKey)
		if err != nil {
			return nil, []error{cli.MarkUsage(fmt.Errorf("invalid signing key: %w", err))}
		}
	case cfg.SignKey != "":
		pk, fingerprint, alias, err = resolveSignKey(cfg, cfg.SignKey)
		if err != nil {
			return nil, []error{fmt.Errorf("invalid sign.key in config file %q: %w", cfg.Path, err)}
		}
	default:
		return nil, []error{cli.MarkUsage(errors.New("missing required flag: sign-key"))}
	}
	if alias != "" {
		cli.Debug(log, cli.LevelDebug1, "sign: resolved alias", "alias", alias)
	}

	if c.dataFile == "" {
		c.commandOpts.DataFile = os.Stdin
	} else {
		f, err := os.Open(c.dataFile)
		if err != nil {
			return nil, []error{
				fmt.Errorf("failed to open data file %q: %w",
					c.dataFile, helper.UnwrapPathError(err),
				),
			}
		}
		defer func() { _ = f.Close() }()
		c.commandOpts.DataFile = f
	}
	debugInput(log, "data", c.dataFile)

	res, err := signWithAgent(&c.commandOpts, pk, fingerprint)
	if err != nil {
		return nil, []error{err}
	}
	return res, nil
}

// signWithAgent enters the sandbox and signs with the agent key pk, or the one
// with the given fingerprint. All other inputs in opts must be open.
func signWithAgent(
	opts *flow.SignOpts, pk ssh.PublicKey, fingerprint string, removable ...string,
) (*flow.SignResult, error) {
	log := opts.Log
	// Connect to the agent before restricting pathname access. A failure to
	// hand back the socket after signing does not invalidate the signature.
	conn, agent, err := sshsig.ConnectAgent(log)
	if err != nil {
		return nil, fmt.Errorf("failed agent connection: %w", err)
	}
	defer func() { _ = conn.Close() }()

	if err := restrict(log, removable...); err != nil {
		return nil, err
	}

	if fingerprint != "" {
		opts.Signer, err = sshsig.AgentSignerByFingerprint(log, conn, agent, fingerprint)
	} else {
		opts.Signer, err = sshsig.AgentSigner(log, conn, agent, pk)
	}
	if err != nil {
		return nil, fmt.Errorf("agent: %w", err)
	}
	return flow.Sign(opts)
}

// resolveSignKey resolves ref like resolveKeyReference, but also accepts the
// SHA256 fingerprint of an agent key. Like a key line, it may have
// surrounding whitespace.
func resolveSignKey(cfg *config.Config, ref string) (ssh.PublicKey, string, string, error) {
	if fingerprint := strings.TrimSpace(ref); strings.HasPrefix(fingerprint, "SHA256:") {
		return nil, fingerprint, "", sshsig.CheckFingerprint(fingerprint)
	}
	pk, alias, err := resolveKeyReference(cfg, ref)
	return pk, "", alias, err
}

func (c *SignCommand) Flags(s *args.Set) {
	s.String(
		&c.dataFile,
		"data-file", "f", "",
		"read data to sign from file instead of stdin",
	)
	s.DenyEmpty("data-file")

	s.String(
		&c.commandOpts.Namespace,
		"namespace", "n", "file",
		"create signature with specified namespace",
	)
	s.DenyEmpty("namespace")

	s.String(
		&c.signKey,
		"sign-key", "k", "",
		"create signature using this pubkey reference, fingerprint or config alias",
	)
	s.DenyEmpty("sign-key")
}
