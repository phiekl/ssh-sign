// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// Package config reads ssh-sign's INI configuration.
package config

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strings"

	"pxy.se/go/ssh-sign/internal/helper"
	"pxy.se/go/ssh-sign/pkg/sshsig"
)

// DirEnv names the environment variable that overrides ~/.ssh/sign.
const DirEnv = "SSH_SIGN_CONFIG_DIR"

// FileName is the name of the file in the config directory.
const FileName = "config"

// Config holds the parsed options and the path of the file they came from.
type Config struct {
	// Path is empty when no config file was found.
	Path    string
	SignKey string
	// Aliases maps names to public key lines, for sign -k, check -k and sign.key.
	Aliases map[string]string
}

// ValidAliasName reports whether name consists of the characters allowed in
// an alias: ASCII letters, digits and . _ % + - @, as in email addresses.
func ValidAliasName(name string) bool {
	if name == "" {
		return false
	}
	for _, r := range name {
		switch {
		case 'a' <= r && r <= 'z', 'A' <= r && r <= 'Z', '0' <= r && r <= '9':
		case strings.ContainsRune("._%+-@", r):
		default:
			return false
		}
	}
	return true
}

// CurrentUser looks up the user's account when HOME is unset. Tests replace it.
var CurrentUser = user.Current

// Dir returns the config directory. An empty DirEnv uses the default.
func Dir() (string, error) {
	if dir := os.Getenv(DirEnv); dir != "" {
		return dir, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		// Services, for example, may run without HOME.
		u, userErr := CurrentUser()
		if userErr != nil || !filepath.IsAbs(u.HomeDir) {
			return "", err
		}
		home = u.HomeDir
	}
	return filepath.Join(home, ".ssh", "sign"), nil
}

// Load reads the config file in dir. A missing file returns an empty config.
// Aliases decide which key check authenticates, so the file and dir must be
// safe from other users, see checkInfo.
func Load(dir string) (*Config, error) {
	path := filepath.Join(dir, FileName)
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &Config{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("config file %q: %w", path, helper.UnwrapPathError(err))
	}
	defer func() { _ = f.Close() }()
	info, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("config directory %q: %w", dir, helper.UnwrapPathError(err))
	}
	if err := checkInfo(dir, info); err != nil {
		return nil, err
	}
	if err := CheckOpenFile(f); err != nil {
		return nil, err
	}

	cfg, err := Parse(f)
	if err != nil {
		return nil, fmt.Errorf("config file %q: %w", path, helper.UnwrapPathError(err))
	}
	cfg.Path = path
	return cfg, nil
}

// Parse reads INI with section headers, name = value options, and full-line
// comments starting with #. Names are case-sensitive and values are unquoted.
func Parse(r io.Reader) (*Config, error) {
	cfg := &Config{}
	seen := map[string]bool{}
	section := ""
	scanner := bufio.NewScanner(r)
	for n := 1; scanner.Scan(); n++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || line[0] == '#' {
			continue
		}

		if line[0] == '[' {
			if !strings.HasSuffix(line, "]") {
				return nil, fmt.Errorf("line %d: invalid section header", n)
			}
			section = strings.TrimSpace(line[1 : len(line)-1])
			if section != "sign" && section != "alias" {
				return nil, fmt.Errorf("line %d: unknown section %q", n, section)
			}
			continue
		}

		name, value, ok := strings.Cut(line, "=")
		name, value = strings.TrimSpace(name), strings.TrimSpace(value)
		if !ok || name == "" {
			return nil, fmt.Errorf(`line %d: expected "name = value"`, n)
		}
		if section == "" {
			return nil, fmt.Errorf("line %d: option %q outside a section", n, name)
		}
		option := section + "." + name
		if section == "sign" && name != "key" {
			return nil, fmt.Errorf("line %d: unknown option %q", n, option)
		}
		if value == "" {
			return nil, fmt.Errorf("line %d: option %q has an empty value", n, option)
		}
		if seen[option] {
			return nil, fmt.Errorf("line %d: duplicate option %q", n, option)
		}
		seen[option] = true

		if section == "sign" {
			cfg.SignKey = value
			continue
		}
		if err := checkAlias(name, value); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if cfg.Aliases == nil {
			cfg.Aliases = map[string]string{}
		}
		cfg.Aliases[name] = value
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// checkAlias validates the name and public key line. Names that parse as
// public keys are rejected so references remain unambiguous.
func checkAlias(name, value string) error {
	if !ValidAliasName(name) {
		return fmt.Errorf("invalid alias name %q: use letters, digits and . _ %% + - @", name)
	}
	if _, err := sshsig.ParsePublicKeyLine(name); err == nil {
		return fmt.Errorf("alias name %q is a public key", name)
	}
	if _, err := sshsig.ParsePublicKeyLine(value); err != nil {
		return fmt.Errorf("alias %q: %w", name, err)
	}
	return nil
}

// ErrUnsafePermissions reports a config path that other users could change.
var ErrUnsafePermissions = errors.New("unsafe permissions")

// SignersDirName is the directory in the config directory whose *.conf files
// together form the default allowed signers.
const SignersDirName = "signers"

// RevokedDirName is the directory in the config directory whose *.conf and
// *.krl files together form the default revoked keys.
const RevokedDirName = "revoked"

// SignersFiles returns the *.conf files in the signers directory, sorted by
// name. Dotfiles are ignored. A missing directory returns no files. The
// directories and files must be safe from other users, see checkInfo.
func SignersFiles(dir string) ([]string, error) {
	return listFiles(dir, SignersDirName, "signers", ".conf")
}

// NamedSignersFile checks just the requested file, using the same rules as
// SignersFiles. The name is a single non-hidden filename without its suffix.
func NamedSignersFile(dir, name string) (string, error) {
	if !ValidAliasName(name) || strings.HasPrefix(name, ".") {
		return "", fmt.Errorf("invalid signers file name %q", name)
	}
	path := filepath.Join(dir, SignersDirName)
	if err := checkDirs(dir, path, "signers"); err != nil {
		return "", err
	}
	file := filepath.Join(path, name+".conf")
	return file, checkFile(file, "signers")
}

// listFiles lists the files with one of the suffixes in the named
// subdirectory of dir. A missing subdirectory returns no files.
func listFiles(dir, sub, name string, suffixes ...string) ([]string, error) {
	path := filepath.Join(dir, sub)
	entries, err := os.ReadDir(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s directory %q: %w", name, path, helper.UnwrapPathError(err))
	}
	if err := checkDirs(dir, path, name); err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".") || !slices.ContainsFunc(suffixes, func(suffix string) bool {
			return strings.HasSuffix(e.Name(), suffix)
		}) {
			continue
		}
		file := filepath.Join(path, e.Name())
		if err := checkFile(file, name); err != nil {
			return nil, err
		}
		paths = append(paths, file)
	}
	return paths, nil
}

func checkDirs(dir, path, name string) error {
	for _, d := range []string{dir, path} {
		info, err := os.Stat(d)
		if err != nil {
			return fmt.Errorf("%s directory %q: %w", name, d, helper.UnwrapPathError(err))
		}
		if err := checkInfo(d, info); err != nil {
			return err
		}
	}
	return nil
}

func checkFile(file, name string) error {
	// Stat follows symlinks.
	info, err := os.Stat(file)
	if err != nil {
		return fmt.Errorf("%s file %q: %w", name, file, helper.UnwrapPathError(err))
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%s file %q: not a regular file", name, file)
	}
	return checkInfo(file, info)
}
