// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"
	"sigs.k8s.io/yaml"
)

const (
	// PrivateFileMode is the mode for files that may hold credentials, such as
	// the Mondoo config, which carries the service account's private key.
	PrivateFileMode os.FileMode = 0o600
	// PrivateDirMode is the mode for a directory mql creates to hold such files.
	PrivateDirMode os.FileMode = 0o700
)

// list of field keys to avoid writing to disk
var fieldKeysToOmit = []string{"force"}

// credentialKeys are the config keys that hold a secret. A config with any of
// them set is written readable by its owner only.
var credentialKeys = []string{"private_key", "token"}

// MarshalConfig serializes cfg using the serialization format implied by the
// config file path's extension: a ".json" path produces JSON, everything else
// (".yaml", ".yml", or no extension) produces YAML. This mirrors viper's own
// extension-based format detection (used by WriteConfig) so a config file
// loaded as JSON is written back as JSON rather than silently converted to
// YAML.
//
// Both formats key off the struct's json tags (sigs.k8s.io/yaml marshals via
// JSON under the hood), so the on-disk key names are identical regardless of
// format.
func MarshalConfig(path string, cfg any) ([]byte, error) {
	if strings.EqualFold(filepath.Ext(path), ".json") {
		return json.MarshalIndent(cfg, "", "  ")
	}
	return yaml.Marshal(cfg)
}

// privateMode returns the mode a rewritten credentials file should carry: the
// existing mode with every group and other bit cleared. A stricter mode (for
// example 0400) is kept as is; the mode is never widened.
func privateMode(mode os.FileMode) os.FileMode {
	return mode.Perm() & PrivateFileMode
}

// WritePrivateFile writes data to path for a file that may hold credentials. A
// new file is created with PrivateFileMode. An existing file is tightened to
// PrivateFileMode (keeping stricter modes) before any data is written, so the
// new content is never readable by other users.
//
// The file is written in place. A symbolic link at path is resolved first (see
// resolveLink); a link that points nowhere is an error.
func WritePrivateFile(path string, data []byte) (err error) {
	path, err = resolveLink(path)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|openNoFollow, PrivateFileMode)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
	}()

	// Mode, size and content are all set on the open file.
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.Newf("refusing to write %s: it is not a regular file", path)
	}
	if mode := privateMode(info.Mode()); mode != info.Mode().Perm() {
		if err := f.Chmod(mode); err != nil {
			return err
		}
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}

// resolveLink returns the file that a symbolic link at path points to, and path
// itself when it is not a link or points nowhere. Packaged and container
// layouts commonly link the config to a file elsewhere.
//
// A link that belongs to another user than root, the current user and the owner
// of the file it points to is an error.
func resolveLink(path string) (string, error) {
	link, err := os.Lstat(path)
	if err != nil || link.Mode()&fs.ModeSymlink == 0 {
		return path, nil
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path, nil
	}
	target, err := os.Lstat(resolved)
	if err != nil {
		return "", err
	}
	if !linkOwnerAccepted(link, target) {
		return "", errors.Newf("refusing to write %s: the symbolic link and the file it points to (%s) belong to different users", path, resolved)
	}
	return resolved, nil
}

// RemoveConfigKeys removes top-level keys from the config file at path and
// keeps every other key, including the ones Config has no field for. The file
// keeps its format (see MarshalConfig) and is written with WritePrivateFile.
func RemoveConfigKeys(path string, keys ...string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// JSON is valid YAML, so this reads both formats.
	settings := map[string]any{}
	if err := yaml.Unmarshal(data, &settings); err != nil {
		return errors.Wrapf(err, "failed to parse %s", path)
	}
	for key := range settings {
		// viper reads config keys without regard to case
		if slices.ContainsFunc(keys, func(k string) bool { return strings.EqualFold(k, key) }) {
			delete(settings, key)
		}
	}
	data, err = MarshalConfig(path, settings)
	if err != nil {
		return err
	}
	return WritePrivateFile(path, data)
}

// ensureConfigDir creates dir if it does not exist. The directory that holds
// the config itself is created with PrivateDirMode; any missing parents get the
// conventional 0755 so mql does not lock down shared locations such as
// /etc/opt or ~/.config.
func ensureConfigDir(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	if err := os.Mkdir(dir, PrivateDirMode); err != nil && !os.IsExist(err) {
		return err
	}
	return nil
}

// StoreConfig writes the loaded configuration to the config file.
//
// A configuration that holds a credential is written to a temporary file that
// is readable by its owner only (mode 0600; on Windows an access control list
// for the current user, SYSTEM and Administrators) and then renamed over the
// config file; a symbolic link at the config path is followed and the file it
// points to is replaced. If owner-only access cannot be set, or the config is
// not a regular file, nothing is written and an error is returned.
func StoreConfig() error {
	path := viper.ConfigFileUsed()
	log.Info().Str("path", path).Msg("saving config")

	// omit fields before storing the configuration
	for _, field := range fieldKeysToOmit {
		viper.Set(field, nil)
	}

	if hasCredential() {
		return storeOwnerOnly(path)
	}

	data, err := encodeSettings(path)
	if err != nil {
		return errors.Wrap(err, "failed to save mondoo config")
	}

	// create the directory if it does not exist
	if _, err := os.Stat(path); os.IsNotExist(err) {
		log.Info().Str("path", path).Msg("config file does not exist, create a new one")
		if err := ensureConfigDir(filepath.Dir(path)); err != nil {
			return errors.Wrap(err, "failed to save mondoo config")
		}
	} else if err != nil {
		return errors.Wrap(err, "failed to check stats for mondoo config")
	}

	return errors.Wrap(WritePrivateFile(path, data), "failed to save mondoo config")
}

func hasCredential() bool {
	for _, key := range credentialKeys {
		if viper.GetString(key) != "" {
			return true
		}
	}
	return false
}

// storeOwnerOnly writes the loaded configuration to path through a temporary
// file in the same directory that only its owner can access.
func storeOwnerOnly(path string) error {
	if path == "" {
		return errors.New("failed to save mondoo config: no config file path")
	}
	data, err := encodeSettings(path)
	if err != nil {
		return errors.Wrap(err, "failed to save mondoo config")
	}
	return WriteOwnerOnlyFile(path, data)
}

// encodeSettings serializes the loaded configuration in the format of path's
// extension, as viper.WriteConfig does.
//
// The automatic update setting is left out unless the flag, the environment or
// the config file sets it. viper reports the default of a bound flag as a
// value, and storing that default as auto_update would override an auto-update
// key in the same file (see GetAutoUpdate).
func encodeSettings(path string) ([]byte, error) {
	format := strings.ToLower(strings.TrimPrefix(filepath.Ext(path), "."))
	if format == "" {
		format = "yaml"
	}
	if !slices.Contains(viper.SupportedExts, format) {
		return nil, viper.UnsupportedConfigError(format)
	}
	settings := viper.AllSettings()
	if !viper.IsSet(KeyAutoUpdate) {
		delete(settings, KeyAutoUpdate)
	}
	// the same delimiter as InitViperConfig, so a key with a dot in it, such as
	// the name of an annotation, stays one key
	v := viper.NewWithOptions(viper.KeyDelimiter("\\"))
	v.SetConfigType(format)
	if err := v.MergeConfigMap(settings); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	if err := v.WriteConfigTo(&buf); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// WriteOwnerOnlyFile replaces the file at path with data, readable and
// writable by its owner only. The data is written to a temporary file in the
// same directory, restricted before anything is written to it, and renamed
// over path, so path never holds partial content. An existing file keeps its
// owner where the platform allows it.
//
// A symbolic link at path is resolved first (see resolveLink): the file it
// points to is replaced, next to itself, and the link stays a link.
//
// It refuses to write when the resolved path is not a regular file (including
// a link that points nowhere), and when owner-only access cannot be set.
func WriteOwnerOnlyFile(path string, data []byte) error {
	path, err := resolveLink(path)
	if err != nil {
		return err
	}

	var existing fs.FileInfo
	fi, err := os.Lstat(path)
	switch {
	case err == nil:
		if !fi.Mode().IsRegular() {
			return errors.Newf("refusing to write credentials to %s: it is not a regular file", path)
		}
		existing = fi
	case errors.Is(err, fs.ErrNotExist):
		// The config's own directory is private; missing parents keep the
		// conventional mode (ensureConfigDir).
		if err := ensureConfigDir(filepath.Dir(path)); err != nil {
			return errors.Wrap(err, "failed to create the mondoo config directory")
		}
	default:
		return errors.Wrapf(err, "failed to check %s", path)
	}

	// os.CreateTemp creates the file with mode 0600.
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return errors.Wrap(err, "failed to save mondoo config")
	}
	tmpName := tmp.Name()
	renamed := false
	defer func() {
		if !renamed {
			_ = os.Remove(tmpName)
		}
	}()

	if err := restrictToOwner(tmp); err != nil {
		tmp.Close()
		return errors.Wrapf(err, "refusing to write credentials to %s: could not make the file readable by its owner only", path)
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return errors.Wrap(err, "failed to save mondoo config")
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return errors.Wrap(err, "failed to save mondoo config")
	}
	if existing != nil {
		preserveOwner(tmp, existing)
	}
	if err := tmp.Close(); err != nil {
		return errors.Wrap(err, "failed to save mondoo config")
	}
	if err := os.Rename(tmpName, path); err != nil {
		return errors.Wrap(err, "failed to save mondoo config")
	}
	renamed = true
	return nil
}
