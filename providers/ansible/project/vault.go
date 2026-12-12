// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package project

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// vaultHeader is the magic prefix every Ansible-vault-encrypted file begins
// with, e.g. `$ANSIBLE_VAULT;1.1;AES256`.
const vaultHeader = "$ANSIBLE_VAULT"

// VaultFile is a detected vault-encrypted file. We never decrypt — without the
// vault password the contents are opaque — so we surface only the file and the
// metadata carried in its header.
type VaultFile struct {
	Path    string
	Format  string // vault format version, e.g. 1.1
	Cipher  string // cipher named in the header, e.g. AES256
	VaultID string // vault-id label from the header, when present (format 1.2+)
}

// VaultVariable is a single variable encrypted inline with a `!vault` tag inside
// an otherwise-plaintext file. Like VaultFile, the value is never decrypted.
type VaultVariable struct {
	Path string // file containing the encrypted variable
	Key  string // the variable's key path within the file
	// ID locates the variable by position (document, mapping entry, list
	// index), so it is unique within the file even when two key paths read
	// the same: a key containing a dot, a duplicate key, or a key repeated
	// in another document of the file.
	ID      string
	Format  string // vault format version from the payload header, e.g. 1.1
	Cipher  string // cipher named in the payload header, e.g. AES256
	VaultID string // vault-id label from the payload header, when present (format 1.2+)
}

// detectVaultFiles walks the project tree for fully vault-encrypted files,
// skipping VCS and hidden directories.
func detectVaultFiles(root string) ([]*VaultFile, error) {
	var files []*VaultFile

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		header := readHeader(p)
		if !strings.HasPrefix(header, vaultHeader) {
			return nil
		}
		format, cipher, vaultID := parseVaultHeader(header)
		files = append(files, &VaultFile{Path: p, Format: format, Cipher: cipher, VaultID: vaultID})
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })
	return files, nil
}

// isVaultEncrypted reports whether a file's bytes are a vault payload. Used to
// skip encrypted files during YAML parsing, which would otherwise fail.
func isVaultEncrypted(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte(vaultHeader))
}

// readHeader reads just the first line of a file, cheaply enough to scan a tree.
func readHeader(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	buf := make([]byte, 128)
	n, _ := f.Read(buf)
	line := string(buf[:n])
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}

// parseVaultHeader extracts the format version, cipher, and optional vault-id
// from a header line of the form `$ANSIBLE_VAULT;<version>;<cipher>[;<vault-id>]`.
func parseVaultHeader(header string) (format, cipher, vaultID string) {
	parts := strings.Split(header, ";")
	if len(parts) > 1 {
		format = strings.TrimSpace(parts[1])
	}
	if len(parts) > 2 {
		cipher = strings.TrimSpace(parts[2])
	}
	if len(parts) > 3 {
		vaultID = strings.TrimSpace(parts[3])
	}
	return format, cipher, vaultID
}

// detectInlineVaultVars scans the project's YAML files for variables encrypted
// inline with a `!vault` tag, recording the file and key path of each. Fully
// encrypted files are skipped — they are reported by detectVaultFiles instead.
func detectInlineVaultVars(root string) ([]*VaultVariable, error) {
	var vars []*VaultVariable

	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if p != root && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if !isYAMLPath(p) {
			return nil
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil || isVaultEncrypted(data) {
			return nil
		}
		dec := yaml.NewDecoder(bytes.NewReader(data))
		for doc := 0; ; doc++ {
			var node yaml.Node
			if dec.Decode(&node) != nil {
				break
			}
			for _, v := range findVaultVars(&node, "", strconv.Itoa(doc)) {
				v.Path = p
				vars = append(vars, v)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	sort.Slice(vars, func(i, j int) bool {
		if vars[i].Path != vars[j].Path {
			return vars[i].Path < vars[j].Path
		}
		if vars[i].Key != vars[j].Key {
			return vars[i].Key < vars[j].Key
		}
		return vars[i].ID < vars[j].ID
	})
	return vars, nil
}

// findVaultVars walks a YAML node tree and returns every scalar carrying a
// `!vault` tag, with its key path, its positional ID and the metadata from its
// payload header. The returned entries have no Path; the caller sets it.
func findVaultVars(node *yaml.Node, prefix, id string) []*VaultVariable {
	var vars []*VaultVariable
	switch node.Kind {
	case yaml.DocumentNode:
		for _, child := range node.Content {
			vars = append(vars, findVaultVars(child, prefix, id)...)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(node.Content); i += 2 {
			keyNode, valNode := node.Content[i], node.Content[i+1]
			path := keyNode.Value
			if prefix != "" {
				path = prefix + "." + keyNode.Value
			}
			childID := id + "/" + strconv.Itoa(i/2)
			if valNode.Tag == "!vault" {
				v := &VaultVariable{Key: path, ID: childID}
				v.Format, v.Cipher, v.VaultID = parseInlineVaultHeader(valNode.Value)
				vars = append(vars, v)
			}
			vars = append(vars, findVaultVars(valNode, path, childID)...)
		}
	case yaml.SequenceNode:
		for idx, child := range node.Content {
			vars = append(vars, findVaultVars(child, prefix+"["+strconv.Itoa(idx)+"]", id+"/"+strconv.Itoa(idx))...)
		}
	}
	return vars
}

// parseInlineVaultHeader reads the header line of an inline `!vault` payload.
// A payload that does not start with the vault header yields empty values.
func parseInlineVaultHeader(payload string) (format, cipher, vaultID string) {
	payload = strings.TrimSpace(payload)
	if !strings.HasPrefix(payload, vaultHeader) {
		return "", "", ""
	}
	line := payload
	if idx := strings.IndexByte(line, '\n'); idx >= 0 {
		line = line[:idx]
	}
	return parseVaultHeader(strings.TrimSpace(line))
}

func isYAMLPath(p string) bool {
	ext := filepath.Ext(p)
	return ext == ".yml" || ext == ".yaml"
}
