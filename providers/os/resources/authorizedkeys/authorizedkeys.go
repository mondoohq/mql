// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package authorizedkeys

import (
	"bufio"
	"crypto/dsa" //nolint:staticcheck // DSA is deprecated, but we still detect legacy DSA keys for crypto-posture auditing
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/base64"
	"fmt"
	"io"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"golang.org/x/crypto/ssh"
)

// most ssh keys include base64 padding, so lets use it too (not default in Go)
var RawStdEncoding = base64.StdEncoding.WithPadding(base64.StdPadding)

type Entry struct {
	Line int64
	// Key is nil for a key type golang.org/x/crypto/ssh does not know, such
	// as OpenSSH's ssh-mldsa44-ed25519@openssh.com; Type and Blob are always
	// set.
	Key     ssh.PublicKey
	Type    string
	Blob    []byte
	Label   string
	Options []string
	// bits is the key size of a key that Key does not hold.
	bits int64
}

func (e Entry) Base64Key() string {
	return RawStdEncoding.EncodeToString(e.Blob)
}

// Bits returns the key size in bits of the entry's public key. It unwraps SSH
// certificates to inspect the underlying key. For a key type
// golang.org/x/crypto/ssh does not know it is the size ssh-keygen -l prints
// (512 for ssh-mldsa44-ed25519). It returns 0 when the size is not known,
// such as for a security-key backed key, which does not implement
// ssh.CryptoPublicKey.
func (e Entry) Bits() int64 {
	if e.Key == nil {
		return e.bits
	}
	key := e.Key
	if cert, ok := key.(*ssh.Certificate); ok {
		key = cert.Key
	}

	cryptoKey, ok := key.(ssh.CryptoPublicKey)
	if !ok {
		return openSSHKeyTypeBits(key.Type())
	}

	switch k := cryptoKey.CryptoPublicKey().(type) {
	case *rsa.PublicKey:
		return int64(k.N.BitLen())
	case *ecdsa.PublicKey:
		return int64(k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return 256
	case *dsa.PublicKey:
		return int64(k.P.BitLen())
	default:
		// golang.org/x/crypto/ssh reads ssh-mldsa44-ed25519 from v0.61 on
		// but reports no size for it.
		return openSSHKeyTypeBits(key.Type())
	}
}

// openSSHKeyTypeBits returns the size ssh-keygen -l prints for a key type
// sshutil lists, or 0.
func openSSHKeyTypeBits(keyType string) int64 {
	t, ok := sshutil.OpenSSHKeyType(keyType)
	if !ok {
		return 0
	}
	return t.Bits
}

// maxLineBytes bounds a single authorized_keys line. sshd reads the file
// with getline(3) and has no line limit, so a key after a long line (a large
// from= allow list, for example) is still accepted. The bound only keeps a
// pathological file from exhausting memory; a line over it fails the parse
// instead of silently dropping the keys that follow.
const maxLineBytes = 16 << 20

// Result is the content of an authorized_keys file.
type Result struct {
	Entries []Entry
	// Unreadable counts the lines that hold no key: a key that does not
	// decode, or options without a key. sshd ignores such a line and reads
	// the rest of the file.
	Unreadable int
}

func Parse(r io.Reader) (Result, error) {
	res := Result{Entries: []Entry{}}
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), maxLineBytes)

	// lineNo tracks the physical 1-based line in the file, so it must advance
	// for skipped blank/comment lines too — Entry.Line is meant to locate the
	// key in the file, not count key entries.
	lineNo := int64(0)
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()

		in := strings.TrimSpace(line)
		if len(in) == 0 || in[0] == '#' {
			continue
		}

		key, comment, options, _, err := ssh.ParseAuthorizedKey([]byte(line))
		if err == nil {
			res.Entries = append(res.Entries, Entry{
				Line:    lineNo,
				Key:     key,
				Type:    key.Type(),
				Blob:    key.Marshal(),
				Label:   comment,
				Options: options,
			})
			continue
		}

		entry, ok := parseRawLine(in)
		if !ok {
			res.Unreadable++
			continue
		}
		entry.Line = lineNo
		res.Entries = append(res.Entries, entry)
	}
	if err := scanner.Err(); err != nil {
		return Result{}, fmt.Errorf("cannot read authorized_keys line %d: %w", lineNo+1, err)
	}
	return res, nil
}

// parseRawLine reads a line whose key golang.org/x/crypto/ssh refuses: an
// ssh-dss key or a key type it does not know. Like sshd, it first reads the
// line as a key and then, if that fails, as options followed by a key.
func parseRawLine(line string) (Entry, bool) {
	if entry, ok := parseRawKey(line); ok {
		return entry, true
	}
	options, rest, ok := splitOptions(line)
	if !ok {
		return Entry{}, false
	}
	entry, ok := parseRawKey(rest)
	if !ok {
		return Entry{}, false
	}
	entry.Options = options
	return entry, true
}

// parseRawKey reads a `<type> <base64> [comment]` key through sshutil, which
// reads ssh-dss keys and key types golang.org/x/crypto/ssh does not know.
func parseRawKey(line string) (Entry, bool) {
	key, ok := sshutil.ParsePublicKeyLine(line)
	if !ok {
		return Entry{}, false
	}
	// sshutil decoded this field, so it is valid base64.
	blob, err := base64.StdEncoding.DecodeString(strings.Fields(line)[1])
	if err != nil {
		return Entry{}, false
	}
	return Entry{
		Type:  key.Algorithm,
		Blob:  blob,
		Label: key.Comment,
		bits:  key.Bits,
	}, true
}

// splitOptions splits the options in front of the key of an authorized_keys
// line from the rest of the line. Options are separated by commas and end at
// the first space or tab, neither counting inside double quotes, where \"
// stands for a quote. ok is false when no key follows the options.
func splitOptions(line string) (options []string, rest string, ok bool) {
	inQuote := false
	start := 0
	for i := 0; i < len(line); i++ {
		switch c := line[i]; {
		case c == '\\' && inQuote && i+1 < len(line) && line[i+1] == '"':
			i++
		case c == '"':
			inQuote = !inQuote
		case c == ',' && !inQuote:
			options = append(options, line[start:i])
			start = i + 1
		case (c == ' ' || c == '\t') && !inQuote:
			options = append(options, line[start:i])
			rest = strings.TrimLeft(line[i:], " \t")
			return options, rest, rest != ""
		}
	}
	return nil, "", false
}
