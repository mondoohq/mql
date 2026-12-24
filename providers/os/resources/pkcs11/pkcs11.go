// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package pkcs11 parses the output of the tools that list PKCS#11 modules,
// tokens and objects: p11-kit's `list-modules` and OpenSC's `pkcs11-tool`.
package pkcs11

import (
	"regexp"
	"strconv"
	"strings"
)

// IsNoSlots reports whether pkcs11-tool failed only because the library has
// no slot, as OpenSC's library does on a host without a smart card reader.
// The tool still prints what it knows about the library, and exits with 1.
func IsNoSlots(stderr string) bool {
	return strings.TrimSpace(stderr) == "No slots."
}

// IsPinRejected reports whether pkcs11-tool failed because the token refused
// the PIN: it is wrong, locked, expired or of a length the token does not
// accept. Each wrong attempt counts against the token's limit.
func IsPinRejected(stderr string) bool {
	return strings.Contains(stderr, "C_Login failed") && strings.Contains(stderr, "CKR_PIN_")
}

// PinVariable is the name of the environment variable that holds the user
// PIN of the token with this serial number: MONDOO_PKCS11_PIN_ and the serial
// in upper case, with every character that is not a letter or a digit as an
// underscore. A token without a serial number has none.
func PinVariable(serial string) string {
	serial = strings.TrimSpace(serial)
	if serial == "" {
		return ""
	}
	var b strings.Builder
	b.WriteString("MONDOO_PKCS11_PIN_")
	for _, r := range strings.ToUpper(serial) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return b.String()
}

// Module is a PKCS#11 library registered with p11-kit.
type Module struct {
	Name string
	Path string
}

// ParseModules reads `p11-kit list-modules`. A module starts at column 0 with
// `module: <name>`; its `path:` is the first indented line of that key.
func ParseModules(out string) []Module {
	var res []Module
	for _, line := range strings.Split(out, "\n") {
		if name, ok := strings.CutPrefix(line, "module: "); ok {
			res = append(res, Module{Name: strings.TrimSpace(name)})
			continue
		}
		if len(res) == 0 || res[len(res)-1].Path != "" {
			continue
		}
		// one level of indentation only: a token's fields sit deeper
		if rest, ok := strings.CutPrefix(line, "    path: "); ok {
			res[len(res)-1].Path = strings.TrimSpace(rest)
		}
	}
	return res
}

// Info is what `pkcs11-tool -I` says about a library.
type Info struct {
	CryptokiVersion    string
	Manufacturer       string
	LibraryDescription string
	LibraryVersion     string
}

var libraryRe = regexp.MustCompile(`^(.*?)\s*\(ver ([0-9.]+)\)$`)

// ParseInfo reads `pkcs11-tool -I`.
func ParseInfo(out string) Info {
	var res Info
	for _, line := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(line, "Cryptoki version"):
			res.CryptokiVersion = strings.TrimSpace(strings.TrimPrefix(line, "Cryptoki version"))
		case strings.HasPrefix(line, "Manufacturer"):
			res.Manufacturer = strings.TrimSpace(strings.TrimPrefix(line, "Manufacturer"))
		case strings.HasPrefix(line, "Library"):
			v := strings.TrimSpace(strings.TrimPrefix(line, "Library"))
			if m := libraryRe.FindStringSubmatch(v); m != nil {
				res.LibraryDescription, res.LibraryVersion = m[1], m[2]
			} else {
				res.LibraryDescription = v
			}
		}
	}
	return res
}

// Slot is a slot of a library, with the token in it.
type Slot struct {
	// ID is the slot id as pkcs11-tool prints it, for example "0xebbf451".
	ID          string
	Description string
	// Initialized is false for a slot whose token was never initialized; such
	// a token has no label and no serial number.
	Initialized     bool
	Label           string
	Manufacturer    string
	Model           string
	Serial          string
	HardwareVersion string
	FirmwareVersion string
	Flags           []string
	PinMin, PinMax  int64
	URI             string
}

var slotRe = regexp.MustCompile(`^Slot \d+ \((0x[0-9a-fA-F]+)\): (.*)$`)

// ParseSlots reads `pkcs11-tool -L`. A slot without a token ("(empty)") is
// left out: there is nothing in it to report.
func ParseSlots(out string) []Slot {
	var res []Slot
	var cur *Slot
	empty := false
	flush := func() {
		if cur != nil && !empty {
			res = append(res, *cur)
		}
		cur, empty = nil, false
	}
	for _, line := range strings.Split(out, "\n") {
		if m := slotRe.FindStringSubmatch(line); m != nil {
			flush()
			cur = &Slot{ID: m[1], Description: strings.TrimSpace(m[2]), Initialized: true}
			continue
		}
		if cur == nil {
			continue
		}
		t := strings.TrimSpace(line)
		if t == "(empty)" {
			empty = true
			continue
		}
		key, val, ok := strings.Cut(t, ":")
		if !ok {
			continue
		}
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		switch key {
		case "token state":
			if val == "uninitialized" {
				cur.Initialized = false
			}
		case "token label":
			cur.Label = val
		case "token manufacturer":
			cur.Manufacturer = val
		case "token model":
			cur.Model = val
		case "token flags":
			cur.Flags = splitList(val)
		case "hardware version":
			cur.HardwareVersion = val
		case "firmware version":
			cur.FirmwareVersion = val
		case "serial num":
			cur.Serial = val
		case "pin min/max":
			lo, hi, _ := strings.Cut(val, "/")
			cur.PinMin, _ = strconv.ParseInt(lo, 10, 64)
			cur.PinMax, _ = strconv.ParseInt(hi, 10, 64)
		case "uri":
			cur.URI = val
		}
	}
	flush()
	return res
}

// HasFlag reports whether the token has the flag, as pkcs11-tool spells it
// ("login required", "token initialized").
func (s Slot) HasFlag(flag string) bool {
	for _, f := range s.Flags {
		if f == flag {
			return true
		}
	}
	return false
}

// Object is one object on a token.
type Object struct {
	// Class is "public key", "private key", "secret key", "certificate",
	// "data" or "profile", from the object's first line.
	Class string
	// KeyType is the key's algorithm as pkcs11-tool names it (RSA, EC, AES,
	// DES3, ...), or the certificate type.
	KeyType string
	// KeyBits is the key size in bits; 0 when the tool does not print one,
	// as for a private key.
	KeyBits  int64
	CurveOID string
	Label    string
	// ID is CKA_ID in hex.
	ID      string
	Usage   []string
	Access  []string
	Subject string
	Serial  string
	URI     string
}

var (
	objectRe  = regexp.MustCompile(`^(Public Key|Private Key|Secret Key|Certificate|Data|Profile) (?:Object|object);?\s*(.*)$`)
	bitsRe    = regexp.MustCompile(`(\d+) bits`)
	lengthRe  = regexp.MustCompile(`length (\d+)`)
	curveRe   = regexp.MustCompile(`\(OID ([0-9.]+)\)`)
	keyTypeRe = regexp.MustCompile(`^[A-Za-z0-9_-]+`)
)

// ParseObjects reads `pkcs11-tool -O`. An object starts at column 0 with its
// class; its attributes are the indented lines after it.
func ParseObjects(out string) []Object {
	var res []Object
	for _, line := range strings.Split(out, "\n") {
		if m := objectRe.FindStringSubmatch(line); m != nil {
			o := Object{Class: strings.ToLower(m[1])}
			desc := strings.TrimSpace(m[2])
			if o.Class == "certificate" {
				o.KeyType = strings.TrimSpace(strings.TrimPrefix(desc, "type ="))
			} else {
				o.KeyType = keyTypeRe.FindString(desc)
				switch {
				case bitsRe.MatchString(desc):
					o.KeyBits, _ = strconv.ParseInt(bitsRe.FindStringSubmatch(desc)[1], 10, 64)
				case lengthRe.MatchString(desc):
					// a secret key's length is in bytes
					n, _ := strconv.ParseInt(lengthRe.FindStringSubmatch(desc)[1], 10, 64)
					o.KeyBits = n * 8
				}
			}
			res = append(res, o)
			continue
		}
		if len(res) == 0 || !strings.HasPrefix(line, "  ") {
			continue
		}
		o := &res[len(res)-1]
		key, val, ok := strings.Cut(strings.TrimSpace(line), ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch strings.TrimSpace(key) {
		case "label":
			o.Label = val
		case "ID":
			o.ID = val
		case "Usage":
			o.Usage = splitList(val)
		case "Access":
			o.Access = splitList(val)
		case "subject":
			o.Subject = strings.TrimSpace(strings.TrimPrefix(val, "DN:"))
		case "serial":
			o.Serial = val
		case "EC_PARAMS":
			if m := curveRe.FindStringSubmatch(val); m != nil {
				o.CurveOID = m[1]
			}
		case "uri":
			o.URI = val
		}
	}
	return res
}

// HasAccess reports whether the object has the access attribute, as
// pkcs11-tool spells it ("sensitive", "extractable", "never extractable").
func (o Object) HasAccess(attr string) bool {
	for _, a := range o.Access {
		if a == attr {
			return true
		}
	}
	return false
}

// Mechanism is an algorithm a token offers.
type Mechanism struct {
	Name string
	// HasKeySize says whether the token states a key size range.
	HasKeySize bool
	// MinKeySize and MaxKeySize are in the mechanism's own unit (bits for
	// RSA and EC, bytes for AES).
	MinKeySize, MaxKeySize int64
	Flags                  []string
}

// Dict returns the mechanism as the entry of a dict list. A mechanism whose
// token states no key size range has no `minKeySize` and `maxKeySize`, so
// that a filter on them matches only mechanisms that state one.
func (m Mechanism) Dict() map[string]any {
	flags := make([]any, len(m.Flags))
	for i := range m.Flags {
		flags[i] = m.Flags[i]
	}
	d := map[string]any{"name": m.Name, "flags": flags}
	if m.HasKeySize {
		d["minKeySize"] = m.MinKeySize
		d["maxKeySize"] = m.MaxKeySize
	}
	return d
}

var keySizeRe = regexp.MustCompile(`^keySize=\{(\d+),(\d+)\}$`)

// ParseMechanisms reads `pkcs11-tool -M`.
func ParseMechanisms(out string) []Mechanism {
	var res []Mechanism
	for _, line := range strings.Split(out, "\n") {
		if !strings.HasPrefix(line, "  ") {
			continue
		}
		parts := splitList(line)
		if len(parts) == 0 {
			continue
		}
		m := Mechanism{Name: parts[0], Flags: []string{}}
		for _, p := range parts[1:] {
			if k := keySizeRe.FindStringSubmatch(p); k != nil {
				lo, errLo := strconv.ParseInt(k[1], 10, 64)
				hi, errHi := strconv.ParseInt(k[2], 10, 64)
				if errLo == nil && errHi == nil {
					m.HasKeySize, m.MinKeySize, m.MaxKeySize = true, lo, hi
				}
				continue
			}
			m.Flags = append(m.Flags, p)
		}
		res = append(res, m)
	}
	return res
}

// splitList splits a comma-separated list, keeping a `{a,b}` group whole.
func splitList(s string) []string {
	res := []string{}
	depth, start := 0, 0
	add := func(v string) {
		if v = strings.TrimSpace(v); v != "" {
			res = append(res, v)
		}
	}
	for i, r := range s {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
		case ',':
			if depth == 0 {
				add(s[start:i])
				start = i + 1
			}
		}
	}
	add(s[start:])
	return res
}
