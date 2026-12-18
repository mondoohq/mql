// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/miekg/dns"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// echConfigVersion is the ECHConfig version RFC 9849 defines.
const echConfigVersion = 0xfe0d

// hpkeKEMNames are the KEM identifiers of the IANA HPKE KEM registry.
var hpkeKEMNames = map[uint16]string{
	0x0010: "DHKEM(P-256, HKDF-SHA256)",
	0x0011: "DHKEM(P-384, HKDF-SHA384)",
	0x0012: "DHKEM(P-521, HKDF-SHA512)",
	0x0013: "DHKEM(CP-256, HKDF-SHA256)",
	0x0014: "DHKEM(CP-384, HKDF-SHA384)",
	0x0015: "DHKEM(CP-521, HKDF-SHA512)",
	0x0016: "DHKEM(secp256k1, HKDF-SHA256)",
	0x0020: "DHKEM(X25519, HKDF-SHA256)",
	0x0021: "DHKEM(X448, HKDF-SHA512)",
	0x0022: "DHKEM(X25519+Elligator, HKDF-SHA256)",
	0x0030: "X25519Kyber768Draft00",
	0x0040: "ML-KEM-512",
	0x0041: "ML-KEM-768",
	0x0042: "ML-KEM-1024",
	0x0050: "MLKEM768-P256",
	0x0051: "MLKEM1024-P384",
	0x647a: "X-Wing",
}

// hpkeKDFNames are the KDF identifiers of the IANA HPKE KDF registry.
var hpkeKDFNames = map[uint16]string{
	0x0001: "HKDF-SHA256",
	0x0002: "HKDF-SHA384",
	0x0003: "HKDF-SHA512",
	0x0010: "SHAKE128",
	0x0011: "SHAKE256",
	0x0012: "TurboSHAKE128",
	0x0013: "TurboSHAKE256",
}

// hpkeAEADNames are the AEAD identifiers of the IANA HPKE AEAD registry.
var hpkeAEADNames = map[uint16]string{
	0x0001: "AES-128-GCM",
	0x0002: "AES-256-GCM",
	0x0003: "ChaCha20Poly1305",
	0xffff: "Export-only",
}

func hpkeName(names map[uint16]string, id uint16) string {
	if name, ok := names[id]; ok {
		return name
	}
	return fmt.Sprintf("0x%04x", id)
}

// echConfig is one entry of an ECHConfigList. Only version and raw are set
// for a version other than echConfigVersion.
type echConfig struct {
	version           uint16
	known             bool
	configID          uint8
	kemID             uint16
	cipherSuites      []string
	maximumNameLength uint8
	publicName        string
	// raw is the whole encoded ECHConfig, version and length included.
	raw []byte
}

// echReader reads the TLS presentation-language fields of an ECHConfigList.
type echReader struct {
	b   []byte
	err error
}

func (r *echReader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n > len(r.b) {
		r.err = fmt.Errorf("needs %d more bytes, %d left", n, len(r.b))
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *echReader) u8() uint8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *echReader) u16() uint16 {
	b := r.take(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

// vec8 and vec16 read a vector prefixed with a one or two byte length.
func (r *echReader) vec8() []byte  { return r.take(int(r.u8())) }
func (r *echReader) vec16() []byte { return r.take(int(r.u16())) }

// parseECHConfigList decodes the value of an SVCB `ech` parameter, an
// ECHConfigList (RFC 9849 section 4).
func parseECHConfigList(b []byte) ([]echConfig, error) {
	outer := &echReader{b: b}
	list := outer.vec16()
	if outer.err != nil {
		return nil, outer.err
	}
	if len(outer.b) != 0 {
		return nil, fmt.Errorf("%d bytes follow the ECHConfigList", len(outer.b))
	}

	configs := []echConfig{}
	r := &echReader{b: list}
	for len(r.b) > 0 {
		start := r.b
		version := r.u16()
		contents := r.vec16()
		if r.err != nil {
			return nil, r.err
		}
		cfg := echConfig{version: version, raw: start[:4+len(contents)]}
		if version == echConfigVersion {
			if err := cfg.parseContents(contents); err != nil {
				return nil, err
			}
		}
		configs = append(configs, cfg)
	}
	return configs, nil
}

// parseContents decodes ECHConfigContents for version 0xfe0d.
func (c *echConfig) parseContents(b []byte) error {
	r := &echReader{b: b}
	c.configID = r.u8()
	c.kemID = r.u16()
	if pk := r.vec16(); r.err == nil && len(pk) == 0 {
		return errors.New("empty public key")
	}
	suites := r.vec16()
	c.maximumNameLength = r.u8()
	name := r.vec8()
	r.vec16() // extensions
	if r.err != nil {
		return r.err
	}
	if len(r.b) != 0 {
		return fmt.Errorf("%d bytes follow the ECHConfigContents", len(r.b))
	}
	if len(suites) == 0 || len(suites)%4 != 0 {
		return fmt.Errorf("cipher suite list of %d bytes is not a list of KDF and AEAD pairs", len(suites))
	}
	if len(name) == 0 {
		return errors.New("empty public name")
	}

	c.cipherSuites = make([]string, 0, len(suites)/4)
	for i := 0; i < len(suites); i += 4 {
		kdf := binary.BigEndian.Uint16(suites[i:])
		aead := binary.BigEndian.Uint16(suites[i+2:])
		c.cipherSuites = append(c.cipherSuites, hpkeName(hpkeKDFNames, kdf)+"/"+hpkeName(hpkeAEADNames, aead))
	}
	c.publicName = string(name)
	c.known = true
	return nil
}

// echParamValues returns the base64 values of the `ech` parameters in the
// presentation form of SVCB or HTTPS record data, as dnsshake stores it:
// `1 . alpn="h2" ech="AEX+DQBB..."`. Base64 holds no spaces or quotes, so the
// value ends at the closing quote.
func echParamValues(rdata string) []string {
	values := []string{}
	for _, field := range strings.Fields(rdata) {
		v, ok := strings.CutPrefix(field, "ech=")
		if !ok {
			continue
		}
		values = append(values, strings.Trim(v, `"`))
	}
	return values
}

func (d *mqlDns) echConfigs(params any) ([]any, error) {
	entries := []any{}

	paramsM, ok := params.(map[string]any)
	if !ok {
		return entries, nil
	}

	seen := map[string]struct{}{}
	for _, recordType := range []string{dns.TypeToString[dns.TypeHTTPS], dns.TypeToString[dns.TypeSVCB]} {
		record, ok := paramsM[recordType].(map[string]any)
		if !ok {
			continue
		}
		// A new field, so there is no v13 empty answer to keep: a lookup that
		// failed is an error whether or not structured errors are on.
		if reason := lookupFailure(record, recordType); reason != "" {
			return nil, llx.Unavailable(errors.New("cannot read the " + recordType + " records of " + d.Fqdn.Data + ": " + reason))
		}
		if record["rCode"] != dns.RcodeToString[dns.RcodeSuccess] {
			continue
		}

		rdata, _ := record["rData"].([]any)
		for _, entry := range rdata {
			text, ok := entry.(string)
			if !ok {
				continue
			}
			for _, value := range echParamValues(text) {
				raw, err := base64.StdEncoding.DecodeString(value)
				if err != nil {
					return nil, llx.MalformedData(fmt.Errorf("the %s record of %s carries an ech parameter that is not base64: %w", recordType, d.Fqdn.Data, err))
				}
				configs, err := parseECHConfigList(raw)
				if err != nil {
					return nil, llx.MalformedData(fmt.Errorf("the %s record of %s carries an ECHConfigList that does not parse: %w", recordType, d.Fqdn.Data, err))
				}

				for _, cfg := range configs {
					sum := sha256.Sum256(cfg.raw)
					id := "dns.echConfig/" + d.Fqdn.Data + "/" + hex.EncodeToString(sum[:])
					if _, dup := seen[id]; dup {
						continue
					}
					seen[id] = struct{}{}

					args := map[string]*llx.RawData{
						"__id":    llx.StringData(id),
						"version": llx.IntData(int64(cfg.version)),
					}
					if cfg.known {
						args["configId"] = llx.IntData(int64(cfg.configID))
						args["kemId"] = llx.IntData(int64(cfg.kemID))
						args["kemName"] = llx.StringData(hpkeName(hpkeKEMNames, cfg.kemID))
						args["cipherSuites"] = llx.ArrayData(llx.TArr2Raw(cfg.cipherSuites), types.String)
						args["publicName"] = llx.StringData(cfg.publicName)
						args["maximumNameLength"] = llx.IntData(int64(cfg.maximumNameLength))
					} else {
						args["configId"] = llx.NilData
						args["kemId"] = llx.NilData
						args["kemName"] = llx.NilData
						args["cipherSuites"] = llx.NilData
						args["publicName"] = llx.NilData
						args["maximumNameLength"] = llx.NilData
					}

					res, err := CreateResource(d.MqlRuntime, "dns.echConfig", args)
					if err != nil {
						return nil, err
					}
					entries = append(entries, res)
				}
			}
		}
	}
	return entries, nil
}
