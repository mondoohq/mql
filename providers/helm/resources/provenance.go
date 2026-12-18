// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"gopkg.in/yaml.v3"
)

// provenance exposes the chart's PGP provenance (.prov), parsed offline.
// It's populated only for a chart fetched from a remote source that ships
// a provenance file; charts loaded from a local path and subcharts carry
// none, so this returns null for them.
func (c *mqlHelmChart) provenance() (*mqlHelmChartProvenanceRecord, error) {
	if len(c.provData) == 0 {
		c.Provenance.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	info := parseProvenance(c.provData, c.archiveSHA256)

	res, err := CreateResource(c.MqlRuntime, "helm.chart.provenanceRecord", map[string]*llx.RawData{
		"__id":              llx.StringData(c.idKey + "/provenance"),
		"signed":            llx.BoolData(info.signed),
		"digest":            llx.StringData(info.digest),
		"digestMatches":     llx.BoolData(info.digestMatches),
		"keyId":             llx.StringData(info.keyId),
		"keyAlgorithm":      llx.StringDataPtr(info.keyAlgorithm),
		"hashAlgorithm":     llx.StringDataPtr(info.hashAlgorithm),
		"signatureVersion":  llx.IntDataPtr(info.signatureVersion),
		"issuerFingerprint": llx.StringDataPtr(info.issuerFingerprint),
		"signedAt":          llx.TimeDataPtr(info.signedAt),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlHelmChartProvenanceRecord), nil
}

// provenanceInfo holds the fields parsed out of a .prov file.
type provenanceInfo struct {
	signed        bool
	digest        string
	digestMatches bool
	keyId         string

	// Read from the signature packet; nil when unsigned or unreadable.
	keyAlgorithm      *string
	hashAlgorithm     *string
	signatureVersion  *int64
	issuerFingerprint *string
	signedAt          *time.Time
}

// parseProvenance decodes a Helm .prov file. The file is a PGP clear-signed
// message whose body is the chart's Chart.yaml followed by a "files:" block
// mapping each packaged file to its sha256. Parsing is offline: the issuer
// key ID comes from the signature packet, and digestMatches is computed by
// comparing the recorded digest against the archive's locally computed
// sha256 (no keyring, no registry).
func parseProvenance(provData []byte, archiveSHA256 string) provenanceInfo {
	var info provenanceInfo

	block, _ := clearsign.Decode(provData)
	if block == nil {
		// Not a parseable clear-signed message; nothing we can report.
		return info
	}

	info.signed = block.ArmoredSignature != nil
	if sig := provenanceSignature(block); sig != nil {
		if sig.IssuerKeyId != nil {
			info.keyId = fmt.Sprintf("%016X", *sig.IssuerKeyId)
		}
		algo := pgpAlgoString(sig.PubKeyAlgo)
		info.keyAlgorithm = &algo
		hash := sig.Hash.String()
		info.hashAlgorithm = &hash
		version := int64(sig.Version)
		info.signatureVersion = &version
		if len(sig.IssuerFingerprint) > 0 {
			fp := strings.ToUpper(hex.EncodeToString(sig.IssuerFingerprint))
			info.issuerFingerprint = &fp
		}
		if !sig.CreationTime.IsZero() {
			created := sig.CreationTime.UTC()
			info.signedAt = &created
		}
	}
	info.digest = provenanceDigest(block.Plaintext)
	if info.digest != "" && archiveSHA256 != "" {
		info.digestMatches = strings.EqualFold(strings.TrimPrefix(info.digest, "sha256:"), archiveSHA256)
	}
	return info
}

// provenanceSignature returns the first signature packet of the clear-signed
// message, which identifies the signer and the algorithms without needing
// their public key. Nil when unsigned or no signature packet can be parsed.
func provenanceSignature(block *clearsign.Block) *packet.Signature {
	if block.ArmoredSignature == nil {
		return nil
	}
	reader := packet.NewReader(block.ArmoredSignature.Body)
	for {
		p, err := reader.Next()
		if err != nil {
			return nil
		}
		if sig, ok := p.(*packet.Signature); ok {
			return sig
		}
	}
}

// pgpAlgoString names an OpenPGP public-key algorithm (RFC 9580 section 9.1
// and the post-quantum additions). The names match the network provider's
// openpgp resources. An unassigned ID is reported by number.
func pgpAlgoString(algorithm packet.PublicKeyAlgorithm) string {
	switch algorithm {
	case packet.PubKeyAlgoRSA:
		return "rsa"
	case packet.PubKeyAlgoRSAEncryptOnly:
		return "rsa_encrypt_only"
	case packet.PubKeyAlgoRSASignOnly:
		return "rsa_sign_only"
	case packet.PubKeyAlgoElGamal:
		return "elgamal"
	case packet.PubKeyAlgoDSA:
		return "dsa"
	case packet.PubKeyAlgoECDH:
		return "ecdh"
	case packet.PubKeyAlgoECDSA:
		return "ecdsa"
	case packet.PubKeyAlgoEdDSA:
		// EdDSALegacy in RFC 9580
		return "eddsa"
	case packet.PubKeyAlgoX25519:
		return "x25519"
	case packet.PubKeyAlgoX448:
		return "x448"
	case packet.PubKeyAlgoEd25519:
		return "ed25519"
	case packet.PubKeyAlgoEd448:
		return "ed448"
	case packet.PubKeyAlgoMldsa65Ed25519:
		return "mldsa65_ed25519"
	case packet.PubKeyAlgoMldsa87Ed448:
		return "mldsa87_ed448"
	case packet.PubKeyAlgoSlhdsaShake128s:
		return "slhdsa_shake128s"
	case packet.PubKeyAlgoSlhdsaShake128f:
		return "slhdsa_shake128f"
	case packet.PubKeyAlgoSlhdsaShake256s:
		return "slhdsa_shake256s"
	case packet.PubKeyAlgoMlkem768X25519:
		return "mlkem768_x25519"
	case packet.PubKeyAlgoMlkem1024X448:
		return "mlkem1024_x448"
	}
	return fmt.Sprintf("unknown_%d", algorithm)
}

// provenanceDigest extracts the chart archive's recorded sha256 from the
// signed "files:" block. Helm builds the signed message as the chart
// metadata, a "\n...\n" separator, then the sums document, and parses the
// halves separately rather than as a YAML stream — so we split on the same
// separator and inspect each part. It returns the .tgz entry's digest,
// falling back to the first recorded file when no .tgz entry is present.
func provenanceDigest(plaintext []byte) string {
	for part := range bytes.SplitSeq(plaintext, []byte("\n...\n")) {
		var doc map[string]any
		if err := yaml.Unmarshal(part, &doc); err != nil {
			continue
		}
		files, ok := doc["files"].(map[string]any)
		if !ok {
			continue
		}
		// Prefer the .tgz entry; fall back to the lexicographically smallest
		// key so the result is deterministic regardless of map iteration order.
		names := make([]string, 0, len(files))
		for name := range files {
			names = append(names, name)
		}
		sort.Strings(names)
		var first string
		for _, name := range names {
			s, _ := files[name].(string)
			if strings.HasSuffix(name, ".tgz") {
				return s
			}
			if first == "" {
				first = s
			}
		}
		if first != "" {
			return first
		}
	}
	return ""
}
