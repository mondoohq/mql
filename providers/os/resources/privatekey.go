// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto/dsa" //nolint:staticcheck // DSA is deprecated, but we still detect legacy DSA keys for crypto-posture auditing
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"sync"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"golang.org/x/crypto/ssh"
)

// mqlPrivatekeyInternal caches the parsed key details so the independently
// lazy-loaded publicKeyAlgorithm and publicKeyBits accessors don't each
// re-parse the payload. The result is computed inside parseOnce, whose
// happens-before guarantee makes the captured info/err safe to read afterward.
type mqlPrivatekeyInternal struct {
	parseOnce sync.Once
	parsed    privateKeyInfo
	parseErr  error
}

// privateKeyInfo is what can be learned about a private key without its
// passphrase. Algorithm is empty and Bits is 0 when they are not known.
type privateKeyInfo struct {
	Encrypted bool
	Algorithm string
	Bits      int64
}

// inspectPrivateKey reads the algorithm and size of a PEM or OpenSSH private
// key. An encrypted key is not an error: OpenSSH-format keys carry their public
// key in the clear, legacy PEM encryption still names the algorithm in the
// block type, and an encrypted PKCS#8 key reveals neither.
func inspectPrivateKey(data []byte) (privateKeyInfo, error) {
	key, err := ssh.ParseRawPrivateKey(data)
	if err == nil {
		algo, bits := privateKeyAlgorithmBits(key)
		return privateKeyInfo{Algorithm: algo, Bits: bits}, nil
	}

	if passphraseErr, ok := errors.AsType[*ssh.PassphraseMissingError](err); ok {
		info := privateKeyInfo{Encrypted: true}
		if passphraseErr.PublicKey != nil {
			if cpk, ok := passphraseErr.PublicKey.(ssh.CryptoPublicKey); ok {
				info.Algorithm, info.Bits = publicKeyAlgorithmBits(cpk.CryptoPublicKey())
			}
			return info, nil
		}
		if block, _ := pem.Decode(data); block != nil {
			info.Algorithm = pemBlockAlgorithm[block.Type]
		}
		return info, nil
	}

	block, _ := pem.Decode(data)
	if block == nil {
		return privateKeyInfo{}, err
	}
	switch block.Type {
	case "ENCRYPTED PRIVATE KEY":
		// PKCS#8 encrypted keys (`openssl pkcs8 -topk8 -v2 aes256`) are not
		// supported by x/crypto/ssh; the algorithm sits inside the ciphertext.
		return privateKeyInfo{Encrypted: true}, nil
	case "DSA PRIVATE KEY":
		// x/crypto/ssh no longer reads DSA keys (removed in v0.59.0).
		if key, ok := parseLegacyDSAPrivateKey(block.Bytes); ok {
			return privateKeyInfo{Algorithm: "DSA", Bits: int64(key.P.BitLen())}, nil
		}
	case "OPENSSH PRIVATE KEY":
		// x/crypto/ssh does not decode OpenSSH-format DSA keys, which
		// ssh-keygen 7.8 and later write, but the format stores the public
		// key and cipher name in the clear, which is all that is reported here.
		if info, ok := inspectOpenSSHKeyHeader(block.Bytes); ok {
			return info, nil
		}
	}
	return privateKeyInfo{}, err
}

// legacyDSAPrivateKey is the body of a "DSA PRIVATE KEY" PEM block, as
// OpenSSL and ssh-keygen before 7.8 write it.
type legacyDSAPrivateKey struct {
	Version       int
	P, Q, G, Y, X *big.Int
}

func parseLegacyDSAPrivateKey(der []byte) (*dsa.PrivateKey, bool) {
	var k legacyDSAPrivateKey
	rest, err := asn1.Unmarshal(der, &k)
	if err != nil || len(rest) != 0 || k.Version != 0 || k.P == nil || k.P.Sign() <= 0 {
		return nil, false
	}
	return &dsa.PrivateKey{
		PublicKey: dsa.PublicKey{Parameters: dsa.Parameters{P: k.P, Q: k.Q, G: k.G}, Y: k.Y},
		X:         k.X,
	}, true
}

// parseSSHDSAPublicKey decodes an "ssh-dss" public key blob (RFC 4253
// section 6.6), which x/crypto/ssh no longer parses.
func parseSSHDSAPublicKey(blob []byte) (*dsa.PublicKey, bool) {
	var w struct {
		Type       string
		P, Q, G, Y *big.Int
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &w); err != nil || w.Type != ssh.InsecureKeyAlgoDSA || len(w.Rest) != 0 || w.P.Sign() <= 0 {
		return nil, false
	}
	return &dsa.PublicKey{Parameters: dsa.Parameters{P: w.P, Q: w.Q, G: w.G}, Y: w.Y}, true
}

const opensshKeyMagic = "openssh-key-v1\x00"

// opensshKeyHeader is the unencrypted part of an openssh-key-v1 private key
// (PROTOCOL.key in the OpenSSH sources), up to and including the first
// public key. The private key section follows and is not read.
type opensshKeyHeader struct {
	CipherName string
	KdfName    string
	KdfOpts    string
	NumKeys    uint32
	PubKey     []byte
	Rest       []byte `ssh:"rest"`
}

// inspectOpenSSHKeyHeader reads the algorithm, size and encryption of an
// openssh-key-v1 key from its unencrypted header. ok is false when the data
// is not a well-formed header.
func inspectOpenSSHKeyHeader(data []byte) (privateKeyInfo, bool) {
	if !bytes.HasPrefix(data, []byte(opensshKeyMagic)) {
		return privateKeyInfo{}, false
	}
	var hdr opensshKeyHeader
	if err := ssh.Unmarshal(data[len(opensshKeyMagic):], &hdr); err != nil || hdr.NumKeys != 1 {
		return privateKeyInfo{}, false
	}
	// The cipher name is in the clear whatever the key type.
	info := privateKeyInfo{Encrypted: hdr.CipherName != "none"}
	if dsaPub, ok := parseSSHDSAPublicKey(hdr.PubKey); ok {
		info.Algorithm, info.Bits = publicKeyAlgorithmBits(dsaPub)
		return info, true
	}
	pub, err := ssh.ParsePublicKey(hdr.PubKey)
	if err != nil {
		info.Algorithm, info.Bits = openSSHKeyTypeAlgorithmBits(hdr.PubKey)
		return info, true
	}
	if cpk, ok := pub.(ssh.CryptoPublicKey); ok {
		info.Algorithm, info.Bits = publicKeyAlgorithmBits(cpk.CryptoPublicKey())
	}
	return info, true
}

// openSSHKeyTypeAlgorithmBits names the algorithm and size of a public key
// blob whose type golang.org/x/crypto/ssh does not know, such as
// ssh-mldsa44-ed25519@openssh.com, as ssh-keygen -l prints them. Both are
// unknown ("", 0) for a type sshutil does not list or a blob that does not
// decode.
func openSSHKeyTypeAlgorithmBits(blob []byte) (string, int64) {
	var hdr struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &hdr); err != nil || len(hdr.Rest) == 0 {
		return "", 0
	}
	t, ok := sshutil.OpenSSHKeyType(hdr.Type)
	if !ok {
		return "", 0
	}
	return t.ShortName, t.Bits
}

// pemBlockAlgorithm maps legacy PEM block types, which stay readable when the
// body is encrypted, to the algorithm names publicKeyAlgorithm reports.
var pemBlockAlgorithm = map[string]string{
	"RSA PRIVATE KEY": "RSA",
	"EC PRIVATE KEY":  "ECDSA",
	"DSA PRIVATE KEY": "DSA",
}

func privateKeyAlgorithmBits(key any) (string, int64) {
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return "RSA", int64(k.N.BitLen())
	case *ecdsa.PrivateKey:
		return "ECDSA", int64(k.Curve.Params().BitSize)
	case ed25519.PrivateKey, *ed25519.PrivateKey:
		return "Ed25519", 256
	case *dsa.PrivateKey:
		return "DSA", int64(k.P.BitLen())
	case *mldsa.PrivateKey:
		return publicKeyAlgorithmBits(k.PublicKey())
	case *ssh.CompositePrivateKey:
		return publicKeyAlgorithmBits(k.Public())
	default:
		return "", 0
	}
}

// publicKeyAlgorithmBits reports ML-DSA keys by the size of their encoded
// public key, the same measure Ed25519 uses (32 bytes, 256 bits), so the
// ML-DSA-44, -65 and -87 parameter sets read 10496, 15616 and 20736.
func publicKeyAlgorithmBits(key any) (string, int64) {
	switch k := key.(type) {
	case *rsa.PublicKey:
		return "RSA", int64(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA", int64(k.Curve.Params().BitSize)
	case ed25519.PublicKey:
		return "Ed25519", 256
	case *dsa.PublicKey:
		return "DSA", int64(k.P.BitLen())
	case *mldsa.PublicKey:
		return "ML-DSA", int64(k.Parameters().PublicKeySize() * 8)
	case *ssh.CompositePublicKey:
		// golang.org/x/crypto/ssh reads composite keys such as
		// ssh-mldsa44-ed25519 from v0.61 on; report them as ssh-keygen -l
		// does, the same as when it could not read them.
		pub, err := ssh.NewPublicKey(k)
		if err != nil {
			return "", 0
		}
		t, ok := sshutil.OpenSSHKeyType(pub.Type())
		if !ok {
			return "", 0
		}
		return t.ShortName, t.Bits
	default:
		return "", 0
	}
}

func initPrivatekey(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in privatekey initialization, it must be a string")
		}
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return nil, nil, err
		}
		args["file"] = llx.ResourceData(f, "file")
	}

	return args, nil, nil
}

func (r *mqlPrivatekey) id() (string, error) {
	// TODO: use path or hash depending on initialization

	file := r.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	if file.Data == nil {
		return "", errors.New("no file provided")
	}

	return "privatekey:" + file.Data.Path.Data, nil
}

// pem reads the key file. user.sshkeys sets pem when it creates the resource,
// so this runs only for a key created from a path.
func (r *mqlPrivatekey) pem() (string, error) {
	file := r.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	if file.Data == nil {
		r.Pem.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	content := file.Data.GetContent()
	if content.Error != nil {
		return "", classifyFsError(content.Error)
	}
	// file.content is null, without an error, for a file that does not exist.
	if content.IsNull() {
		err := fmt.Errorf("private key %s does not exist", file.Data.Path.Data)
		if plugin.StructuredErrors() {
			err = llx.NotFound(err)
		}
		return "", err
	}
	return content.Data, nil
}

// encrypted reports whether the key is passphrase-protected. A key that
// cannot be decoded reads as not encrypted, as it does in user.sshkeys.
func (r *mqlPrivatekey) encrypted() (bool, error) {
	pemData := r.GetPem()
	if pemData.Error != nil {
		return false, pemData.Error
	}
	if pemData.IsNull() {
		r.Encrypted.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	info, err := r.parseKey()
	if err != nil {
		return false, err
	}
	return info.Encrypted, nil
}

// parseKey inspects the resource's PEM payload once and caches the result, so
// the independently lazy-loaded publicKeyAlgorithm and publicKeyBits accessors
// share a single parse per query.
func (r *mqlPrivatekey) parseKey() (privateKeyInfo, error) {
	r.parseOnce.Do(func() {
		pemData := r.GetPem()
		if pemData.Error != nil {
			r.parseErr = pemData.Error
			return
		}
		if pemData.Data == "" {
			return
		}
		r.parsed = unknownIfUnparsable(inspectPrivateKey([]byte(pemData.Data)))
	})
	return r.parsed, r.parseErr
}

// seedParsedKey stores the result of an inspectPrivateKey call the caller has
// already made on this resource's PEM, so parseKey does not parse it again.
func (r *mqlPrivatekey) seedParsedKey(info privateKeyInfo, err error) {
	r.parseOnce.Do(func() {
		r.parsed = unknownIfUnparsable(info, err)
	})
}

// unknownIfUnparsable turns a key that cannot be decoded into one whose
// algorithm and size are unknown (null), instead of an error. One such file,
// for example an explicit-curve EC key from OpenSSL 1.0.2 that OpenSSH
// rejects too, must not fail publicKeyAlgorithm for every key in ~/.ssh.
func unknownIfUnparsable(info privateKeyInfo, err error) privateKeyInfo {
	if err != nil {
		log.Debug().Err(err).Msg("privatekey> cannot decode key, algorithm and size are unknown")
		return privateKeyInfo{}
	}
	return info
}

func (r *mqlPrivatekey) publicKeyAlgorithm() (string, error) {
	info, err := r.parseKey()
	if err != nil {
		return "", err
	}
	if info.Algorithm == "" {
		r.PublicKeyAlgorithm.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return info.Algorithm, nil
}

func (r *mqlPrivatekey) publicKeyBits() (int64, error) {
	info, err := r.parseKey()
	if err != nil {
		return 0, err
	}
	if info.Bits == 0 {
		r.PublicKeyBits.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return info.Bits, nil
}
