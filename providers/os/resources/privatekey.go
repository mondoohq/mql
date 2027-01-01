// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // DSA is deprecated, but we still detect legacy DSA keys for crypto-posture auditing
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/sshutil"
	"go.mondoo.com/mql/providers/os/connection/shared"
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
	case "PRIVATE KEY":
		// OpenSSL's default ML-DSA encoding, which crypto/x509 refuses.
		if key, ok := parseMLDSASeedAndExpandedKey(block.Bytes); ok {
			algo, bits := privateKeyAlgorithmBits(key)
			return privateKeyInfo{Algorithm: algo, Bits: bits}, nil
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

// sshDSAKeyType names a DSA key in an SSH public key blob. x/crypto/ssh
// deprecates its constant for it, but hosts still have such keys.
const sshDSAKeyType = "ssh-dss"

// parseSSHDSAPublicKey decodes an "ssh-dss" public key blob (RFC 4253
// section 6.6), which x/crypto/ssh no longer parses.
func parseSSHDSAPublicKey(blob []byte) (*dsa.PublicKey, bool) {
	var w struct {
		Type       string
		P, Q, G, Y *big.Int
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &w); err != nil || w.Type != sshDSAKeyType || len(w.Rest) != 0 || w.P.Sign() <= 0 {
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
	hdr, ok := parseOpenSSHKeyHeader(data)
	if !ok {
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

// parseOpenSSHKeyHeader reads the unencrypted header of an openssh-key-v1
// key. ok is false when the data is not a well-formed header holding one
// key.
func parseOpenSSHKeyHeader(data []byte) (opensshKeyHeader, bool) {
	if !bytes.HasPrefix(data, []byte(opensshKeyMagic)) {
		return opensshKeyHeader{}, false
	}
	var hdr opensshKeyHeader
	if err := ssh.Unmarshal(data[len(opensshKeyMagic):], &hdr); err != nil || hdr.NumKeys != 1 {
		return opensshKeyHeader{}, false
	}
	return hdr, true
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

// fpSource says where publicKeyFingerprint found the public key.
type fpSource int

const (
	fpSourceNone fpSource = iota
	// fpSourceKey is the public half of a key that decodes without a passphrase.
	fpSourceKey
	// fpSourcePassphraseHeader is the clear header of an encrypted
	// openssh-key-v1 key, as golang.org/x/crypto/ssh returns it.
	fpSourcePassphraseHeader
	// fpSourceOpenSSHHeader is the openssh-key-v1 header read directly: a key
	// type golang.org/x/crypto/ssh does not decode, or a private section
	// that does not decode.
	fpSourceOpenSSHHeader
	// fpSourcePuTTY is the Public-Lines section of a PuTTY key file.
	fpSourcePuTTY
	// fpSourcePubFile is the .pub file beside an encrypted key.
	fpSourcePubFile
)

// maxPubKeyFileSize bounds the .pub file read beside a private key. A
// 16384-bit RSA public key is about 2.8 KB.
const maxPubKeyFileSize = 64 << 10

// sshFingerprint is the fingerprint ssh-keygen -lf prints for a public key:
// SHA256: and the unpadded base64 of the SHA-256 digest of the key in SSH
// wire format. A certificate reads as the key it certifies.
func sshFingerprint(pub ssh.PublicKey) string {
	if cert, ok := pub.(*ssh.Certificate); ok {
		pub = cert.Key
	}
	return ssh.FingerprintSHA256(pub)
}

var (
	errPublicKeyBlobMalformed = errors.New("not a public key in SSH wire format")
	errCertifiedKeyNotRead    = errors.New("the key certified by a certificate of this type is not read")
)

// publicKeyBlobFingerprint is sshFingerprint for a public key in SSH wire
// format. A key type golang.org/x/crypto/ssh does not know, such as
// OpenSSH's ssh-mldsa44-ed25519, is hashed as it stands, which is what
// ssh-keygen does for every key. A known type that does not decode is
// errPublicKeyBlobMalformed, and a certificate of an unknown type is
// errCertifiedKeyNotRead, because its fingerprint is that of the key inside.
func publicKeyBlobFingerprint(blob []byte) (string, error) {
	if pub, err := ssh.ParsePublicKey(blob); err == nil {
		return sshFingerprint(pub), nil
	}
	var hdr struct {
		Type string
		Rest []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &hdr); err != nil || len(hdr.Rest) == 0 {
		return "", errPublicKeyBlobMalformed
	}
	key, ok := sshutil.ParsePublicKeyLine(hdr.Type + " " + base64.StdEncoding.EncodeToString(blob))
	if !ok {
		return "", errPublicKeyBlobMalformed
	}
	if strings.Contains(hdr.Type, "-cert-") {
		return "", errCertifiedKeyNotRead
	}
	return key.Fingerprint, nil
}

// publicKeyFingerprint returns the SSH fingerprint of the public key of a
// private key file and where it came from. The private part of an encrypted
// key is never decrypted.
//
// The public key is taken from the file itself wherever the format holds it
// in the clear. Only an encrypted PEM or PKCS#8 key, which hides it, is
// answered from the .pub file beside it. Any other file that yields no key
// is an error, so that a stray .pub never names a key the file does not hold.
func publicKeyFingerprint(fs afero.Fs, path string, data []byte) (string, fpSource, error) {
	key, parseErr := ssh.ParseRawPrivateKey(data)
	if parseErr == nil {
		signer, err := ssh.NewSignerFromKey(key)
		if err != nil {
			// for example a P-224 key: SSH has no key type for it
			return "", fpSourceNone, llx.NotApplicable(fmt.Errorf("privatekey %s: this key has no SSH fingerprint: %w", path, err))
		}
		return sshFingerprint(signer.PublicKey()), fpSourceKey, nil
	}
	if passphraseErr, ok := errors.AsType[*ssh.PassphraseMissingError](parseErr); ok && passphraseErr.PublicKey != nil {
		return sshFingerprint(passphraseErr.PublicKey), fpSourcePassphraseHeader, nil
	}

	malformed := func() (string, fpSource, error) {
		return "", fpSourceNone, llx.MalformedData(fmt.Errorf("privatekey %s: the file does not hold a private key that decodes", path))
	}

	block, _ := pem.Decode(data)
	if block == nil {
		if blob, ok := puttyPublicKeyBlob(data); ok {
			if fp, err := publicKeyBlobFingerprint(blob); err == nil {
				return fp, fpSourcePuTTY, nil
			}
		}
		return malformed()
	}

	if block.Type == "OPENSSH PRIVATE KEY" {
		// The header is what ssh-keygen -lf prints for a key it cannot
		// load, whether the key type is unknown here or the private
		// section does not decode.
		if hdr, ok := parseOpenSSHKeyHeader(block.Bytes); ok {
			if fp, err := publicKeyBlobFingerprint(hdr.PubKey); err == nil {
				return fp, fpSourceOpenSSHHeader, nil
			}
		}
		return malformed()
	}

	if format := encryptedKeyFormat(block); format != "" {
		if path != "" {
			fp, err := readPubKeyFile(fs, path+".pub")
			if err != nil {
				return "", fpSourceNone, err
			}
			if fp != "" {
				return fp, fpSourcePubFile, nil
			}
		}
		return "", fpSourceNone, llx.NotFound(fmt.Errorf("privatekey %s: no public key: encrypted %s key without a .pub file", path, format))
	}

	if strings.HasSuffix(block.Type, "PRIVATE KEY") && isDERSequence(block.Bytes) {
		// for example an EC key that spells out its curve parameters
		return "", fpSourceNone, llx.NotApplicable(fmt.Errorf("privatekey %s: the encoding of this key is not supported: %w", path, parseErr))
	}
	return malformed()
}

// isDERSequence reports whether data is one complete DER SEQUENCE, the
// outer shape of every PEM private key format.
func isDERSequence(data []byte) bool {
	var raw asn1.RawValue
	rest, err := asn1.Unmarshal(data, &raw)
	return err == nil && len(rest) == 0 && raw.Class == asn1.ClassUniversal && raw.Tag == asn1.TagSequence && raw.IsCompound
}

// puttyPublicKeyBlob returns the public key of a PuTTY key file (.ppk) in
// SSH wire format. The file keeps it in the clear in its Public-Lines
// section, also when the private part is encrypted.
func puttyPublicKeyBlob(data []byte) ([]byte, bool) {
	lines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	if !strings.HasPrefix(lines[0], "PuTTY-User-Key-File-") {
		return nil, false
	}
	for i, line := range lines {
		n, ok := strings.CutPrefix(line, "Public-Lines: ")
		if !ok {
			continue
		}
		count, err := strconv.Atoi(strings.TrimSpace(n))
		if err != nil || count < 1 || count > len(lines)-i-1 {
			return nil, false
		}
		blob, err := base64.StdEncoding.DecodeString(strings.Join(lines[i+1:i+1+count], ""))
		return blob, err == nil
	}
	return nil, false
}

// encryptedKeyFormat names the format of an encrypted private key whose
// public key cannot be read without the passphrase, or is empty when the
// block is not such a key.
func encryptedKeyFormat(block *pem.Block) string {
	if block.Type == "ENCRYPTED PRIVATE KEY" {
		return "PKCS#8"
	}
	//nolint:staticcheck // legacy PEM encryption is the format being detected
	if x509.IsEncryptedPEMBlock(block) {
		return "PEM"
	}
	return ""
}

// readPubKeyFile returns the fingerprint of the public key in a .pub file.
// It is empty, without an error, when there is no such file.
func readPubKeyFile(fs afero.Fs, path string) (string, error) {
	pub, err := readPubKey(fs, path)
	if err != nil || pub == nil {
		return "", err
	}
	return sshFingerprint(pub), nil
}

// readPubKey returns the public key in a .pub file. It is nil, without an
// error, when there is no such file. Only a regular file counts: a symbolic
// link is not followed, so the answer cannot be taken from a file elsewhere,
// and no more than maxPubKeyFileSize is read.
func readPubKey(fs afero.Fs, path string) (ssh.PublicKey, error) {
	var fi os.FileInfo
	var err error
	if l, ok := fs.(afero.Lstater); ok {
		fi, _, err = l.LstatIfPossible(path)
	} else {
		fi, err = fs.Stat(path)
	}
	if err != nil {
		if isAbsentPath(err) {
			return nil, nil
		}
		return nil, classifyFsError(err)
	}
	if !fi.Mode().IsRegular() {
		log.Debug().Str("path", path).Msg("privatekey> .pub is not a regular file, ignored")
		return nil, nil
	}
	f, err := fs.Open(path)
	if err != nil {
		if isAbsentPath(err) {
			return nil, nil
		}
		return nil, classifyFsError(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxPubKeyFileSize+1))
	if err != nil {
		return nil, classifyFsError(err)
	}
	if len(data) > maxPubKeyFileSize {
		log.Debug().Str("path", path).Msg("privatekey> .pub is larger than a public key, ignored")
		return nil, nil
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey(data)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("privatekey: %s does not hold an SSH public key", path))
	}
	return pub, nil
}

// fingerprint reads the PEM payload through the resource, not through the
// runtime, so a query on fingerprint does not fetch or record pem.
func (r *mqlPrivatekey) fingerprint() (string, error) {
	pemData := r.GetPem()
	if pemData.Error != nil {
		return "", pemData.Error
	}
	if pemData.IsNull() {
		r.Fingerprint.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}

	path := ""
	if file := r.GetFile(); file.Error == nil && file.Data != nil {
		path = file.Data.Path.Data
	}
	conn, ok := r.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return "", errors.New("privatekey fingerprint needs a connection with a file system")
	}
	fp, _, err := publicKeyFingerprint(conn.FileSystem(), path, []byte(pemData.Data))
	return fp, err
}

// spkiSha256Hex is the lowercase hex SHA-256 digest of a DER
// subjectPublicKeyInfo, the encoding certificate.spkiSha256 uses.
func spkiSha256Hex(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

var oidPublicKeyDSA = asn1.ObjectIdentifier{1, 2, 840, 10040, 4, 1}

// dsaPublicKeySPKI encodes a DSA public key as a DER subjectPublicKeyInfo
// (RFC 3279 section 2.3.2), which crypto/x509 no longer writes.
func dsaPublicKeySPKI(k *dsa.PublicKey) ([]byte, bool) {
	if k == nil || k.P == nil || k.Q == nil || k.G == nil || k.Y == nil {
		return nil, false
	}
	params, err := asn1.Marshal(struct{ P, Q, G *big.Int }{k.P, k.Q, k.G})
	if err != nil {
		return nil, false
	}
	y, err := asn1.Marshal(k.Y)
	if err != nil {
		return nil, false
	}
	der, err := asn1.Marshal(struct {
		Algorithm pkix.AlgorithmIdentifier
		PublicKey asn1.BitString
	}{
		Algorithm: pkix.AlgorithmIdentifier{Algorithm: oidPublicKeyDSA, Parameters: asn1.RawValue{FullBytes: params}},
		PublicKey: asn1.BitString{Bytes: y, BitLength: len(y) * 8},
	})
	return der, err == nil
}

// publicKeySPKI encodes a public key as a DER subjectPublicKeyInfo, the form
// a certificate for the key carries. ok is false for a key that has no such
// form, such as a composite SSH key.
func publicKeySPKI(pub any) ([]byte, bool) {
	if pub == nil {
		return nil, false
	}
	if k, ok := pub.(*dsa.PublicKey); ok {
		return dsaPublicKeySPKI(k)
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, false
	}
	return der, true
}

// privateKeySPKIOf is publicKeySPKI for the public half of a parsed private
// key. Only the public half leaves this function.
func privateKeySPKIOf(key any) ([]byte, bool) {
	if k, ok := key.(*dsa.PrivateKey); ok {
		return dsaPublicKeySPKI(&k.PublicKey)
	}
	if k, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		return publicKeySPKI(k.Public())
	}
	return nil, false
}

// sshPublicKeySPKI is publicKeySPKI for an SSH public key. A certificate
// reads as the key it certifies.
func sshPublicKeySPKI(pub ssh.PublicKey) ([]byte, bool) {
	if cert, ok := pub.(*ssh.Certificate); ok {
		pub = cert.Key
	}
	cpk, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, false
	}
	return publicKeySPKI(cpk.CryptoPublicKey())
}

// sshBlobSPKI is publicKeySPKI for a public key in SSH wire format.
func sshBlobSPKI(blob []byte) ([]byte, bool) {
	if dsaPub, ok := parseSSHDSAPublicKey(blob); ok {
		return dsaPublicKeySPKI(dsaPub)
	}
	pub, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return nil, false
	}
	return sshPublicKeySPKI(pub)
}

// privateKeySPKI returns the DER subjectPublicKeyInfo of the public half of
// a private key file, or nil when the file yields no public key or the key
// has no such form. The private part of an encrypted key is never decrypted.
//
// The public key is looked for where publicKeyFingerprint looks: in the file
// itself wherever the format holds it in the clear, and in the .pub file
// beside an encrypted PEM or PKCS#8 key, which hides it. The only errors are
// those of reading that .pub file.
func privateKeySPKI(fs afero.Fs, path string, data []byte) ([]byte, error) {
	key, parseErr := ssh.ParseRawPrivateKey(data)
	if parseErr == nil {
		der, _ := privateKeySPKIOf(key)
		return der, nil
	}
	if passphraseErr, ok := errors.AsType[*ssh.PassphraseMissingError](parseErr); ok && passphraseErr.PublicKey != nil {
		der, _ := sshPublicKeySPKI(passphraseErr.PublicKey)
		return der, nil
	}

	block, _ := pem.Decode(data)
	if block == nil {
		if blob, ok := puttyPublicKeyBlob(data); ok {
			der, _ := sshBlobSPKI(blob)
			return der, nil
		}
		return nil, nil
	}

	if block.Type == "OPENSSH PRIVATE KEY" {
		if hdr, ok := parseOpenSSHKeyHeader(block.Bytes); ok {
			der, _ := sshBlobSPKI(hdr.PubKey)
			return der, nil
		}
		return nil, nil
	}

	if encryptedKeyFormat(block) != "" {
		if path == "" {
			return nil, nil
		}
		pub, err := readPubKey(fs, path+".pub")
		if err != nil || pub == nil {
			return nil, err
		}
		der, _ := sshPublicKeySPKI(pub)
		return der, nil
	}

	switch block.Type {
	case "DSA PRIVATE KEY":
		// x/crypto/ssh no longer reads DSA keys.
		if key, ok := parseLegacyDSAPrivateKey(block.Bytes); ok {
			der, _ := privateKeySPKIOf(key)
			return der, nil
		}
	case "PRIVATE KEY":
		// PKCS#8 keys x/crypto/ssh has no SSH key type for, such as X25519.
		if key, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
			der, _ := privateKeySPKIOf(key)
			return der, nil
		}
		if key, ok := parseMLDSASeedAndExpandedKey(block.Bytes); ok {
			der, _ := privateKeySPKIOf(key)
			return der, nil
		}
	}
	return nil, nil
}

var mldsaParametersByOID = []struct {
	oid    asn1.ObjectIdentifier
	params mldsa.Parameters
}{
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 17}, mldsa.MLDSA44()},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}, mldsa.MLDSA65()},
	{asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 19}, mldsa.MLDSA87()},
}

// parseMLDSASeedAndExpandedKey reads an unencrypted PKCS#8 ML-DSA key in the
// "both" form of RFC 9881 section 6, a SEQUENCE of the 32-byte seed and the
// expanded key. It is what `openssl genpkey` writes by default, and
// crypto/x509 reads only the seed-only form. The key is rebuilt from the
// seed; the expanded key is not read and not compared with it. A key that
// holds only the expanded form is not read.
func parseMLDSASeedAndExpandedKey(der []byte) (*mldsa.PrivateKey, bool) {
	var p8 struct {
		Version    int
		Algorithm  pkix.AlgorithmIdentifier
		PrivateKey []byte
		Attributes asn1.RawValue `asn1:"optional,tag:0"`
	}
	if rest, err := asn1.Unmarshal(der, &p8); err != nil || len(rest) != 0 {
		return nil, false
	}
	for _, known := range mldsaParametersByOID {
		if !p8.Algorithm.Algorithm.Equal(known.oid) {
			continue
		}
		var both struct{ Seed, Expanded []byte }
		if rest, err := asn1.Unmarshal(p8.PrivateKey, &both); err != nil || len(rest) != 0 || len(both.Seed) != mldsa.PrivateKeySize {
			return nil, false
		}
		key, err := mldsa.NewPrivateKey(known.params, both.Seed)
		return key, err == nil
	}
	return nil, false
}

// spkiSha256 reads the PEM payload through the resource, as fingerprint does.
// A key whose public half cannot be read is null, not an error, so that it
// stays listed beside the keys that can be identified.
func (r *mqlPrivatekey) spkiSha256() (string, error) {
	null := func() (string, error) {
		r.SpkiSha256.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	pemData := r.GetPem()
	if pemData.Error != nil {
		return "", pemData.Error
	}
	if pemData.IsNull() {
		return null()
	}

	path := ""
	if file := r.GetFile(); file.Error == nil && file.Data != nil {
		path = file.Data.Path.Data
	}
	var fs afero.Fs
	if conn, ok := r.MqlRuntime.Connection.(shared.Connection); ok {
		fs = conn.FileSystem()
	} else {
		// without a file system only the key file itself is read
		path = ""
	}
	der, err := privateKeySPKI(fs, path, []byte(pemData.Data))
	if err != nil {
		return "", err
	}
	if der == nil {
		return null()
	}
	return spkiSha256Hex(der), nil
}
