// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package cloudcreds reads the public identifiers out of the credential files
// that cloud CLIs, kubectl and Docker write into a user's home directory.
//
// Every parser decodes into types that declare only the keys it reads. A key
// that holds a secret is either not declared at all or declared as present,
// which records whether the key has a value and keeps none of it. No parser
// returns, logs or quotes a secret value, and no error message quotes file
// content: errors name the format and, for line-based formats, the line.
package cloudcreds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Kinds of credential file.
const (
	KindAWSShared    = "aws-shared"
	KindAWSSSOCache  = "aws-sso-cache"
	KindGcloudADC    = "gcloud-adc"
	KindAzureCLI     = "azure-cli"
	KindKubeconfig   = "kubeconfig"
	KindDockerConfig = "docker-config"
)

// Entry is what a parser may keep. It has no field for a secret value. A
// string field that is empty was not stated by the file.
type Entry struct {
	// Key identifies the entry within its file and kind. It is built from
	// cleaned identifiers only.
	Key string
	// File is the path of the file the entry belongs to, for the kinds that
	// read more than one file (AWS shared files, Azure CLI). Other parsers
	// leave it empty and the caller knows the file.
	File string

	Kind      string
	Name      string
	KeyID     string
	Principal string
	Account   string
	Tenant    string
	RoleArn   string
	Server    string
	HasSecret bool
	// HasSecretErr is set when the file that would decide HasSecret exists
	// and could not be evaluated. HasSecret is then meaningless.
	HasSecretErr error
	ExpiresAt    *time.Time
}

// present records that a key exists and has a non-empty value, and keeps
// nothing else. It is the only type a secret key may be decoded into.
type present bool

// UnmarshalJSON sets p unless b is null or an empty string, and discards b.
func (p *present) UnmarshalJSON(b []byte) error {
	b = bytes.TrimSpace(b)
	*p = present(len(b) > 0 && !bytes.Equal(b, []byte("null")) && !bytes.Equal(b, []byte(`""`)))
	return nil
}

// UnmarshalYAML sets p unless the node is null or an empty scalar, and
// discards the node's value.
func (p *present) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		*p = present(n.Tag != "!!null" && n.Value != "")
	case yaml.MappingNode, yaml.SequenceNode:
		*p = present(len(n.Content) > 0)
	default:
		*p = false
	}
	return nil
}

var _ json.Unmarshaler = (*present)(nil)
var _ yaml.Unmarshaler = (*present)(nil)

var (
	awsKeyIDPattern   = regexp.MustCompile(`^(AKIA|ASIA)[A-Z0-9]{16}$`)
	awsAccountPattern = regexp.MustCompile(`^[0-9]{12}$`)
	roleArnPattern    = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	guidPattern       = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)
	// secretNamePattern matches the name of an environment variable or flag
	// that carries a secret or the path of one: AWS_SECRET_ACCESS_KEY,
	// AZURE_CLIENT_SECRET, --token, --oidc-client-secret. It does not match
	// AWS_ACCESS_KEY_ID or --token-cache-dir.
	secretNamePattern = regexp.MustCompile(`(?i)(token|secret|password|passwd|key)([_-]file)?$`)
)

// awsKeyID returns v when it has the shape of an AWS access key ID, and ""
// for any other value.
func awsKeyID(v string) string {
	if awsKeyIDPattern.MatchString(v) {
		return v
	}
	return ""
}

// awsAccount returns v when it is a 12-digit AWS account ID, else "".
func awsAccount(v string) string {
	if awsAccountPattern.MatchString(v) {
		return v
	}
	return ""
}

// roleArn returns v when it has the shape of an IAM role ARN, else "".
func roleArn(v string) string {
	if roleArnPattern.MatchString(v) {
		return v
	}
	return ""
}

// guid returns v when it is a GUID, as Azure tenant and subscription IDs
// are, else "".
func guid(v string) string {
	if guidPattern.MatchString(v) {
		return v
	}
	return ""
}

// maxIdentifierLength bounds the names a parser keeps.
const maxIdentifierLength = 128

// identifier returns v when it can be a name: at most maxIdentifierLength
// bytes of printable characters with no leading or trailing space. Any
// other value returns "".
func identifier(v string) string {
	if v == "" || len(v) > maxIdentifierLength || !utf8.ValidString(v) || strings.TrimSpace(v) != v {
		return ""
	}
	for _, r := range v {
		if !unicode.IsPrint(r) {
			return ""
		}
	}
	return v
}

// endpoint returns a URL or registry name without its user information,
// query and fragment, which can each carry a credential. A value that is
// not a name afterwards returns "".
func endpoint(v string) string {
	scheme, rest := "", v
	if i := strings.Index(v, "://"); i >= 0 {
		scheme, rest = v[:i+3], v[i+3:]
	}
	if i := strings.IndexAny(rest, "?#"); i >= 0 {
		rest = rest[:i]
	}
	authority, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		authority, path = rest[:i], rest[i:]
	}
	if i := strings.LastIndexByte(authority, '@'); i >= 0 {
		authority = authority[i+1:]
	}
	if authority == "" || strings.ContainsAny(scheme+authority+path, " @") {
		return ""
	}
	return identifier(scheme + authority + path)
}

// Identifier returns v when it can be kept as a name, and "" otherwise.
func Identifier(v string) string {
	return identifier(v)
}

// entryKey returns the cleaned name as the entry's key, or its position in
// the file when the name was not kept.
func entryKey(prefix, name string, index int) string {
	if name == "" {
		return fmt.Sprintf("%s#%d", prefix, index)
	}
	return prefix + name
}

// stripBOM removes a UTF-8 byte order mark, which the Azure CLI writes at
// the start of its JSON files.
func stripBOM(b []byte) []byte {
	return bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
}

// jsonError describes a JSON decode failure without quoting the input. A
// syntax error gives the byte offset, a type error the field name.
func jsonError(format string, err error) error {
	var syn *json.SyntaxError
	if errors.As(err, &syn) {
		return fmt.Errorf("%s: not valid JSON at byte %d", format, syn.Offset)
	}
	var typ *json.UnmarshalTypeError
	if errors.As(err, &typ) {
		return fmt.Errorf("%s: unexpected JSON %s for field %q", format, typ.Value, typ.Field)
	}
	return fmt.Errorf("%s: not valid JSON", format)
}

var yamlLinePattern = regexp.MustCompile(`line (\d+)`)

// yamlError describes a YAML decode failure without quoting the input: yaml
// type errors include the offending value, so only the line number is kept.
func yamlError(format string, err error) error {
	if m := yamlLinePattern.FindStringSubmatch(err.Error()); m != nil {
		return fmt.Errorf("%s: not valid YAML at line %s", format, m[1])
	}
	return fmt.Errorf("%s: not valid YAML", format)
}
