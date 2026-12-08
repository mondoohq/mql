// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Every fixture under testdata/ is Synthetic: written by hand in the layout
// each tool writes. The files are templates that hold no secret-shaped
// value: readFixture writes a placeholder secret in at each marker, so that
// every secret of a fixture is the sentinel MQLSECRET-<n>. Every key ID is
// an AWS documentation example.
const secretSentinel = "MQLSECRET-"

var fixtureMarker = regexp.MustCompile(`@(json|yaml|ini|secret)(?::([A-Za-z_-]+))?@`)

// fx expands the markers of a fixture template: `@json:key@`, `@yaml:key@`
// and `@ini:key@` become the key with a sentinel as its value in that
// format, and `@secret@` becomes a bare sentinel.
func fx(tmpl string) []byte {
	n := 0
	return fixtureMarker.ReplaceAllFunc([]byte(tmpl), func(m []byte) []byte {
		n++
		sub := fixtureMarker.FindSubmatch(m)
		key, secret := string(sub[2]), fmt.Sprintf("%s%d", secretSentinel, n)
		switch string(sub[1]) {
		case "json":
			return []byte(strconv.Quote(key) + ": " + strconv.Quote(secret))
		case "yaml":
			return []byte(key + ": " + secret)
		case "ini":
			return []byte(key + " = " + secret)
		}
		return []byte(secret)
	})
}

func readFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	return fx(string(b))
}

// requireNoSecret fails when any entry, marshaled to JSON, carries a secret
// sentinel.
func requireNoSecret(t *testing.T, entries ...Entry) {
	t.Helper()
	b, err := json.Marshal(entries)
	require.NoError(t, err)
	require.NotContains(t, string(b), secretSentinel)
}

// secretKeys are the keys whose value is a secret, per format. A struct in
// this package may only declare them with type present.
var secretKeys = map[string]bool{
	"aws_secret_access_key": true,
	"aws_session_token":     true,
	"accessToken":           true,
	"refreshToken":          true,
	"clientSecret":          true,
	"private_key":           true,
	"refresh_token":         true,
	"client_secret":         true,
	"secret":                true,
	"token":                 true,
	"client-key-data":       true,
	"client-key":            true,
	"password":              true,
	"id-token":              true,
	"access-token":          true,
	"refresh-token":         true,
	"client-secret":         true,
	"auth":                  true,
	"identitytoken":         true,
	"registrytoken":         true,
	"credential_process":    true,
	"tokenFile":             true,
	"certificate":           true,
	"client_assertion":      true,
	"value":                 true,
}

// Synthetic: guards that no decode type can hold a secret value. Fails when
// a parser declares a secret key with a type other than present.
func TestNoSecretTypedField(t *testing.T) {
	types := []reflect.Type{
		reflect.TypeOf(awsSSOCache{}),
		reflect.TypeOf(gcloudADC{}),
		reflect.TypeOf(gcloudNested{}),
		reflect.TypeOf(AzureTokenCache{}),
		reflect.TypeOf(AzureProfile{}),
		reflect.TypeOf(azureServicePrincipal{}),
		reflect.TypeOf(kubeconfig{}),
		reflect.TypeOf(dockerConfig{}),
		reflect.TypeOf(Entry{}),
	}
	presentType := reflect.TypeOf(present(false))
	seen := map[reflect.Type]bool{}
	checked := 0
	var walk func(t reflect.Type)
	walk = func(rt reflect.Type) {
		for rt.Kind() == reflect.Pointer || rt.Kind() == reflect.Slice || rt.Kind() == reflect.Map {
			rt = rt.Elem()
		}
		if rt.Kind() != reflect.Struct || seen[rt] {
			return
		}
		seen[rt] = true
		for i := 0; i < rt.NumField(); i++ {
			f := rt.Field(i)
			for _, tag := range []string{f.Tag.Get("json"), f.Tag.Get("yaml")} {
				name, _, _ := strings.Cut(tag, ",")
				if secretKeys[name] {
					checked++
					assert.Equal(t, presentType, f.Type, "%s.%s holds secret key %q", rt.Name(), f.Name, name)
				}
			}
			walk(f.Type)
		}
	}
	for _, rt := range types {
		walk(rt)
	}
	// the walk reaches the declared presence keys
	assert.Equal(t, 22, checked)
	for _, name := range []string{"Secret", "Token", "Password", "PrivateKey", "SecretAccessKey"} {
		_, ok := reflect.TypeOf(Entry{}).FieldByName(name)
		assert.False(t, ok, "Entry must have no field %s", name)
	}
}

// Synthetic: presence decoding for JSON and YAML; no target showed this.
func TestPresent(t *testing.T) {
	for in, want := range map[string]bool{`"x"`: true, `""`: false, `null`: false, `{"a":1}`: true, `0`: true} {
		var v struct {
			P present `json:"p"`
		}
		require.NoError(t, json.Unmarshal([]byte(`{"p":`+in+`}`), &v), in)
		assert.Equal(t, want, bool(v.P), in)
	}
	var absent struct {
		P present `json:"p"`
	}
	require.NoError(t, json.Unmarshal([]byte(`{}`), &absent))
	assert.False(t, bool(absent.P))
}

// Synthetic: the shape checks that decide what an identifier field keeps.
func TestIdentifierShapes(t *testing.T) {
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", awsKeyID("AKIAIOSFODNN7EXAMPLE"))
	assert.Equal(t, "ASIAIOSFODNN7EXAMPLE", awsKeyID("ASIAIOSFODNN7EXAMPLE"))
	for _, v := range []string{"AKIA123", "akiaiosfodnn7example", "AKIAIOSFODNN7EXAMPLEX", "ABIAIOSFODNN7EXAMPLE"} {
		assert.Equal(t, "", awsKeyID(v), v)
	}

	for _, v := range []string{"arn:aws:iam::123456789012:role/deploy", "arn:aws-us-gov:iam::123456789012:role/path/to/r", "arn:aws-cn:iam::123456789012:role/a+b=c,d.e@f_g-h"} {
		assert.Equal(t, v, roleArn(v), v)
	}
	for _, v := range []string{secretSentinel + "1", "arn:aws:iam::123456789012:user/u", "arn:aws:iam::1:role/r", "arn:aws:iam::123456789012:role/", "arn:aws:iam::123456789012:role/a b", "arn:aws:sts::123456789012:assumed-role/r/s"} {
		assert.Equal(t, "", roleArn(v), v)
	}

	assert.Equal(t, "123456789012", awsAccount("123456789012"))
	assert.Equal(t, "", awsAccount("12345678901"))
	assert.Equal(t, "", awsAccount(secretSentinel+"1"))
	assert.Equal(t, "22222222-2222-2222-2222-222222222222", guid("22222222-2222-2222-2222-222222222222"))
	assert.Equal(t, "", guid("organizations"))

	assert.Equal(t, "profile with space", identifier("profile with space"))
	assert.Equal(t, "", identifier(""))
	assert.Equal(t, "", identifier(" padded"))
	assert.Equal(t, "", identifier("line\nbreak"))
	assert.Equal(t, "", identifier("bad\xffutf8"))
	assert.Equal(t, strings.Repeat("a", 128), identifier(strings.Repeat("a", 128)))
	assert.Equal(t, "", identifier(strings.Repeat("a", 129)))
}

// Synthetic: user information, query and fragment are cut from a URL and
// from a registry name, each of which can carry a credential.
func TestEndpoint(t *testing.T) {
	s := secretSentinel + "1"
	for in, want := range map[string]string{
		"https://k.example.com:6443":                 "https://k.example.com:6443",
		"https://admin:" + s + "@k.example.com":      "https://k.example.com",
		"https://" + s + "@k.example.com/path":       "https://k.example.com/path",
		"https://k.example.com/start?token=" + s:     "https://k.example.com/start",
		"https://k.example.com/start#" + s:           "https://k.example.com/start",
		"user:" + s + "@registry.example.com":        "registry.example.com",
		"user:" + s + "@registry.example.com:5000/a": "registry.example.com:5000/a",
		"ghcr.io":                      "ghcr.io",
		"https://index.docker.io/v1/":  "https://index.docker.io/v1/",
		"https://k.example.com/a@" + s: "",
		"https://":                     "",
		"has space.example.com":        "",
		"":                             "",
	} {
		got := endpoint(in)
		assert.Equal(t, want, got, in)
		assert.NotContains(t, got, secretSentinel, in)
	}
}

// Synthetic: decode errors never quote input; a type error in YAML includes
// the offending value in yaml.v3's own message.
func TestErrorsDoNotQuoteContent(t *testing.T) {
	_, err := ParseKubeconfig([]byte("contexts:\n- name: [MQLSECRET-kubeconfig-9]\n"))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secretSentinel)
	assert.Contains(t, err.Error(), "line 2")

	_, err = ParseDockerConfig([]byte(`{"auths": ["MQLSECRET-docker-config-9"]}`))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secretSentinel)

	_, err = ParseGcloudADC([]byte(`{"type": "service_account", "private_key": MQLSECRET-gcloud-adc-9}`))
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secretSentinel)

	_, err = ParseAWSSharedFile([]byte("[default]\nMQLSECRET-aws-shared-9\n"), false)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), secretSentinel)
	assert.Contains(t, err.Error(), "line 2")
}
