// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func byKey(entries []Entry) map[string]Entry {
	m := map[string]Entry{}
	for _, e := range entries {
		m[e.Key] = e
	}
	return m
}

func parseAWS(t *testing.T, credentials, config string) []Entry {
	t.Helper()
	var cred, conf *AWSSharedFile
	var err error
	if credentials != "" {
		cred, err = ParseAWSSharedFile(fx(credentials), false)
		require.NoError(t, err)
	}
	if config != "" {
		conf, err = ParseAWSSharedFile(fx(config), true)
		require.NoError(t, err)
	}
	entries := ParseAWSShared("/c", cred, "/f", conf)
	requireNoSecret(t, entries...)
	return entries
}

// Synthetic: testdata/aws/{credentials,config}, hand-written in the layout
// the AWS CLI v2 writes.
func TestParseAWSShared(t *testing.T) {
	cred, err := ParseAWSSharedFile(readFixture(t, "aws/credentials"), false)
	require.NoError(t, err)
	conf, err := ParseAWSSharedFile(readFixture(t, "aws/config"), true)
	require.NoError(t, err)

	entries := ParseAWSShared("/c", cred, "/f", conf)
	requireNoSecret(t, entries...)

	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name)
	}
	// credentials profiles first, then the ones only in config; sso-session
	// and services sections are no profiles
	assert.Equal(t, []string{"default", "session", "badkey", "indented", "deploy", "helper", "legacy-sso", "sso", "web-identity"}, names)

	m := byKey(entries)
	assert.Equal(t, Entry{Key: "profile/default", File: "/c", Kind: KindAWSShared, Name: "default", KeyID: "AKIAIOSFODNN7EXAMPLE", HasSecret: true}, m["profile/default"])
	assert.Equal(t, "ASIAIOSFODNN7EXAMPLE", m["profile/session"].KeyID)
	assert.True(t, m["profile/session"].HasSecret)

	// a lower-case key ID is dropped, an empty secret is no secret
	assert.Equal(t, "", m["profile/badkey"].KeyID)
	assert.False(t, m["profile/badkey"].HasSecret)
	assert.Equal(t, "/c", m["profile/badkey"].File)

	// a section header with a trailing comment, and keys indented alike
	assert.Equal(t, "AKIAI44QH8DHBEXAMPLE", m["profile/indented"].KeyID)
	assert.True(t, m["profile/indented"].HasSecret)

	// role profile: the role and no secret of its own
	assert.Equal(t, Entry{Key: "profile/deploy", File: "/f", Kind: KindAWSShared, Name: "deploy", RoleArn: "arn:aws:iam::123456789012:role/deploy"}, m["profile/deploy"])
	// credential_process is no secret in the file
	assert.False(t, m["profile/helper"].HasSecret)
	// SSO profiles: legacy start URL and the sso-session's start URL, each
	// with the account the profile states
	assert.Equal(t, "https://legacy.awsapps.com/start", m["profile/legacy-sso"].Server)
	assert.Equal(t, "123456789012", m["profile/legacy-sso"].Account)
	assert.Equal(t, "https://corp.awsapps.com/start", m["profile/sso"].Server)
	assert.Equal(t, "210987654321", m["profile/sso"].Account)
	assert.False(t, m["profile/sso"].HasSecret)
	// a web identity token file is a secret in a file the profile names
	assert.True(t, m["profile/web-identity"].HasSecret)
	assert.Equal(t, "arn:aws:iam::123456789012:role/web", m["profile/web-identity"].RoleArn)
}

// Measured: aws-cli 2.13.39 on macOS, 2026-12-08, `aws configure
// list-profiles` and `aws configure get` over files with these lines. It
// read indented keys, took `[profile x] ; comment` as profile x, a quoted
// profile name without its quotes, and `[profile lit]` in the credentials
// file as the profile named "profile lit".
func TestParseAWSSharedFileLineRules(t *testing.T) {
	entries := parseAWS(t,
		"[default]\n  aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n  @ini:aws_secret_access_key@\n"+
			"[profile lit] ; c\naws_access_key_id = AKIAI44QH8DHBEXAMPLE\n",
		"[default]\nregion = us-east-1\n[profile x] ; comment\nrole_arn = arn:aws:iam::123456789012:role/x\n"+
			"[profile \"quoted name\"]\nregion=eu-west-1\n")
	m := byKey(entries)
	require.Len(t, m, 4)
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", m["profile/default"].KeyID)
	assert.True(t, m["profile/default"].HasSecret)
	assert.Equal(t, "AKIAI44QH8DHBEXAMPLE", m["profile/profile lit"].KeyID)
	assert.Equal(t, "arn:aws:iam::123456789012:role/x", m["profile/x"].RoleArn)
	assert.Contains(t, m, "profile/quoted name")
}

// Synthetic: the rest of the line rules. A line indented deeper than the
// key before it continues that key's value and is no key; a secret that is
// written on the continuation line is still a secret. A comment may be
// indented. A config section without the profile prefix is kept under its
// own name.
func TestParseAWSSharedFileContinuation(t *testing.T) {
	entries := parseAWS(t,
		"[nested]\ns3 =\n  aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n  @ini:aws_secret_access_key@\n"+
			"[wrapped]\naws_secret_access_key =\n    @secret@\n"+
			"[commented]\n  # aws_secret_access_key = x\n  ; another\nAWS_ACCESS_KEY_ID : AKIAI44QH8DHBEXAMPLE\n",
		"[bare]\nrole_arn = arn:aws:iam::123456789012:role/bare\n")
	m := byKey(entries)
	assert.Equal(t, "", m["profile/nested"].KeyID)
	assert.False(t, m["profile/nested"].HasSecret)
	assert.True(t, m["profile/wrapped"].HasSecret)
	assert.False(t, m["profile/commented"].HasSecret)
	assert.Equal(t, "AKIAI44QH8DHBEXAMPLE", m["profile/commented"].KeyID)
	assert.Equal(t, "arn:aws:iam::123456789012:role/bare", m["profile/bare"].RoleArn)
}

// Synthetic: a secret in a position that is read as an identifier is not
// kept: a role_arn that is no role ARN, user information and a query in a
// start URL, an account that is no account ID, and a profile name too long
// to be a name.
func TestParseAWSSharedNoSecretInIdentifiers(t *testing.T) {
	long := "@secret@" + strings.Repeat("x", 200)
	entries := parseAWS(t,
		"[a]\nrole_arn = @secret@\nsso_account_id = @secret@\nsso_start_url = https://user:@secret@@a.awsapps.com/start?t=@secret@\n"+
			"["+long+"]\naws_access_key_id = @secret@\n",
		"[profile b]\nsso_session = s\n[sso-session s]\nsso_start_url = https://@secret@@b.awsapps.com/start\n")
	require.Len(t, entries, 3)
	m := byKey(entries)
	assert.Equal(t, Entry{Key: "profile/a", File: "/c", Kind: KindAWSShared, Name: "a", Server: "https://a.awsapps.com/start"}, m["profile/a"])
	assert.Equal(t, "https://b.awsapps.com/start", m["profile/b"].Server)
	// the long name is dropped and the entry keeps its place in the file
	assert.Equal(t, Entry{Key: "profile/#1", File: "/c", Kind: KindAWSShared}, m["profile/#1"])
}

// Synthetic: a profile split over both files is one entry; the key ID's
// file is the entry's file.
func TestParseAWSSharedMerge(t *testing.T) {
	entries := parseAWS(t,
		"[ci]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\n@ini:aws_secret_access_key@\n",
		"[profile ci]\nrole_arn: arn:aws:iam::123456789012:role/ci\n")
	require.Len(t, entries, 1)
	assert.Equal(t, Entry{Key: "profile/ci", File: "/c", Kind: KindAWSShared, Name: "ci", KeyID: "AKIAIOSFODNN7EXAMPLE", RoleArn: "arn:aws:iam::123456789012:role/ci", HasSecret: true}, entries[0])

	// only the config file
	entries = parseAWS(t, "", "[profile ci]\nrole_arn: arn:aws:iam::123456789012:role/ci\n")
	require.Len(t, entries, 1)
	assert.Equal(t, "/f", entries[0].File)
	assert.False(t, entries[0].HasSecret)
}

// Synthetic: lines the AWS CLI's parser refuses.
func TestParseAWSSharedFileMalformed(t *testing.T) {
	for name, in := range map[string]string{
		"key before section": "aws_access_key_id = AKIAIOSFODNN7EXAMPLE\n",
		"open section":       "[default\n",
		"no delimiter":       "[default]\njunk\n",
		"empty section":      "[ ]\n",
	} {
		_, err := ParseAWSSharedFile([]byte(in), false)
		assert.Error(t, err, name)
	}
}

// Synthetic: testdata/aws/sso/cache, hand-written in the layout of
// `aws sso login` (AWS CLI v2) and of the older CLI's UTC timestamp.
func TestParseAWSSSOCache(t *testing.T) {
	// with a refresh token the entry is usable until the client
	// registration ends, not until the access token does
	e, err := ParseAWSSSOCache(readFixture(t, "aws/sso/cache/0123456789abcdef.json"))
	require.NoError(t, err)
	require.NotNil(t, e)
	requireNoSecret(t, *e)
	want := time.Date(2027, 3, 8, 21, 0, 0, 0, time.UTC)
	assert.Equal(t, Entry{Kind: KindAWSSSOCache, Server: "https://corp.awsapps.com/start", HasSecret: true, ExpiresAt: &want}, *e)

	// an access token only: its expiry
	e, err = ParseAWSSSOCache(readFixture(t, "aws/sso/cache/legacy.json"))
	require.NoError(t, err)
	require.NotNil(t, e)
	assert.True(t, e.HasSecret)
	assert.Equal(t, time.Date(2019, 11, 14, 4, 5, 45, 0, time.UTC), *e.ExpiresAt)

	// a refresh token and no registration expiry: no expiry is stated
	e, err = ParseAWSSSOCache(fx(`{"startUrl": "https://x.awsapps.com/start", @json:refreshToken@, "expiresAt": "2026-12-08T22:00:00Z"}`))
	require.NoError(t, err)
	assert.True(t, e.HasSecret)
	assert.Nil(t, e.ExpiresAt)

	// a client registration has no start URL and is no entry
	e, err = ParseAWSSSOCache(readFixture(t, "aws/sso/cache/botocore-client-id-us-east-1.json"))
	require.NoError(t, err)
	assert.Nil(t, e)

	// no token: no secret, and no expiry is null rather than year 1
	e, err = ParseAWSSSOCache([]byte(`{"startUrl": "https://x.awsapps.com/start", "accessToken": ""}`))
	require.NoError(t, err)
	assert.False(t, e.HasSecret)
	assert.Nil(t, e.ExpiresAt)

	// user information in the start URL is not kept
	e, err = ParseAWSSSOCache(fx(`{"startUrl": "https://u:@secret@@x.awsapps.com/start"}`))
	require.NoError(t, err)
	requireNoSecret(t, *e)
	assert.Equal(t, "https://x.awsapps.com/start", e.Server)

	_, err = ParseAWSSSOCache([]byte(`{"startUrl": "https://x.awsapps.com/start", "expiresAt": "tomorrow"}`))
	assert.Error(t, err)
}
