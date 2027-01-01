// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// sshString is one length-prefixed field of an SSH public key blob (RFC 4251).
func sshString(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

// publicKeyLine builds an OpenSSH public key line from the fields of its
// blob, and returns the fingerprint ssh-keygen -l prints for it. The keys of
// these tests are built here, from fixed bytes that are no one's key, so no
// key material is checked in.
func publicKeyLine(algorithm, comment string, fields ...[]byte) (line, fingerprint string) {
	blob := sshString([]byte(algorithm))
	for _, f := range fields {
		blob = append(blob, sshString(f)...)
	}
	sum := sha256.Sum256(blob)
	line = algorithm + " " + base64.StdEncoding.EncodeToString(blob)
	if comment != "" {
		line += " " + comment
	}
	return line, "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])
}

// ed25519KeyLine is a syntactically valid Ed25519 public key: 32 fixed bytes.
func ed25519KeyLine(comment string) (line, fingerprint string) {
	point := make([]byte, 32)
	for i := range point {
		point[i] = byte(i + 1)
	}
	return publicKeyLine("ssh-ed25519", comment, point)
}

// rsaKeyLine is a syntactically valid RSA public key with a modulus of the
// given size. The modulus is not a product of two primes.
func rsaKeyLine(bits int, comment string) (line, fingerprint string) {
	n := new(big.Int).Lsh(big.NewInt(1), uint(bits-1))
	n.Add(n, big.NewInt(1))
	// An mpint with the high bit set carries a leading zero byte.
	modulus := append([]byte{0}, n.Bytes()...)
	return publicKeyLine("ssh-rsa", comment, []byte{1, 0, 1}, modulus)
}

// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-profile,
// with the authorized keys replaced by keys built in the test and the
// referral block left out.
func profileJSON(authorizedKeys ...string) string {
	keys := "null"
	if authorizedKeys != nil {
		keys = "["
		for i, k := range authorizedKeys {
			if i > 0 {
				keys += ","
			}
			keys += fmt.Sprintf("%q", k)
		}
		keys += "]"
	}
	return `{"authentication_type":"password","authorized_keys":` + keys + `,"email":"example-user@gmail.com","email_notifications":true,"ip_whitelist_enabled":false,"lish_auth_method":"keys_only","restricted":false,"timezone":"US/Eastern","two_factor_auth":true,"uid":1234,"username":"example_user","verified_phone_number":"+5555555555"}`
}

// Synthetic: a user who signs in through a third-party identity provider,
// with no second factor, no phone number and Lish open to passwords; the API
// documents null for the unset fields. No target showed this.
const profileThirdParty = `{"authentication_type":"github","authorized_keys":null,"email":"dev@example.org","lish_auth_method":"password_keys","restricted":true,"two_factor_auth":false,"uid":77,"username":"dev","verified_phone_number":null}`

func testProfile(t *testing.T, routes apiRoutes) (*mqlLinodeProfile, *apiCalls) {
	t.Helper()
	r, calls := testRoot(t, routes)
	p := r.GetProfile()
	require.NoError(t, p.Error)
	require.NotNil(t, p.Data)
	return p.Data, calls
}

// Synthetic: profileJSON and profileThirdParty.
func TestProfile(t *testing.T) {
	t.Run("password login with two factors and Lish keys", func(t *testing.T) {
		edLine, edFingerprint := ed25519KeyLine("laptop")
		rsaLine, rsaFingerprint := rsaKeyLine(2048, "")
		p, calls := testProfile(t, apiRoutes{"/profile": profileJSON(edLine, rsaLine, "not a key")})

		assert.Equal(t, "example_user", p.Username.Data)
		assert.Equal(t, "example-user@gmail.com", p.Email.Data)
		assert.False(t, p.Restricted.Data)
		assert.True(t, p.TwoFactorEnabled.Data)
		assert.Equal(t, "password", p.AuthenticationType.Data)
		assert.True(t, p.HasVerifiedPhoneNumber.Data)
		assert.Equal(t, "keys_only", p.LishAuthMethod.Data)

		require.Len(t, p.LishAuthorizedKeys.Data, 3)
		assert.Equal(t, map[string]any{
			"algorithm": "ssh-ed25519", "bits": int64(256), "fingerprint": edFingerprint, "comment": "laptop",
		}, p.LishAuthorizedKeys.Data[0])
		assert.Equal(t, map[string]any{
			"algorithm": "ssh-rsa", "bits": int64(2048), "fingerprint": rsaFingerprint, "comment": nil,
		}, p.LishAuthorizedKeys.Data[1])
		// A line that is no key keeps its place, so the count stays right.
		assert.Equal(t, map[string]any{
			"algorithm": nil, "bits": nil, "fingerprint": nil, "comment": nil,
		}, p.LishAuthorizedKeys.Data[2])

		id, err := p.id()
		require.NoError(t, err)
		assert.Equal(t, "linode.profile/example_user", id)
		assert.Equal(t, 1, calls.get("/profile"))
	})

	t.Run("third-party login without a second factor", func(t *testing.T) {
		p, _ := testProfile(t, apiRoutes{"/profile": profileThirdParty})
		assert.Equal(t, "github", p.AuthenticationType.Data)
		assert.True(t, p.Restricted.Data)
		assert.False(t, p.TwoFactorEnabled.Data)
		assert.False(t, p.HasVerifiedPhoneNumber.Data)
		assert.Equal(t, "password_keys", p.LishAuthMethod.Data)
		assert.Empty(t, p.LishAuthorizedKeys.Data)
	})

	// Synthetic: a token without the account scope; no target showed this.
	t.Run("a refused read is a forbidden error naming the scope", func(t *testing.T) {
		r, _ := testRoot(t, apiRoutes{"/profile": `!403 {"errors":[{"reason":"Your OAuth token is not authorized to use this endpoint."}]}`})
		p := r.GetProfile()
		require.Error(t, p.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(p.Error))
	})
}

// Synthetic: profileJSON, userRestricted and userUnrestricted.
func TestProfileUser(t *testing.T) {
	t.Run("the profile's user is found in the user list", func(t *testing.T) {
		p, _ := testProfile(t, apiRoutes{
			"/profile":       profileJSON(),
			"/account/users": page(userUnrestricted, userRestricted),
		})
		u := p.GetUser()
		require.NoError(t, u.Error)
		require.NotNil(t, u.Data)
		assert.Equal(t, "example_user", u.Data.Username.Data)
		assert.True(t, u.Data.Restricted.Data)
	})

	t.Run("a user that is not listed is null", func(t *testing.T) {
		p, _ := testProfile(t, apiRoutes{
			"/profile":       profileJSON(),
			"/account/users": page(userUnrestricted),
		})
		u := p.GetUser()
		require.NoError(t, u.Error)
		assert.True(t, u.IsNull())
	})

	t.Run("a restricted user cannot list users", func(t *testing.T) {
		p, _ := testProfile(t, apiRoutes{
			"/profile":       profileThirdParty,
			"/account/users": `!403 {"errors":[{"reason":"Unauthorized"}]}`,
		})
		u := p.GetUser()
		require.Error(t, u.Error)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(u.Error))
	})
}

func TestProfileTrustedDevices(t *testing.T) {
	p, _ := testProfile(t, apiRoutes{
		"/profile": profileJSON(),
		"/profile/devices": page(
			// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-devices
			`{"created":"2018-01-01T01:01:01","expiry":"2018-01-31T01:01:01","id":123,"last_authenticated":"2018-01-05T12:57:12","last_remote_addr":"203.0.113.1","user_agent":"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_13_4) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/66.0.3359.181 Safari/537.36 Vivaldi/1.95.1077.60"}`,
			// Synthetic: a device that was trusted and never used again; no target showed this.
			`{"created":"2020-02-02T02:02:02","expiry":"2020-03-03T02:02:02","id":124,"last_authenticated":null,"last_remote_addr":null,"user_agent":"curl/8.0"}`,
		),
	})
	devices := p.GetTrustedDevices()
	require.NoError(t, devices.Error)
	require.Len(t, devices.Data, 2)

	d := devices.Data[0].(*mqlLinodeProfileTrustedDevice)
	assert.Equal(t, int64(123), d.Id.Data)
	assert.Contains(t, d.UserAgent.Data, "Vivaldi/1.95")
	assert.Equal(t, "203.0.113.1", d.LastRemoteAddress.Data)
	assert.Equal(t, "2018-01-01T01:01:01Z", d.CreatedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
	assert.Equal(t, "2018-01-05T12:57:12Z", d.LastAuthenticatedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
	assert.Equal(t, "2018-01-31T01:01:01Z", d.ExpiresAt.Data.UTC().Format("2006-01-02T15:04:05Z"))

	unused := devices.Data[1].(*mqlLinodeProfileTrustedDevice)
	assert.True(t, unused.LastAuthenticatedAt.IsNull(), "a device that never logged in has a null last login")
	assert.True(t, unused.LastRemoteAddress.IsNull())
	assert.Equal(t, 2020, unused.ExpiresAt.Data.Year())
}

func TestProfileAuthorizedApps(t *testing.T) {
	p, _ := testProfile(t, apiRoutes{
		"/profile": profileJSON(),
		"/profile/apps": page(
			// Synthetic: from https://techdocs.akamai.com/linode-api/reference/get-profile-apps
			`{"created":"2018-01-01T00:01:01","expiry":"2018-01-15T00:01:01","id":123,"label":"example-app","scopes":"linodes:read_only","thumbnail_url":null,"website":"example.org"}`,
			// Synthetic: an app with full access, two scopes and no website; no target showed this.
			`{"created":"2021-05-05T05:05:05","expiry":"2021-05-19T05:05:05","id":124,"label":"deployer","scopes":"* account:read_write","thumbnail_url":null,"website":null}`,
		),
	})
	apps := p.GetAuthorizedApps()
	require.NoError(t, apps.Error)
	require.Len(t, apps.Data, 2)

	scoped := apps.Data[0].(*mqlLinodeProfileAuthorizedApp)
	assert.Equal(t, int64(123), scoped.Id.Data)
	assert.Equal(t, "example-app", scoped.Label.Data)
	assert.Equal(t, []any{"linodes:read_only"}, scoped.Scopes.Data)
	assert.False(t, scoped.HasFullAccess.Data)
	assert.Equal(t, "example.org", scoped.Website.Data)
	assert.Equal(t, "2018-01-01T00:01:01Z", scoped.CreatedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))
	assert.Equal(t, "2018-01-15T00:01:01Z", scoped.ExpiresAt.Data.UTC().Format("2006-01-02T15:04:05Z"))

	full := apps.Data[1].(*mqlLinodeProfileAuthorizedApp)
	assert.Equal(t, []any{"*", "account:read_write"}, full.Scopes.Data)
	assert.True(t, full.HasFullAccess.Data)
	assert.True(t, full.Website.IsNull())
}

func TestProfileSSHKeys(t *testing.T) {
	edLine, edFingerprint := ed25519KeyLine("user@host")
	rsaLine, _ := rsaKeyLine(1024, "")
	p, _ := testProfile(t, apiRoutes{
		"/profile": profileJSON(),
		"/profile/sshkeys": page(
			// Synthetic: the record shape of https://techdocs.akamai.com/linode-api/reference/get-ssh-keys,
			// with keys built in the test.
			fmt.Sprintf(`{"created":"2018-01-01T00:01:01","id":42,"label":"My SSH Key","ssh_key":%q}`, edLine),
			// Synthetic: a short RSA key, which a weak-key audit looks for; no target showed this.
			fmt.Sprintf(`{"created":"2019-01-01T00:00:00","id":43,"label":"old","ssh_key":%q}`, rsaLine),
			// Synthetic: a key the parser cannot read; no target showed this.
			`{"created":null,"id":44,"label":"broken","ssh_key":"ssh-rsa not-base64"}`,
		),
	})
	keys := p.GetSshKeys()
	require.NoError(t, keys.Error)
	require.Len(t, keys.Data, 3)

	ed := keys.Data[0].(*mqlLinodeProfileSshKey)
	assert.Equal(t, int64(42), ed.Id.Data)
	assert.Equal(t, "My SSH Key", ed.Label.Data)
	assert.Equal(t, "ssh-ed25519", ed.Algorithm.Data)
	assert.Equal(t, int64(256), ed.Bits.Data)
	assert.Equal(t, edFingerprint, ed.Fingerprint.Data)
	assert.Equal(t, "2018-01-01T00:01:01Z", ed.CreatedAt.Data.UTC().Format("2006-01-02T15:04:05Z"))

	rsa := keys.Data[1].(*mqlLinodeProfileSshKey)
	assert.Equal(t, "ssh-rsa", rsa.Algorithm.Data)
	assert.Equal(t, int64(1024), rsa.Bits.Data)

	broken := keys.Data[2].(*mqlLinodeProfileSshKey)
	assert.True(t, broken.Algorithm.IsNull(), "an unreadable key has a null algorithm, not an empty one")
	assert.True(t, broken.Bits.IsNull(), "an unreadable key has null bits, not 0")
	assert.True(t, broken.Fingerprint.IsNull())
	assert.True(t, broken.CreatedAt.IsNull())
}
