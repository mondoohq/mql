// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// TestIamPolicyCacheKeysAreDistinct is the regression test for the deleted
// mqlAwsIamPolicy.id(). CreateResource keys the runtime cache on
// name + "\x00" + MqlID() and returns the *cached* instance on a hit, so a
// resource with no id() and no explicit __id gave every IAM policy in a scan
// the empty key -- and every one after the first resolved to the first one's
// data. A wildcard-Allow check then inspected a single arbitrary policy.
//
// This goes through CreateResource rather than asserting the id() formula
// directly: the previous SageMaker tests asserted the formula and passed while
// production ids were all empty.
func TestIamPolicyCacheKeysAreDistinct(t *testing.T) {
	runtime := testRuntime()

	first, err := CreateResource(runtime, "aws.iam.policy", map[string]*llx.RawData{
		"arn": llx.StringData("arn:aws:iam::111111111111:policy/first"),
	})
	require.NoError(t, err)

	second, err := CreateResource(runtime, "aws.iam.policy", map[string]*llx.RawData{
		"arn": llx.StringData("arn:aws:iam::111111111111:policy/second"),
	})
	require.NoError(t, err)

	assert.NotEmpty(t, first.MqlID(), "policy must have a non-empty cache key")
	assert.NotEqual(t, first.MqlID(), second.MqlID(), "two policies must not share a cache key")

	// The second call must return the second policy, not the cached first one.
	require.NotSame(t, first, second)
	assert.Equal(t, "arn:aws:iam::111111111111:policy/second",
		second.(*mqlAwsIamPolicy).Arn.Data)
}

// TestIamLoginProfileCacheKeysAreDistinct covers the login profile, whose id
// method was named `init` -- a name the code generator never registers -- so
// __id stayed empty and every user reported the first user's console-password
// profile. Keying on the creation timestamp would also collide for users
// created within the same second.
func TestIamLoginProfileCacheKeysAreDistinct(t *testing.T) {
	runtime := testRuntime()

	alice, err := CreateResource(runtime, "aws.iam.loginProfile", map[string]*llx.RawData{
		"__id":                  llx.StringData("arn:aws:iam::111111111111:user/alice/loginProfile"),
		"passwordResetRequired": llx.BoolData(true),
	})
	require.NoError(t, err)

	bob, err := CreateResource(runtime, "aws.iam.loginProfile", map[string]*llx.RawData{
		"__id":                  llx.StringData("arn:aws:iam::111111111111:user/bob/loginProfile"),
		"passwordResetRequired": llx.BoolData(false),
	})
	require.NoError(t, err)

	assert.NotEqual(t, alice.MqlID(), bob.MqlID())
	assert.True(t, alice.(*mqlAwsIamLoginProfile).PasswordResetRequired.Data)
	assert.False(t, bob.(*mqlAwsIamLoginProfile).PasswordResetRequired.Data)
}

// TestIsServiceLinkedRolePath pins the one signal IAM gives for a
// service-linked role. roles() derived it inline while initAwsIamRole did not
// set the field at all, so a role reached through the init reported null --
// and since that init-built resource is cached under the role ARN, a query
// touching aws.iam.role(...) degraded isServiceLinked to null for
// aws.iam.roles in the same scan.
func TestIsServiceLinkedRolePath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want bool
	}{
		{"service-linked", "/aws-service-role/", true},
		{"service-linked with service", "/aws-service-role/elasticbeanstalk.amazonaws.com/", true},
		{"plain role", "/", false},
		{"customer path", "/my-team/", false},
		{"empty path", "", false},
		// A customer-chosen path that merely mentions the segment is not
		// service-linked: IAM only treats the leading prefix as the signal.
		{"prefix not at start", "/team/aws-service-role/", false},
		// The trailing slash in the prefix is load-bearing: a customer path that
		// merely starts with the same characters must not be reported as
		// service-linked.
		{"similar prefix", "/aws-service-role-ish/", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, isServiceLinkedRolePath(tc.path))
		})
	}
}

func TestVirtualMfaDeviceArgsUserArn(t *testing.T) {
	enabled := time.Date(2023, 1, 8, 9, 25, 27, 0, time.UTC)

	t.Run("assigned to root", func(t *testing.T) {
		// Root device: ListVirtualMFADevices reports the root user by ARN with no
		// UserName. Account ID and serial number are placeholders.
		args := virtualMfaDeviceArgs(iamtypes.VirtualMFADevice{
			SerialNumber: aws.String("arn:aws:iam::123456789012:mfa/authenticator"),
			EnableDate:   aws.Time(enabled),
			User:         &iamtypes.User{Arn: aws.String("arn:aws:iam::123456789012:root")},
		})
		assert.Equal(t, "arn:aws:iam::123456789012:root", args["userArn"].Value)
	})

	t.Run("assigned to an IAM user", func(t *testing.T) {
		// IAM user device: the response carries both the ARN and the UserName.
		// Account ID and names are placeholders.
		args := virtualMfaDeviceArgs(iamtypes.VirtualMFADevice{
			SerialNumber: aws.String("arn:aws:iam::123456789012:mfa/alice"),
			EnableDate:   aws.Time(enabled),
			User: &iamtypes.User{
				Arn:      aws.String("arn:aws:iam::123456789012:user/alice"),
				UserName: aws.String("alice"),
			},
		})
		assert.Equal(t, "arn:aws:iam::123456789012:user/alice", args["userArn"].Value)
	})

	t.Run("unassigned", func(t *testing.T) {
		// A device created but never enabled has no User. Placeholder serial number.
		args := virtualMfaDeviceArgs(iamtypes.VirtualMFADevice{
			SerialNumber: aws.String("arn:aws:iam::123456789012:mfa/spare"),
		})
		assert.Nil(t, args["userArn"].Value)
	})
}

// Synthetic: SAML key hash entries; no target showed this.
func TestSamlKeyHashesToMap(t *testing.T) {
	t.Run("hashes are grouped by issuer", func(t *testing.T) {
		got := samlKeyHashesToMap([]iamtypes.SAMLKeyHashEntry{
			{IssuerURL: aws.String("https://idp-a.example.com"), KeyHashes: []string{"h1", "h2"}},
			{IssuerURL: aws.String("https://idp-b.example.com"), KeyHashes: []string{"h3"}},
			{IssuerURL: aws.String("https://idp-a.example.com"), KeyHashes: []string{"h4"}},
		})
		assert.Equal(t, map[string]any{
			"https://idp-a.example.com": []any{"h1", "h2", "h4"},
			"https://idp-b.example.com": []any{"h3"},
		}, got)
	})

	t.Run("no entries is an empty map", func(t *testing.T) {
		assert.Empty(t, samlKeyHashesToMap(nil))
	})
}

// Synthetic: context provider key definitions; no target showed this.
func TestContextProviderKeyMappings(t *testing.T) {
	got := contextProviderKeyMappings([]iamtypes.ContextProviderKeyDefinition{
		{SourceKey: aws.String("email"), TargetKey: aws.String("user_email")},
		{SourceKey: aws.String("dept")},
		{TargetKey: aws.String("orphan")},
	})
	assert.Equal(t, map[string]any{
		"email": "user_email",
		"dept":  "",
	}, got)
}

func TestIamServerCertificateWithoutBody(t *testing.T) {
	// Synthetic: IAM requires a certificate body on upload, so no target
	// returned one without it; the field must still read null, not error.
	c := &mqlAwsIamServerCertificate{}
	c.body = &iamtypes.ServerCertificate{}
	c.bodyFetched.Store(true)

	cert, err := c.certificate()
	require.NoError(t, err)
	assert.Nil(t, cert)
	assert.True(t, c.Certificate.IsNull())

	chain, err := c.certificateChain()
	require.NoError(t, err)
	assert.Equal(t, []any{}, chain)
}

func TestSamlSigningCertificateData(t *testing.T) {
	t.Run("IAM Identity Center metadata with two signing certificates", func(t *testing.T) {
		// Measured: aws iam get-saml-provider on the provider IAM Identity Center
		// creates, 2026-12-09. Entity URLs replaced and certificates shortened;
		// the element layout, prefixes and whitespace are as returned.
		doc := `<?xml version="1.0" encoding="UTF-8"?><md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://portal.sso.us-east-1.amazonaws.com/saml/assertion/EXAMPLE">
  <md:IDPSSODescriptor WantAuthnRequestsSigned="false" protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>TUlJQ0VSVEEx</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:KeyDescriptor use="signing">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:X509Data>
          <ds:X509Certificate>TUlJQ0VSVEEy</ds:X509Certificate>
        </ds:X509Data>
      </ds:KeyInfo>
    </md:KeyDescriptor>
    <md:SingleLogoutService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://portal.sso.us-east-1.amazonaws.com/saml/logout/EXAMPLE"/>
    <md:NameIDFormat>urn:oasis:names:tc:SAML:2.0:nameid-format:persistent</md:NameIDFormat>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://portal.sso.us-east-1.amazonaws.com/saml/assertion/EXAMPLE"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`
		got, err := samlSigningCertificateData(doc)
		require.NoError(t, err)
		assert.Equal(t, []string{"TUlJQ0VSVEEx", "TUlJQ0VSVEEy"}, got)
	})

	t.Run("use, descriptor scope, wrapping and duplicates", func(t *testing.T) {
		// Synthetic: an IdP key without a use (signing and encryption), an
		// encryption-only key, a repeated certificate, base64 wrapped across
		// lines, and a service provider descriptor; no provider showed these.
		doc := `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
  <IDPSSODescriptor>
    <KeyDescriptor><ds:KeyInfo><ds:X509Data><ds:X509Certificate>
      QUJD
      REVG
    </ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="encryption"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>RU5D</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>QUJDREVG</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
  </IDPSSODescriptor>
  <SPSSODescriptor>
    <KeyDescriptor use="signing"><ds:KeyInfo><ds:X509Data><ds:X509Certificate>U1BL</ds:X509Certificate></ds:X509Data></ds:KeyInfo></KeyDescriptor>
  </SPSSODescriptor>
</EntityDescriptor>`
		got, err := samlSigningCertificateData(doc)
		require.NoError(t, err)
		assert.Equal(t, []string{"QUJDREVG"}, got)
	})

	t.Run("empty document", func(t *testing.T) {
		got, err := samlSigningCertificateData("")
		require.NoError(t, err)
		assert.Empty(t, got)
	})

	t.Run("malformed document", func(t *testing.T) {
		// Synthetic: truncated XML.
		_, err := samlSigningCertificateData(`<EntityDescriptor><IDPSSODescriptor>`)
		assert.Error(t, err)
	})
}

func TestNewSSHPublicKeyDetail(t *testing.T) {
	// Synthetic: keys made with ssh-keygen for this test (no IAM user in the
	// test account holds an SSH key); MD5 fingerprints from `ssh-keygen -l -E md5`.
	const (
		ed25519Key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIE6ObmYReoIKcko10QPMKyd7iS7eJkFiLqBBZUzOqyyU"
		rsaKey     = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDmq8mIlX4iJQWm1iEF3ciEH5YvZ7Z66GJ5RCn79CtzeZ/4V2KSwrearosDS7kTQnCEZEzWQss0OO2m3U851DzGaLarMxjWHr+dptm/zls8UsEEMkcppvZDY48UR5GGM4br95fL6x0UCOdWL27yASCJAiu2Ooswe6K+FMrDCIF4gdlHkn0wdzfIQpDfD0uyijKv3Xt7G5UHdErpLPzlmq56uc5eJ0qXoYGi3PcQriJC2m+sHKvwP1rDNxT5OqCmxbQDjA1nFdW/cZu90Xer+vnkJDiDDfYWPXVG6RL+2+iDcLe5Pq73zUs6NihXnQkq8/jym9drjSPkVlujsSvPHtsV"
		ecdsaKey   = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBJDzQBGYnFCsUwXWR3KW3D+Xe2R+VJ1QBUbREjPvQvrV0c2RXk72MnA8aA7dFje2DpK4tp0DaSGHsxV41qaliuMXNnbUijnJP9IZjgjrkk+wXAykSdP4YVjFZP5I5/2P1g=="
	)

	tests := []struct {
		name string
		key  *iamtypes.SSHPublicKey
		want *sshPublicKeyDetail
	}{
		{
			name: "ed25519",
			key: &iamtypes.SSHPublicKey{
				SSHPublicKeyBody: aws.String(ed25519Key),
				Fingerprint:      aws.String("62:69:a0:ff:d2:4b:2b:de:32:7d:4a:64:3a:22:49:0a"),
			},
			want: &sshPublicKeyDetail{
				publicKey:   ed25519Key,
				fingerprint: "62:69:a0:ff:d2:4b:2b:de:32:7d:4a:64:3a:22:49:0a",
				algorithm:   "ssh-ed25519",
				bits:        256,
			},
		},
		{
			// Synthetic: a trailing newline on the body is trimmed from publicKey.
			name: "rsa 2048 with trailing newline",
			key: &iamtypes.SSHPublicKey{
				SSHPublicKeyBody: aws.String(rsaKey + "\n"),
				Fingerprint:      aws.String("67:72:7c:2b:29:b8:c5:a5:d2:e5:80:27:61:e1:02:bf"),
			},
			want: &sshPublicKeyDetail{
				publicKey:   rsaKey,
				fingerprint: "67:72:7c:2b:29:b8:c5:a5:d2:e5:80:27:61:e1:02:bf",
				algorithm:   "ssh-rsa",
				bits:        2048,
			},
		},
		{
			name: "ecdsa p384",
			key: &iamtypes.SSHPublicKey{
				SSHPublicKeyBody: aws.String(ecdsaKey),
				Fingerprint:      aws.String("85:50:95:0d:ce:0b:b5:14:51:ec:af:62:6d:b1:f5:a1"),
			},
			want: &sshPublicKeyDetail{
				publicKey:   ecdsaKey,
				fingerprint: "85:50:95:0d:ce:0b:b5:14:51:ec:af:62:6d:b1:f5:a1",
				algorithm:   "ecdsa-sha2-nistp384",
				bits:        384,
			},
		},
		{
			// Synthetic: a body that is not an OpenSSH key keeps its text with
			// an empty algorithm and 0 bits.
			name: "unparseable body",
			key: &iamtypes.SSHPublicKey{
				SSHPublicKeyBody: aws.String("not-a-key"),
			},
			want: &sshPublicKeyDetail{publicKey: "not-a-key"},
		},
		{
			// Synthetic: an answer without a key body.
			name: "no body",
			key:  &iamtypes.SSHPublicKey{Fingerprint: aws.String("aa:bb")},
			want: nil,
		},
		{
			name: "nil key",
			key:  nil,
			want: nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, newSSHPublicKeyDetail(tt.key))
		})
	}
}

// Synthetic: a refused ListMFADevices, on the first page or a later one, does
// not say which MFA devices the user has.
func TestIamUserMfaDevicesRefused(t *testing.T) {
	secondPageRefused := func(params any) (any, error) {
		in, ok := params.(*iam.ListMFADevicesInput)
		if !ok {
			return nil, fmt.Errorf("unexpected operation %T", params)
		}
		if in.Marker != nil {
			return refuseAll(params)
		}
		return &iam.ListMFADevicesOutput{
			MFADevices:  []iamtypes.MFADevice{{SerialNumber: aws.String("arn:aws:iam::123456789012:mfa/alice")}},
			IsTruncated: true,
			Marker:      aws.String("page2"),
		}, nil
	}
	for name, answer := range map[string]func(any) (any, error){"first page": refuseAll, "second page": secondPageRefused} {
		t.Run(name, func(t *testing.T) {
			testRefusedRead(t, "iam:ListMFADevices", answer, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
				return (&mqlAwsIamUser{MqlRuntime: rt, Name: setString("alice")}).GetMfaDevices()
			})
			// The second accessor answers from the shared fetch.
			testRefusedRead(t, "iam:ListMFADevices", answer, func(rt *plugin.Runtime) *plugin.TValue[[]any] {
				u := &mqlAwsIamUser{MqlRuntime: rt, Name: setString("alice")}
				u.GetMfaDevices()
				return u.GetAssignedMfaDevices()
			})
		})
	}
}

// Synthetic: a refused GetLoginProfile is an error with or without structured
// errors, and a missing profile stays null.
func TestIamUserLoginProfileRefused(t *testing.T) {
	user := func(t *testing.T, answer func(any) (any, error)) *mqlAwsIamUser {
		rt := testRuntime()
		rt.Connection = stubAwsConn(t, answer)
		return &mqlAwsIamUser{MqlRuntime: rt, Name: setString("alice"), Arn: setString("arn:aws:iam::123456789012:user/alice")}
	}
	t.Run("structured errors off", func(t *testing.T) {
		requireStructuredErrorsOff(t)
		require.Error(t, user(t, refuseAll).GetLoginProfile().Error)
	})
	t.Run("structured errors on", func(t *testing.T) {
		enableStructuredErrors(t)
		requireForbidden(t, user(t, refuseAll).GetLoginProfile().Error, "iam:GetLoginProfile")
	})
	t.Run("no profile", func(t *testing.T) {
		enableStructuredErrors(t)
		got := user(t, func(any) (any, error) {
			return nil, awsAPIErr(404, "NoSuchEntity", "Login Profile for User alice cannot be found.")
		}).GetLoginProfile()
		require.NoError(t, got.Error)
		assert.True(t, got.IsNull())
	})
}

// virtualMfaPages serves one page per call; the marker is the page index.
type virtualMfaPages struct {
	pages [][]iamtypes.VirtualMFADevice
	err   error // returned instead of the page after the last one
	calls []*iam.ListVirtualMFADevicesInput
}

func (f *virtualMfaPages) ListVirtualMFADevices(_ context.Context, in *iam.ListVirtualMFADevicesInput, _ ...func(*iam.Options)) (*iam.ListVirtualMFADevicesOutput, error) {
	page := len(f.calls)
	f.calls = append(f.calls, in)
	if page == len(f.pages) {
		return nil, f.err
	}
	out := &iam.ListVirtualMFADevicesOutput{VirtualMFADevices: f.pages[page]}
	if page+1 < len(f.pages) || f.err != nil {
		out.IsTruncated = true
		out.Marker = aws.String(fmt.Sprintf("page-%d", page+1))
	}
	return out, nil
}

func TestListVirtualMfaDevices(t *testing.T) {
	device := func(serial string) iamtypes.VirtualMFADevice {
		return iamtypes.VirtualMFADevice{SerialNumber: aws.String(serial)}
	}
	first := []iamtypes.VirtualMFADevice{device("arn:aws:iam::123456789012:mfa/alice")}
	second := []iamtypes.VirtualMFADevice{device("arn:aws:iam::123456789012:mfa/root-account-mfa-device")}

	t.Run("reads every page", func(t *testing.T) {
		client := &virtualMfaPages{pages: [][]iamtypes.VirtualMFADevice{first, second}}
		devices, err := listVirtualMfaDevices(context.Background(), client)
		require.NoError(t, err)
		require.Len(t, devices, 2)
		assert.Equal(t, "arn:aws:iam::123456789012:mfa/root-account-mfa-device", aws.ToString(devices[1].SerialNumber))
		assert.Equal(t, "page-1", aws.ToString(client.calls[1].Marker))
	})

	t.Run("asks for the largest page, so most accounts need one call", func(t *testing.T) {
		client := &virtualMfaPages{pages: [][]iamtypes.VirtualMFADevice{first}}
		_, err := listVirtualMfaDevices(context.Background(), client)
		require.NoError(t, err)
		require.Len(t, client.calls, 1)
		assert.Equal(t, int32(1000), aws.ToInt32(client.calls[0].MaxItems))
	})

	t.Run("a failure on a later page is an error, not a short list", func(t *testing.T) {
		client := &virtualMfaPages{pages: [][]iamtypes.VirtualMFADevice{first}, err: errors.New("Throttling: Rate exceeded")}
		devices, err := listVirtualMfaDevices(context.Background(), client)
		require.Error(t, err)
		assert.Nil(t, devices)
	})
}
