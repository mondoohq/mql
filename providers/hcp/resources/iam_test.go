// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"testing"
	"time"

	iammodels "github.com/hashicorp/hcp-sdk-go/clients/cloud-iam/stable/2019-12-10/models"
	rmmodels "github.com/hashicorp/hcp-sdk-go/clients/cloud-resource-manager/stable/2019-12-10/models"
	cloud "github.com/hashicorp/hcp-sdk-go/clients/cloud-shared/v1/models"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestClassifyError(t *testing.T) {
	// Synthetic: one status per kind; codeErr stands in for the SDK's default
	// error response.
	for code, want := range map[int]error{
		401: llx.ErrUnauthenticated,
		403: llx.ErrForbidden,
		404: llx.ErrNotFound,
		429: llx.ErrTooManyRequests,
		503: llx.ErrTargetUnavailable,
	} {
		assert.ErrorIs(t, classifyError(codeErr{code}), want, "status %d", code)
	}

	// Synthetic: a status without a kind, and an error without a status, keep
	// their identity and gain no kind.
	assert.Equal(t, codeErr{400}, classifyError(codeErr{400}))
	plain := errors.New("connection refused")
	assert.Equal(t, plain, classifyError(plain))
	assert.NoError(t, classifyError(nil))
}

func TestListPages(t *testing.T) {
	page := func(next string) *cloud.HashicorpCloudCommonPaginationResponse {
		return &cloud.HashicorpCloudCommonPaginationResponse{NextPageToken: next}
	}

	// Synthetic: three pages, the last without a token.
	var tokens []string
	got, err := listPages(func(token *string) ([]int, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		if token == nil {
			return []int{1, 2}, page("a"), nil
		}
		tokens = append(tokens, *token)
		if *token == "a" {
			return []int{3}, page("b"), nil
		}
		return []int{4}, page(""), nil
	})
	require.NoError(t, err)
	assert.Equal(t, []int{1, 2, 3, 4}, got)
	assert.Equal(t, []string{"a", "b"}, tokens)

	// Synthetic: a server that ignores the token must end in an error.
	calls := 0
	_, err = listPages(func(*string) ([]int, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		calls++
		require.Less(t, calls, 10, "pagination did not stop")
		return []int{1}, page("same"), nil
	})
	assert.ErrorContains(t, err, "not advancing")

	// Synthetic: a refusal on a later page fails the list instead of
	// returning the pages before it.
	got, err = listPages(func(token *string) ([]int, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		if token == nil {
			return []int{1}, page("a"), nil
		}
		return nil, nil, codeErr{403}
	})
	assert.ErrorIs(t, err, llx.ErrForbidden)
	assert.Nil(t, got)

	// Synthetic: a response without pagination information is the only page.
	got, err = listPages(func(*string) ([]int, *cloud.HashicorpCloudCommonPaginationResponse, error) {
		return nil, nil, nil
	})
	require.NoError(t, err)
	assert.Equal(t, []int{}, got)
}

func TestIdentityTypes(t *testing.T) {
	saml := iammodels.HashicorpCloudIamUserPrincipalIdentityTypeSAMLP
	github := iammodels.HashicorpCloudIamUserPrincipalIdentityTypeSOCIALGITHUB
	unset := iammodels.HashicorpCloudIamUserPrincipalIdentityTypeUNSET

	// Synthetic: the list wins over the single value; UNSET and nil entries
	// say nothing; the single value is the fallback.
	assert.Equal(t, []string{"SAMLP", "SOCIAL_GITHUB"}, identityTypes(&iammodels.HashicorpCloudIamUserPrincipal{
		IdentityType:  &saml,
		IdentityTypes: []*iammodels.HashicorpCloudIamUserPrincipalIdentityType{&saml, nil, &unset, &github},
	}))
	assert.Equal(t, []string{"SOCIAL_GITHUB"}, identityTypes(&iammodels.HashicorpCloudIamUserPrincipal{IdentityType: &github}))
	assert.Equal(t, []string{}, identityTypes(&iammodels.HashicorpCloudIamUserPrincipal{}))
}

func TestPolicyGrants(t *testing.T) {
	user := rmmodels.HashicorpCloudResourcemanagerPolicyBindingMemberTypeUSER
	sp := rmmodels.HashicorpCloudResourcemanagerPolicyBindingMemberTypeSERVICEPRINCIPAL
	member := func(id string, typ *rmmodels.HashicorpCloudResourcemanagerPolicyBindingMemberType) *rmmodels.HashicorpCloudResourcemanagerPolicyBindingMember {
		return &rmmodels.HashicorpCloudResourcemanagerPolicyBindingMember{MemberID: id, MemberType: typ}
	}

	// Synthetic: two bindings, a repeated member, a member without a type, and
	// nil entries.
	got := policyGrants(&rmmodels.HashicorpCloudResourcemanagerPolicy{
		Bindings: []*rmmodels.HashicorpCloudResourcemanagerPolicyBinding{
			{RoleID: "roles/owner", Members: []*rmmodels.HashicorpCloudResourcemanagerPolicyBindingMember{member("u1", &user), member("u1", &user), nil}},
			nil,
			{RoleID: "roles/viewer", Members: []*rmmodels.HashicorpCloudResourcemanagerPolicyBindingMember{member("u1", &user), member("s1", &sp), member("x", nil)}},
		},
	})
	assert.Equal(t, []roleGrant{
		{"roles/owner", "USER", "u1"},
		{"roles/viewer", "USER", "u1"},
		{"roles/viewer", "SERVICE_PRINCIPAL", "s1"},
		{"roles/viewer", "", "x"},
	}, got)
	assert.Empty(t, policyGrants(nil))
}

func TestSsoConfigurationArgs(t *testing.T) {
	oidc := iammodels.HashicorpCloudIamSSOTypeOIDC
	saml := iammodels.HashicorpCloudIamSSOTypeSAML

	// Synthetic: without SAML details the SAML fields are null, not empty.
	args := ssoConfigurationArgs("org-1", &iammodels.HashicorpCloudIamSSOConfig{Type: &oidc})
	assert.Equal(t, "hcp.iam.ssoConfiguration/org-1/OIDC", args["__id"].Value)
	for _, field := range []string{"emailDomains", "entityId", "signinUrl", "signoutUrl", "createdAt"} {
		assert.Nil(t, args[field].Value, field)
	}

	// Synthetic: SAML details map onto their fields.
	args = ssoConfigurationArgs("org-1", &iammodels.HashicorpCloudIamSSOConfig{
		Type:        &saml,
		DefaultRole: "roles/viewer",
		Saml: &iammodels.HashicorpCloudIamSAMLDetails{
			EmailDomains: []string{"example.com"},
			EntityID:     "urn:hcp",
			SigninURL:    "https://idp.example.com/in",
			SignoutURL:   "https://idp.example.com/out",
		},
	})
	assert.Equal(t, "roles/viewer", args["defaultRoleId"].Value)
	assert.Equal(t, []any{"example.com"}, args["emailDomains"].Value)
	assert.Equal(t, "urn:hcp", args["entityId"].Value)
	assert.Equal(t, "https://idp.example.com/in", args["signinUrl"].Value)
	assert.Equal(t, "https://idp.example.com/out", args["signoutUrl"].Value)
}

func TestCertificateNotAfter(t *testing.T) {
	want := time.Date(2031, 3, 4, 5, 6, 7, 0, time.UTC)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: want.AddDate(-1, 0, 0), NotAfter: want}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)

	// Synthetic: the same certificate as PEM, and as the bare base64 that SAML
	// metadata carries, broken over lines.
	b64 := base64.StdEncoding.EncodeToString(der)
	for name, raw := range map[string]string{
		"pem":    string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		"base64": b64[:40] + "\n  " + b64[40:] + "\n",
	} {
		got, err := certificateNotAfter(raw)
		require.NoError(t, err, name)
		require.NotNil(t, got, name)
		assert.True(t, want.Equal(*got), name)
	}

	// Synthetic: absent is null, unreadable is an error.
	got, err := certificateNotAfter(" ")
	require.NoError(t, err)
	assert.Nil(t, got)
	for _, raw := range []string{"%%%", "aGVsbG8="} {
		_, err = certificateNotAfter(raw)
		assert.ErrorIs(t, err, llx.ErrMalformedData, raw)
	}
}
