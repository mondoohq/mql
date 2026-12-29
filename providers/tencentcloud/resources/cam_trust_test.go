// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	cam "github.com/tencentcloud/tencentcloud-sdk-go/tencentcloud/cam/v20190116"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// None of the documents in this file were read from a live account. They are
// written after the trust policy examples of the CAM role documentation
// (https://www.tencentcloud.com/document/product/598/19381).

const ownAccountArn = "qcs::cam::uin/100000000001:roleName/ops"

// Synthetic: one trust policy with every principal type, values as a string
// and as a list, a condition, and a deny statement; no target showed this.
const mixedTrustPolicy = `{
  "version": "2.0",
  "statement": [
    {
      "effect": "allow",
      "action": "name/sts:AssumeRole",
      "principal": {
        "qcs": ["qcs::cam::uin/100000000001:root", "qcs::cam::uin/200000000002:uin/200000000022"],
        "service": "cvm.qcloud.com"
      }
    },
    {
      "effect": "Allow",
      "action": ["name/sts:AssumeRoleWithSAML"],
      "principal": {"federated": ["qcs::cam::uin/100000000001:saml-provider/corp"]},
      "condition": {"string_equal": {"saml:aud": "https://cloud.tencent.com/login/saml"}}
    },
    {
      "effect": "allow",
      "action": "name/sts:AssumeRole",
      "principal": {"qcs": "qcs::cam::uin/100000000001:root", "service": ["scf.qcloud.com", "cvm.qcloud.com"]}
    },
    {
      "effect": "deny",
      "action": "name/sts:AssumeRole",
      "principal": {"qcs": ["qcs::cam::uin/300000000003:root"]}
    }
  ]
}`

func trustStatementsOf(t *testing.T, document string) []trustStatement {
	t.Helper()
	doc, err := parsePolicyDocument(&document)
	require.NoError(t, err)
	stmts, err := parseTrustStatements(doc)
	require.NoError(t, err)
	return stmts
}

func TestParseTrustStatements(t *testing.T) {
	stmts := trustStatementsOf(t, mixedTrustPolicy)
	require.Len(t, stmts, 4)

	assert.Equal(t, "allow", stmts[0].effect)
	assert.Equal(t, []string{"name/sts:AssumeRole"}, stmts[0].actions, "a single action is a list of one")
	assert.Equal(t, []string{"qcs::cam::uin/100000000001:root", "qcs::cam::uin/200000000002:uin/200000000022"}, stmts[0].qcs)
	assert.Equal(t, []string{"cvm.qcloud.com"}, stmts[0].service, "a single principal is a list of one")
	assert.Empty(t, stmts[0].federated)
	assert.Nil(t, stmts[0].condition)

	assert.Equal(t, "allow", stmts[1].effect, "the effect is compared without case")
	assert.Equal(t, []string{"qcs::cam::uin/100000000001:saml-provider/corp"}, stmts[1].federated)
	assert.Equal(t, map[string]any{"string_equal": map[string]any{"saml:aud": "https://cloud.tencent.com/login/saml"}}, stmts[1].condition)

	assert.Equal(t, "deny", stmts[3].effect)
	assert.False(t, stmts[3].allows())

	// Synthetic: a single statement written as an object, and keys in another
	// case; no target showed this.
	stmts = trustStatementsOf(t, `{"Statement":{"Effect":"allow","Action":"name/sts:AssumeRole","Principal":{"QCS":"qcs::cam::uin/100000000001:root"}}}`)
	require.Len(t, stmts, 1)
	assert.Equal(t, []string{"qcs::cam::uin/100000000001:root"}, stmts[0].qcs)

	// Synthetic: a bare principal; no target showed this.
	stmts = trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":"*"}]}`)
	assert.Equal(t, []string{"*"}, stmts[0].qcs)
	assert.Empty(t, stmts[0].actions)
}

func TestParseTrustStatementsMalformed(t *testing.T) {
	// Synthetic: structures the parser cannot place; no target showed these.
	// Each must be an error, never a shorter list of principals.
	for name, document := range map[string]string{
		"not an object":            `["statement"]`,
		"no statement":             `{"version":"2.0"}`,
		"statement is a string":    `{"statement":"allow"}`,
		"statement entry a string": `{"statement":["allow"]}`,
		"no effect":                `{"statement":[{"principal":{"qcs":["qcs::cam::uin/1:root"]}}]}`,
		"unknown effect":           `{"statement":[{"effect":"permit","principal":{"qcs":["qcs::cam::uin/1:root"]}}]}`,
		"no principal":             `{"statement":[{"effect":"allow","action":"name/sts:AssumeRole"}]}`,
		"principal is a number":    `{"statement":[{"effect":"allow","principal":1}]}`,
		"unknown principal type":   `{"statement":[{"effect":"allow","principal":{"aws":["arn:aws:iam::1:root"]}}]}`,
		"principal value a number": `{"statement":[{"effect":"allow","principal":{"qcs":[1]}}]}`,
		"principal value a dict":   `{"statement":[{"effect":"allow","principal":{"qcs":{"a":"b"}}}]}`,
		"action a number":          `{"statement":[{"effect":"allow","action":1,"principal":"*"}]}`,
		"condition a string":       `{"statement":[{"effect":"allow","condition":"x","principal":"*"}]}`,
	} {
		doc, err := parsePolicyDocument(&document)
		require.NoError(t, err, name)
		_, err = parseTrustStatements(doc)
		assert.ErrorIs(t, err, llx.ErrMalformedData, name)
	}
}

func TestTrustedBy(t *testing.T) {
	stmts := trustStatementsOf(t, mixedTrustPolicy)
	assert.Equal(t,
		[]string{"qcs::cam::uin/100000000001:root", "qcs::cam::uin/200000000002:uin/200000000022"},
		trustedBy(stmts, qcsPrincipals),
		"each principal once, and none from the deny statement")
	assert.Equal(t, []string{"cvm.qcloud.com", "scf.qcloud.com"}, trustedBy(stmts, servicePrincipals))
	assert.Equal(t, []string{"qcs::cam::uin/100000000001:saml-provider/corp"}, trustedBy(stmts, federatedPrincipals))

	// Synthetic: only a deny statement; no target showed this.
	denyOnly := trustStatementsOf(t, `{"statement":[{"effect":"deny","principal":{"qcs":["qcs::cam::uin/1:root"]}}]}`)
	assert.Empty(t, trustedBy(denyOnly, qcsPrincipals))
}

func TestTrustsAnyone(t *testing.T) {
	// Synthetic: the two spellings of the anyone principal, taken from the
	// COS bucket policy documentation; no target showed a role with either.
	assert.True(t, trustsAnyone(trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":"*"}]}`)))
	assert.True(t, trustsAnyone(trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["qcs::cam::uin/1:root","qcs::cam::anyone:anyone"]}}]}`)))
	assert.True(t, trustsAnyone(trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":"*"}}]}`)))
	assert.True(t,
		trustsAnyone(trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["*"]},"condition":{"string_equal":{"sts:external_id":"x"}}}]}`)),
		"a condition is not evaluated, so it does not clear the answer")

	assert.False(t, trustsAnyone(trustStatementsOf(t, mixedTrustPolicy)))
	assert.False(t, trustsAnyone(trustStatementsOf(t, `{"statement":[{"effect":"deny","principal":"*"}]}`)), "a deny for everyone trusts nobody")
}

func TestCamAccountUin(t *testing.T) {
	// Synthetic: resource name forms from the CAM documentation.
	assert.Equal(t, "100000000001", camAccountUin("qcs::cam::uin/100000000001:root"))
	assert.Equal(t, "100000000001", camAccountUin("qcs::cam::uin/100000000001:uin/100000000011"))
	assert.Equal(t, "100000000001", camAccountUin(ownAccountArn))
	assert.Equal(t, "", camAccountUin("qcs::cam::anyone:anyone"))
	assert.Equal(t, "", camAccountUin("*"))
	assert.Equal(t, "", camAccountUin("qcs::cam::uin/:root"))
	assert.Equal(t, "", camAccountUin("x qcs::cam::uin/100000000001:root"), "the account is read from the start of the name only")
}

func TestExternalPrincipals(t *testing.T) {
	stmts := trustStatementsOf(t, mixedTrustPolicy)
	assert.Equal(t, []string{"qcs::cam::uin/200000000002:uin/200000000022"}, externalPrincipals(stmts, "100000000001"),
		"the denied account 300000000003 is not trusted, so it is not listed")

	// Synthetic: only principals of the role's own account; no target showed this.
	own := trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["qcs::cam::uin/100000000001:root","qcs::cam::uin/100000000001:roleName/ci"]}}]}`)
	assert.Empty(t, externalPrincipals(own, "100000000001"))

	// Synthetic: principals whose account cannot be read are listed, not
	// taken for the role's own; no target showed this.
	unknown := trustStatementsOf(t, `{"statement":[{"effect":"allow","principal":{"qcs":["*","qcs::cam::anyone:anyone","100000000001","qcs::cam::uin/1000000000010:root"]}}]}`)
	assert.Equal(t, []string{"*", "qcs::cam::anyone:anyone", "100000000001", "qcs::cam::uin/1000000000010:root"}, externalPrincipals(unknown, "100000000001"))
}

func TestTrustStatementDicts(t *testing.T) {
	dicts := trustStatementDicts(trustStatementsOf(t, mixedTrustPolicy))
	require.Len(t, dicts, 4)
	assert.Equal(t, map[string]any{
		"effect":              "allow",
		"actions":             []any{"name/sts:AssumeRole"},
		"qcsPrincipals":       []any{"qcs::cam::uin/100000000001:root", "qcs::cam::uin/200000000002:uin/200000000022"},
		"servicePrincipals":   []any{"cvm.qcloud.com"},
		"federatedPrincipals": []any{},
		"condition":           nil,
	}, dicts[0])
	second := dicts[1].(map[string]any)
	assert.Equal(t, map[string]any{"string_equal": map[string]any{"saml:aud": "https://cloud.tencent.com/login/saml"}}, second["condition"])
	assert.Equal(t, "deny", dicts[3].(map[string]any)["effect"])
}

// roleWithDocument builds a role the way the role list does, from the fields
// of the API record, without a runtime.
func roleWithDocument(arn string, document *string) *mqlTencentcloudCamRole {
	args := camRoleArgs(&cam.RoleInfo{RoleId: strPtr("4611686018427397919"), RoleArn: &arn, PolicyDocument: document})
	r := &mqlTencentcloudCamRole{}
	r.Arn = plugin.TValue[string]{Data: arn, State: plugin.StateIsSet}
	doc := args["document"]
	switch {
	case doc.Error != nil:
		r.Document = plugin.TValue[any]{Error: doc.Error, State: plugin.StateIsSet | plugin.StateIsNull}
	case doc.Value == nil:
		r.Document = plugin.TValue[any]{State: plugin.StateIsSet | plugin.StateIsNull}
	default:
		r.Document = plugin.TValue[any]{Data: doc.Value, State: plugin.StateIsSet}
	}
	return r
}

func TestRoleTrustFields(t *testing.T) {
	// Synthetic: no target showed these roles.
	r := roleWithDocument(ownAccountArn, strPtr(mixedTrustPolicy))
	principals, err := r.trustedPrincipals()
	require.NoError(t, err)
	assert.Equal(t, []any{"qcs::cam::uin/100000000001:root", "qcs::cam::uin/200000000002:uin/200000000022"}, principals)
	services, err := r.trustedServices()
	require.NoError(t, err)
	assert.Equal(t, []any{"cvm.qcloud.com", "scf.qcloud.com"}, services)
	federated, err := r.trustedFederatedPrincipals()
	require.NoError(t, err)
	assert.Equal(t, []any{"qcs::cam::uin/100000000001:saml-provider/corp"}, federated)
	external, err := r.trustedExternalPrincipals()
	require.NoError(t, err)
	assert.Equal(t, []any{"qcs::cam::uin/200000000002:uin/200000000022"}, external)
	statements, err := r.trustStatements()
	require.NoError(t, err)
	assert.Len(t, statements, 4)
	anyone, err := r.trustsAnyPrincipal()
	require.NoError(t, err)
	assert.False(t, anyone)
	assert.False(t, r.TrustsAnyPrincipal.IsNull(), "a policy that was read answers false, not null")

	// The same policy URL-encoded reads the same.
	encoded := url.QueryEscape(mixedTrustPolicy)
	r = roleWithDocument(ownAccountArn, &encoded)
	external, err = r.trustedExternalPrincipals()
	require.NoError(t, err)
	assert.Equal(t, []any{"qcs::cam::uin/200000000002:uin/200000000022"}, external)

	r = roleWithDocument(ownAccountArn, strPtr(`{"statement":[{"effect":"allow","principal":{"qcs":["qcs::cam::anyone:anyone"]}}]}`))
	anyone, err = r.trustsAnyPrincipal()
	require.NoError(t, err)
	assert.True(t, anyone)
}

func TestRoleTrustFieldsUnknown(t *testing.T) {
	// Synthetic: a role without a trust policy. Every derived field is null,
	// and the predicate is not false.
	for _, absent := range []*string{nil, strPtr("")} {
		r := roleWithDocument(ownAccountArn, absent)
		anyone, err := r.trustsAnyPrincipal()
		require.NoError(t, err)
		assert.False(t, anyone)
		assert.True(t, r.TrustsAnyPrincipal.IsNull(), "no trust policy is unknown, not false")

		external, err := r.trustedExternalPrincipals()
		require.NoError(t, err)
		assert.Nil(t, external)
		assert.True(t, r.TrustedExternalPrincipals.IsNull())
		principals, err := r.trustedPrincipals()
		require.NoError(t, err)
		assert.Nil(t, principals)
		assert.True(t, r.TrustedPrincipals.IsNull())
		statements, err := r.trustStatements()
		require.NoError(t, err)
		assert.Nil(t, statements)
		assert.True(t, r.TrustStatements.IsNull())
	}

	// Synthetic: a document that is not JSON, and one that is JSON but not a
	// trust policy. Both are errors on every derived field.
	for _, document := range []string{"not json", `{"version":"2.0"}`, `{"statement":[{"effect":"allow"}]}`} {
		r := roleWithDocument(ownAccountArn, &document)
		_, err := r.trustsAnyPrincipal()
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
		_, err = r.trustedExternalPrincipals()
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
		_, err = r.trustedPrincipals()
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
		_, err = r.trustedServices()
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
		_, err = r.trustedFederatedPrincipals()
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
		_, err = r.trustStatements()
		assert.ErrorIs(t, err, llx.ErrMalformedData, document)
	}

	// Synthetic: a role whose own account cannot be read from its arn. The
	// external principals are then unknown; the other fields still answer.
	r := roleWithDocument("ops", strPtr(mixedTrustPolicy))
	_, err := r.trustedExternalPrincipals()
	assert.ErrorIs(t, err, llx.ErrMalformedData)
	principals, err := r.trustedPrincipals()
	require.NoError(t, err)
	assert.Len(t, principals, 2)
}
