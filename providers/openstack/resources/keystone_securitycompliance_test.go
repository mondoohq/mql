// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestGetDomainSecurityCompliance(t *testing.T) {
	t.Run("both options set", func(t *testing.T) {
		// Synthetic: no cloud was read. The body has the shape Keystone builds
		// for the group (config, then the group name, then the two options it
		// serves) and the regex and description of the Keystone API reference
		// sample.
		var gotPath string
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			gotPath = r.URL.Path
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"config": {"security_compliance": {
				"password_regex": "^(?=.*\\d)(?=.*[a-zA-Z]).{7,}$",
				"password_regex_description": "Passwords must contain at least 1 letter, 1 digit, and be a minimum length of 7 characters."
			}}}`))
		})

		sc, err := getDomainSecurityCompliance(client, "default")
		require.NoError(t, err)
		assert.Equal(t, "/domains/default/config/security_compliance", gotPath)

		regex, ok := optionValue(sc.PasswordRegex)
		assert.True(t, ok)
		assert.Equal(t, `^(?=.*\d)(?=.*[a-zA-Z]).{7,}$`, regex)
		desc, ok := optionValue(sc.PasswordRegexDescription)
		assert.True(t, ok)
		assert.Equal(t, "Passwords must contain at least 1 letter, 1 digit, and be a minimum length of 7 characters.", desc)
	})

	t.Run("neither option set", func(t *testing.T) {
		// Synthetic: Keystone returns the value of its configuration option,
		// which is null for an option the deployment leaves out.
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"config": {"security_compliance": {
				"password_regex": null, "password_regex_description": null
			}}}`))
		})

		sc, err := getDomainSecurityCompliance(client, "default")
		require.NoError(t, err)
		assert.Nil(t, sc.PasswordRegex, "an unset option stays unset, not an empty regex")
		assert.Nil(t, sc.PasswordRegexDescription)
		_, ok := optionValue(sc.PasswordRegex)
		assert.False(t, ok)
	})

	t.Run("regex without a description", func(t *testing.T) {
		// Synthetic: a deployment that sets the regex and no description, and
		// an answer that leaves the unset option out instead of sending null.
		client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"config": {"security_compliance": {"password_regex": "^.{12,}$"}}}`))
		})

		sc, err := getDomainSecurityCompliance(client, "default")
		require.NoError(t, err)
		regex, ok := optionValue(sc.PasswordRegex)
		assert.True(t, ok)
		assert.Equal(t, "^.{12,}$", regex)
		_, ok = optionValue(sc.PasswordRegexDescription)
		assert.False(t, ok, "the description is unset although the regex is set")
	})
}

func TestOptionValue(t *testing.T) {
	// Synthetic: an option set to the empty string in keystone.conf. Keystone
	// checks passwords only against a non-empty regex, so it reads as unset.
	empty := ""
	v, ok := optionValue(&empty)
	assert.False(t, ok)
	assert.Empty(t, v)

	_, ok = optionValue(nil)
	assert.False(t, ok)

	set := "^.{8,}$"
	v, ok = optionValue(&set)
	assert.True(t, ok)
	assert.Equal(t, "^.{8,}$", v)
}

func TestGetDomainSecurityComplianceRefusals(t *testing.T) {
	// Synthetic: no cloud was read. The two 403 bodies carry the messages in
	// the Keystone source: InvalidDomainConfig for a domain other than the
	// default one, and the policy refusal. The other answers are bare statuses.
	tests := []struct {
		name   string
		status int
		body   string
		kind   llx.ErrorKind
	}{
		{
			name:   "another domain than the default one",
			status: http.StatusForbidden,
			body: `{"error": {"code": 403, "title": "Forbidden", "message": "Invalid domain specific configuration: ` +
				`Reading security compliance information for any domain other than the default domain is not allowed or supported.."}}`,
			kind: llx.ErrorKind_ERROR_KIND_NOT_APPLICABLE,
		},
		{
			name:   "policy refuses the caller",
			status: http.StatusForbidden,
			body: `{"error": {"code": 403, "title": "Forbidden", "message": "You are not authorized to perform the ` +
				`requested action: identity:get_security_compliance_domain_config."}}`,
			kind: llx.ErrorKind_ERROR_KIND_FORBIDDEN,
		},
		{
			name:   "expired token",
			status: http.StatusUnauthorized,
			body:   `{"error": {"code": 401, "title": "Unauthorized", "message": "The request you have made requires authentication."}}`,
			kind:   llx.ErrorKind_ERROR_KIND_UNAUTHENTICATED,
		},
		{
			name:   "domain does not exist",
			status: http.StatusNotFound,
			body:   `{"error": {"code": 404, "title": "Not Found", "message": "Could not find domain: gone."}}`,
			kind:   llx.ErrorKind_ERROR_KIND_NOT_FOUND,
		},
		{
			name:   "server failure stays unclassified",
			status: http.StatusInternalServerError,
			body:   `{}`,
			kind:   llx.ErrorKind_ERROR_KIND_UNSPECIFIED,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			client := magnumClient(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = w.Write([]byte(tt.body))
			})

			sc, err := getDomainSecurityCompliance(client, "d-1")
			require.Error(t, err, "a refusal must not read as unset options")
			assert.Nil(t, sc)
			assert.Equal(t, tt.kind, llx.KindOf(err))
		})
	}
}

func TestClassifySecurityComplianceErrorTransport(t *testing.T) {
	// Synthetic: an error that is no HTTP answer, whose text happens to hold
	// the words of Keystone's refusal. It must not be given a kind.
	err := errors.New("dial tcp: lookup keystone: no such host (other than the default domain)")
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classifySecurityComplianceError(err)))
	assert.Equal(t, llx.ErrorKind_ERROR_KIND_UNSPECIFIED, llx.KindOf(classifyResponseError(err)))
}
