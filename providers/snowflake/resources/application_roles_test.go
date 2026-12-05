// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestIsCortexModelRole(t *testing.T) {
	// Synthetic: role names follow the naming in Snowflake's model access
	// control guide (CORTEX-MODEL-ROLE-<model>, CORTEX-MODEL-ROLE-ALL).
	assert.True(t, isCortexModelRole("CORTEX-MODEL-ROLE-ALL"))
	assert.True(t, isCortexModelRole("CORTEX-MODEL-ROLE-LLAMA3.1-70B"))
	assert.True(t, isCortexModelRole("cortex-model-role-mistral-large2"), "LIKE matches case-insensitively")
	assert.False(t, isCortexModelRole("PUBLIC"))
	assert.False(t, isCortexModelRole("APP_PUBLIC"))
	assert.False(t, isCortexModelRole("CORTEX_USER"))
	assert.False(t, isCortexModelRole(""))
}

func TestApplicationRoleGrantees(t *testing.T) {
	// Synthetic: rows as SHOW GRANTS OF APPLICATION ROLE leaves them, with no
	// granted_on and the role named without its application.
	in := []snowflakeGrant{
		{name: `"CORTEX-MODEL-ROLE-ALL"`, grantedTo: "APPLICATION_ROLE", granteeName: "PUBLIC"},
		{name: "", grantedTo: "ROLE", granteeName: "ANALYST"},
	}

	out := applicationRoleGrantees("SNOWFLAKE", "CORTEX-MODEL-ROLE-ALL", in)
	require.Len(t, out, 2)
	for _, g := range out {
		assert.Equal(t, "APPLICATION_ROLE", g.grantedOn)
		assert.Equal(t, `"SNOWFLAKE"."CORTEX-MODEL-ROLE-ALL"`, g.name)
	}
	assert.Equal(t, "PUBLIC", out[0].granteeName)
	assert.Equal(t, "ANALYST", out[1].granteeName)
	assert.Equal(t, "", in[0].grantedOn, "the input rows are not modified")
}

// appRoleGrantees serves SHOW GRANTS OF APPLICATION ROLE results from a map
// keyed "<application>.<role>" and records which roles were asked for.
type appRoleGrantees struct {
	grants map[string][]snowflakeGrant
	asked  []string
	err    error
}

func (f *appRoleGrantees) of(application, role string) ([]snowflakeGrant, error) {
	key := application + "." + role
	f.asked = append(f.asked, key)
	if f.err != nil {
		return nil, f.err
	}
	return f.grants[key], nil
}

func heldBy(roles ...string) func(string) (bool, error) {
	set := newNameSet(roles...).seen
	return func(name string) (bool, error) { return set[name], nil }
}

func TestApplicationRoleReachable(t *testing.T) {
	tests := []struct {
		name   string
		grants map[string][]snowflakeGrant
		held   []string
		want   bool
		asked  []string
	}{
		{
			// Synthetic: the bootstrap grant described in Snowflake's model access
			// control guide. ALL is granted to the SNOWFLAKE.PUBLIC application role,
			// which is granted to the account role PUBLIC.
			name: "bootstrap grant through SNOWFLAKE.PUBLIC",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "APPLICATION_ROLE", granteeName: "PUBLIC"}},
				"SNOWFLAKE.PUBLIC":                {{grantedTo: "ROLE", granteeName: "PUBLIC"}},
			},
			held:  []string{"PUBLIC"},
			want:  true,
			asked: []string{"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL", "SNOWFLAKE.PUBLIC"},
		},
		{
			// Synthetic: after the bootstrap grant is revoked, ALL is granted only to
			// a custom role that PUBLIC does not inherit.
			name: "granted only to a role PUBLIC does not inherit",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "ROLE", granteeName: "ANALYST"}},
			},
			held: []string{"PUBLIC"},
			want: false,
		},
		{
			// Synthetic: granted to a role that is itself granted to PUBLIC.
			name: "granted to a role PUBLIC inherits",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "ROLE", granteeName: "ANALYST"}},
			},
			held: []string{"PUBLIC", "ANALYST"},
			want: true,
		},
		{
			// Synthetic: no grantees at all.
			name:   "not granted",
			grants: map[string][]snowflakeGrant{},
			held:   []string{"PUBLIC"},
			want:   false,
		},
		{
			// Synthetic: a grantee row that names its application is followed into
			// that application, not the one of the role granted.
			name: "qualified grantee application role",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "APPLICATION_ROLE", granteeName: "PUBLIC", granteeQualifier: "OTHER"}},
				"OTHER.PUBLIC":                    {{grantedTo: "ROLE", granteeName: "PUBLIC"}},
			},
			held:  []string{"PUBLIC"},
			want:  true,
			asked: []string{"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL", "OTHER.PUBLIC"},
		},
		{
			// Synthetic: the SDK spells the type with a space.
			name: "SDK spelling of the application role type",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "APPLICATION ROLE", granteeName: "PUBLIC"}},
				"SNOWFLAKE.PUBLIC":                {{grantedTo: "ROLE", granteeName: "PUBLIC"}},
			},
			held: []string{"PUBLIC"},
			want: true,
		},
		{
			// Synthetic: two application roles granted to each other terminate.
			name: "cycle between application roles",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "APPLICATION_ROLE", granteeName: "A"}},
				"SNOWFLAKE.A":                     {{grantedTo: "APPLICATION_ROLE", granteeName: "CORTEX-MODEL-ROLE-ALL"}},
			},
			held:  []string{"PUBLIC"},
			want:  false,
			asked: []string{"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL", "SNOWFLAKE.A"},
		},
		{
			// Synthetic: a user grantee is not a path through PUBLIC.
			name: "user grantee named PUBLIC is not the role",
			grants: map[string][]snowflakeGrant{
				"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "USER", granteeName: "PUBLIC"}},
			},
			held: []string{"PUBLIC"},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := &appRoleGrantees{grants: tc.grants}
			got, err := applicationRoleReachable(f.of, heldBy(tc.held...), "SNOWFLAKE", "CORTEX-MODEL-ROLE-ALL")
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
			if tc.asked != nil {
				assert.Equal(t, tc.asked, f.asked)
			}
		})
	}
}

func TestApplicationRoleReachableErrors(t *testing.T) {
	// Synthetic: a refused SHOW GRANTS is an error, not "not reachable".
	denied := errors.New("insufficient privileges")
	f := &appRoleGrantees{err: denied}
	_, err := applicationRoleReachable(f.of, heldBy("PUBLIC"), "SNOWFLAKE", "CORTEX-MODEL-ROLE-ALL")
	assert.ErrorIs(t, err, denied)

	f = &appRoleGrantees{grants: map[string][]snowflakeGrant{
		"SNOWFLAKE.CORTEX-MODEL-ROLE-ALL": {{grantedTo: "ROLE", granteeName: "ANALYST"}},
	}}
	walkErr := errors.New("cannot read PUBLIC's roles")
	_, err = applicationRoleReachable(f.of, func(string) (bool, error) { return false, walkErr }, "SNOWFLAKE", "CORTEX-MODEL-ROLE-ALL")
	assert.ErrorIs(t, err, walkErr)
}
