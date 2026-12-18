// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func findByName(t *testing.T, list []any, name string) *mqlDopplerConfig {
	for _, it := range list {
		if c := it.(*mqlDopplerConfig); c.Name.Data == name {
			return c
		}
	}
	t.Fatalf("config %q not found", name)
	return nil
}

func TestProjectsEnvironmentsConfigs(t *testing.T) {
	root, fake := newTestRuntime(t)

	projects := root.GetProjects()
	require.NoError(t, projects.Error)
	require.Len(t, projects.Data, 1)
	p := projects.Data[0].(*mqlDopplerProject)
	assert.Equal(t, "ed0c2a68b6", p.Id.Data)
	assert.Equal(t, "compression", p.Slug.Data)

	envs := p.GetEnvironments()
	require.NoError(t, envs.Error)
	require.Len(t, envs.Data, 3)
	dev := envs.Data[0].(*mqlDopplerEnvironment)
	assert.Equal(t, "dev", dev.Slug.Data)
	assert.True(t, dev.PersonalConfigsEnabled.IsNull(), "absent personal_configs is null, not false")
	prd := envs.Data[2].(*mqlDopplerEnvironment)
	assert.False(t, prd.PersonalConfigsEnabled.IsNull())
	assert.False(t, prd.PersonalConfigsEnabled.Data)
	assert.Nil(t, envs.Data[1].(*mqlDopplerEnvironment).InitialFetchAt.Data)

	configs := p.GetConfigs()
	require.NoError(t, configs.Error)
	require.Len(t, configs.Data, 4)
	devCfg := findByName(t, configs.Data, "dev")
	assert.Equal(t, "compression", devCfg.ProjectSlug.Data)
	assert.True(t, devCfg.Locked.Data)
	assert.True(t, devCfg.Root.Data)
	assert.True(t, devCfg.Inheritable.IsNull())

	branch := findByName(t, configs.Data, "prd_aws")
	assert.False(t, branch.Locked.Data)
	assert.False(t, branch.Root.Data)
	assert.False(t, branch.Inheritable.IsNull())
	assert.False(t, branch.Inheritable.Data)
	env := branch.GetEnvironment()
	require.NoError(t, env.Error)
	assert.Same(t, prd, env.Data)
	inherits := branch.GetInherits()
	require.NoError(t, inherits.Error)
	require.Len(t, inherits.Data, 1, "a parent in a project that is gone is skipped")
	assert.Same(t, findByName(t, configs.Data, "prd"), inherits.Data[0])

	prdConfigs := prd.GetConfigs()
	require.NoError(t, prdConfigs.Error)
	assert.Len(t, prdConfigs.Data, 2)

	// Init by project slug and name returns the listed config.
	res, err := NewResource(root.MqlRuntime, "doppler.config", map[string]*llx.RawData{
		"projectSlug": llx.StringData("compression"),
		"name":        llx.StringData("dev"),
	})
	require.NoError(t, err)
	assert.Same(t, devCfg, res)
	_, err = NewResource(root.MqlRuntime, "doppler.config", map[string]*llx.RawData{
		"projectSlug": llx.StringData("compression"),
		"name":        llx.StringData("missing"),
	})
	assert.Error(t, err)

	for _, path := range fake.paths() {
		if strings.HasPrefix(path, "/v3/configs?") {
			assert.Contains(t, path, "project=compression")
		}
	}
}

func TestConfigSecretsTokensTrustedIPs(t *testing.T) {
	root, fake := newTestRuntime(t)

	projects := root.GetProjects()
	require.NoError(t, projects.Error)
	p := projects.Data[0].(*mqlDopplerProject)
	configs := p.GetConfigs()
	require.NoError(t, configs.Error)
	dev := findByName(t, configs.Data, "dev")

	secrets := dev.GetSecrets()
	require.NoError(t, secrets.Error)
	require.Len(t, secrets.Data, 4)
	s := secrets.Data[2].(*mqlDopplerSecret)
	assert.Equal(t, "DATABASE", s.Name.Data)
	cfg := s.GetConfig()
	require.NoError(t, cfg.Error)
	assert.Same(t, dev, cfg.Data)

	// The same secret name in another config is another resource.
	stg := findByName(t, configs.Data, "stg")
	stgSecrets := stg.GetSecrets()
	require.NoError(t, stgSecrets.Error)
	assert.NotSame(t, s, stgSecrets.Data[2])

	tokens := dev.GetServiceTokens()
	require.NoError(t, tokens.Error)
	require.Len(t, tokens.Data, 2)
	lambda := tokens.Data[0].(*mqlDopplerServiceToken)
	assert.True(t, lambda.Access.IsNull(), "access the list does not report is null")
	assert.Nil(t, lambda.ExpiresAt.Data)
	ci := tokens.Data[1].(*mqlDopplerServiceToken)
	assert.Equal(t, "read/write", ci.Access.Data)
	require.NotNil(t, ci.ExpiresAt.Data)

	ips := dev.GetTrustedIps()
	require.NoError(t, ips.Error)
	assert.Equal(t, []any{"0.0.0.0/0"}, ips.Data)

	// Only the names endpoint is read, never an endpoint that returns values,
	// and dynamic secrets are excluded so that no lease is issued.
	var sawNames bool
	for _, path := range fake.paths() {
		assert.False(t, strings.HasPrefix(path, "/v3/configs/config/secrets?"), path)
		assert.False(t, strings.HasPrefix(path, "/v3/configs/config/secret?"), path)
		assert.NotContains(t, path, "download")
		if strings.HasPrefix(path, "/v3/configs/config/secrets/names?") {
			sawNames = true
			assert.Contains(t, path, "include_dynamic_secrets=false")
			assert.Contains(t, path, "project=compression")
		}
	}
	assert.True(t, sawNames)
}

func TestProjectMembers(t *testing.T) {
	root, _ := newTestRuntime(t)

	projects := root.GetProjects()
	require.NoError(t, projects.Error)
	p := projects.Data[0].(*mqlDopplerProject)
	members := p.GetMembers()
	require.NoError(t, members.Error)
	require.Len(t, members.Data, 3)

	user := members.Data[0].(*mqlDopplerProjectMember)
	assert.Equal(t, "workplace_user", user.Type.Data)
	role := user.GetRole()
	require.NoError(t, role.Error)
	require.NotNil(t, role.Data)
	assert.Equal(t, "collaborator", role.Data.Identifier.Data)
	envs := user.GetEnvironments()
	require.NoError(t, envs.Error)
	require.Len(t, envs.Data, 1)
	assert.Equal(t, "dev", envs.Data[0].(*mqlDopplerEnvironment).Slug.Data)
	u := user.GetUser()
	require.NoError(t, u.Error)
	require.NotNil(t, u.Data)
	assert.Equal(t, "test@example.com", u.Data.Email.Data)
	g := user.GetGroup()
	require.NoError(t, g.Error)
	assert.Nil(t, g.Data)
	assert.Equal(t, []any{map[string]any{
		"role":                  "collaborator",
		"accessAllEnvironments": false,
		"environments":          []any{"dev"},
		"configs":               []any{},
	}}, user.Roles.Data)

	group := members.Data[1].(*mqlDopplerProjectMember)
	assert.True(t, group.AccessAllEnvironments.Data)
	gr := group.GetGroup()
	require.NoError(t, gr.Error)
	require.NotNil(t, gr.Data)
	assert.Equal(t, "group", gr.Data.Name.Data)
	gu := group.GetUser()
	require.NoError(t, gu.Error)
	assert.Nil(t, gu.Data)

	sa := members.Data[2].(*mqlDopplerProjectMember)
	acct := sa.GetServiceAccount()
	require.NoError(t, acct.Error)
	require.NotNil(t, acct.Data)
	assert.Equal(t, "sa", acct.Data.Name.Data)
}
