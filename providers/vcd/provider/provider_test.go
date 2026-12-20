// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func TestParseCLI(t *testing.T) {
	srv := Init()
	for _, name := range []string{EnvURL, EnvUser, EnvPassword, EnvSysOrg, EnvOrg, EnvAllowUnverifiedSSL} {
		t.Setenv(name, "")
	}

	baseFlags := func() map[string]*llx.Primitive {
		return map[string]*llx.Primitive{
			"user":         llx.StringPrimitive("admin"),
			"host":         llx.StringPrimitive("vcd.example.com"),
			"organization": llx.StringPrimitive("tenant1"),
			"password":     llx.StringPrimitive("secret"),
		}
	}

	t.Run("defaults verify certificates", func(t *testing.T) {
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: baseFlags()})
		require.NoError(t, err)
		require.Len(t, res.Asset.Connections, 1)
		conf := res.Asset.Connections[0]
		assert.False(t, conf.Insecure)
		assert.Equal(t, "vcd.example.com", conf.Host)
		assert.Equal(t, "admin", conf.Options["user"])
		assert.Equal(t, "tenant1", conf.Options["organization"])
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, "admin", conf.Credentials[0].User)
		assert.Equal(t, []byte("secret"), conf.Credentials[0].Secret)
	})

	t.Run("insecure true", func(t *testing.T) {
		flags := baseFlags()
		flags["insecure"] = llx.BoolPrimitive(true)
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: flags})
		require.NoError(t, err)
		assert.True(t, res.Asset.Connections[0].Insecure)
	})

	t.Run("insecure false", func(t *testing.T) {
		flags := baseFlags()
		flags["insecure"] = llx.BoolPrimitive(false)
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: flags})
		require.NoError(t, err)
		assert.False(t, res.Asset.Connections[0].Insecure)
	})
}

func TestParseCLIEnv(t *testing.T) {
	srv := Init()
	setEnv := func(t *testing.T, vars map[string]string) {
		for _, name := range []string{EnvURL, EnvUser, EnvPassword, EnvSysOrg, EnvOrg, EnvAllowUnverifiedSSL} {
			t.Setenv(name, vars[name])
		}
	}

	// Synthetic: terraform-provider-vcd environment variables without flags.
	t.Run("env fills missing flags", func(t *testing.T) {
		setEnv(t, map[string]string{
			EnvURL:                "https://vcd.example.com/api",
			EnvUser:               "envuser",
			EnvPassword:           "envsecret",
			EnvOrg:                "tenant-env",
			EnvAllowUnverifiedSSL: "true",
		})
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: map[string]*llx.Primitive{
			"insecure": llx.BoolPrimitive(false),
		}})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		assert.Equal(t, "vcd.example.com", conf.Host)
		assert.Equal(t, "envuser", conf.Options["user"])
		assert.Equal(t, "tenant-env", conf.Options["organization"])
		assert.True(t, conf.Insecure, "a false bool flag is indistinguishable from an unset one, so the env enables insecure")
		require.Len(t, conf.Credentials, 1)
		assert.Equal(t, "envuser", conf.Credentials[0].User)
		assert.Equal(t, []byte("envsecret"), conf.Credentials[0].Secret)
	})

	t.Run("sysorg wins over org", func(t *testing.T) {
		setEnv(t, map[string]string{EnvURL: "vcd.example.com", EnvUser: "u", EnvSysOrg: "System", EnvOrg: "tenant"})
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd"})
		require.NoError(t, err)
		assert.Equal(t, "System", res.Asset.Connections[0].Options["organization"])
		assert.Empty(t, res.Asset.Connections[0].Credentials, "no password, no credential")
	})

	t.Run("flags win over env", func(t *testing.T) {
		setEnv(t, map[string]string{EnvURL: "https://env.example.com/api", EnvUser: "envuser", EnvPassword: "envsecret", EnvSysOrg: "envorg"})
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: map[string]*llx.Primitive{
			"user":         llx.StringPrimitive("admin"),
			"host":         llx.StringPrimitive("vcd.example.com"),
			"organization": llx.StringPrimitive("tenant1"),
			"password":     llx.StringPrimitive("secret"),
		}})
		require.NoError(t, err)
		conf := res.Asset.Connections[0]
		assert.Equal(t, "vcd.example.com", conf.Host)
		assert.Equal(t, "admin", conf.Options["user"])
		assert.Equal(t, "tenant1", conf.Options["organization"])
		assert.Equal(t, []byte("secret"), conf.Credentials[0].Secret)
	})

	t.Run("insecure flag wins over a false env", func(t *testing.T) {
		setEnv(t, map[string]string{EnvURL: "vcd.example.com", EnvUser: "u", EnvAllowUnverifiedSSL: "false"})
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd", Flags: map[string]*llx.Primitive{
			"insecure": llx.BoolPrimitive(true),
		}})
		require.NoError(t, err)
		assert.True(t, res.Asset.Connections[0].Insecure, "--insecure wins over VCD_ALLOW_UNVERIFIED_SSL=false")
	})

	t.Run("missing user or host", func(t *testing.T) {
		setEnv(t, map[string]string{EnvURL: "vcd.example.com"})
		_, err := srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd"})
		assert.ErrorContains(t, err, "VCD_USER")

		setEnv(t, map[string]string{EnvUser: "u"})
		_, err = srv.ParseCLI(&plugin.ParseCLIReq{Connector: "vcd"})
		assert.ErrorContains(t, err, "VCD_URL")
	})
}

func TestHostFromURL(t *testing.T) {
	// Synthetic: VCD_URL shapes the Terraform provider docs show, and bare hosts.
	assert.Equal(t, "vcd.example.com", hostFromURL("https://vcd.example.com/api"))
	assert.Equal(t, "vcd.example.com:8443", hostFromURL("https://vcd.example.com:8443/api"))
	assert.Equal(t, "vcd.example.com", hostFromURL(" vcd.example.com "))
	assert.Equal(t, "vcd.example.com", hostFromURL("vcd.example.com/api"))
	assert.Equal(t, "", hostFromURL(""))
	assert.Equal(t, "", hostFromURL("https://%zz"))
}
