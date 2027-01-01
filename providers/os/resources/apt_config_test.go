// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

// aptConfigOfVersion is an apt.config on a host whose apt prints version.
func aptConfigOfVersion(t *testing.T, version string) *mqlAptConfig {
	t.Helper()
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
		aptConfigVersionCmd: {Stdout: version + "\n"},
	}}))
	require.NoError(t, err)
	return &mqlAptConfig{MqlRuntime: &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}}
}

func aptConfigFixture(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile("testdata/apt-config/" + name + ".txt")
	require.NoError(t, err)
	res := map[string]any{}
	for k, v := range parseAptConfigDump(string(b)) {
		res[k] = v
	}
	return res
}

func TestParseAptConfigDump(t *testing.T) {
	got := parseAptConfigDump(`APT "";
APT::Architecture "amd64";
APT::Install-Recommends "1";
APT::NeverAutoRemove "";
APT::NeverAutoRemove:: "^firmware-linux.*";
APT::NeverAutoRemove:: "^linux-firmware$";
Acquire::http::Proxy "http://proxy.example:3128/";
Dir::State::status "/var/lib/dpkg/status";
Empty::Value "";
not a config line
`)
	assert.Equal(t, map[string]string{
		"APT":                     "",
		"APT::Architecture":       "amd64",
		"APT::Install-Recommends": "1",
		"APT::NeverAutoRemove":    "^firmware-linux.*\n^linux-firmware$",
		"Acquire::http::Proxy":    "http://proxy.example:3128/",
		"Dir::State::status":      "/var/lib/dpkg/status",
		"Empty::Value":            "",
	}, got)
}

func TestAptConfigDefaults(t *testing.T) {
	a := aptConfigOfVersion(t, "apt 2.6.1 (amd64)")
	for _, fixture := range []string{"debian-bookworm", "debian-trixie", "ubuntu-24-04"} {
		t.Run(fixture, func(t *testing.T) {
			params := aptConfigFixture(t, fixture)
			assert.NotEmpty(t, params["APT::Architecture"])

			v, _ := a.allowInsecureRepositories(params)
			assert.False(t, v)
			v, _ = a.allowWeakRepositories(params)
			assert.False(t, v)
			v, _ = a.allowDowngradeToInsecureRepositories(params)
			assert.False(t, v)
			// not printed by apt-config dump: APT's default applies
			_, printed := params["Acquire::Check-Date"]
			assert.False(t, printed)
			v, _ = a.checkDate(params)
			assert.True(t, v)
			v, _ = a.installRecommends(params)
			assert.True(t, v)
			v, _ = a.installSuggests(params)
			assert.False(t, v)
		})
	}
}

func TestAptConfigCustom(t *testing.T) {
	a := &mqlAptConfig{}
	params := aptConfigFixture(t, "debian-trixie-custom")

	v, _ := a.allowInsecureRepositories(params) // "true"
	assert.True(t, v)
	v, _ = a.allowWeakRepositories(params) // "yes"
	assert.True(t, v)
	v, _ = a.allowDowngradeToInsecureRepositories(params) // "false"
	assert.False(t, v)
	v, _ = a.checkDate(params) // "false"
	assert.False(t, v)
	v, _ = a.installRecommends(params) // "0"
	assert.False(t, v)
	v, _ = a.installSuggests(params) // "1"
	assert.True(t, v)

	assert.Equal(t, "http://proxy.example:3128/", params["Acquire::http::Proxy"])
	assert.Equal(t, "echo one\necho two", params["DPkg::Pre-Invoke"])
}

func TestAptBoolParam(t *testing.T) {
	for value, want := range map[string]bool{
		"1": true, "0": false, "true": true, "FALSE": false, "Yes": true, "no": false,
		"on": true, "off": false, "with": true, "without": false, "enable": true, "disable": false,
		" 1": true,
	} {
		assert.Equal(t, want, aptBoolParam(map[string]any{"k": value}, "k", !want), "value %q", value)
	}
	assert.True(t, aptBoolParam(map[string]any{}, "k", true), "absent: the default")
	assert.False(t, aptBoolParam(map[string]any{"k": "maybe"}, "k", false), "unrecognized: the default")
	assert.True(t, aptBoolParam(map[string]any{"k": "maybe"}, "k", true), "unrecognized: the default")
	assert.True(t, aptBoolParam(map[string]any{"k": ""}, "k", true), "empty: the default")
	// APT does not trim the value: strtol skips leading whitespace, nothing
	// else does. With Acquire::Check-Date set to each of these, apt-get update
	// on Debian 13 and Ubuntu 22.04 still refuses a Release file dated in the
	// future, its default.
	for _, value := range []string{"1 ", "0 ", " true", "true ", " no", "false "} {
		assert.False(t, aptBoolParam(map[string]any{"k": value}, "k", false), "value %q", value)
		assert.True(t, aptBoolParam(map[string]any{"k": value}, "k", true), "value %q", value)
	}
}

// APT's built-in configuration sets APT::Install-Recommends "1", but the
// resolver reads it with a default of false. apt-get install -s curl on
// Debian 12/13 and Ubuntu 22.04/24.04 leaves the recommends out for each of
// these values.
func TestAptConfigInstallRecommendsNotABoolean(t *testing.T) {
	a := &mqlAptConfig{}
	for _, value := range []string{"", "2", "-1", "010", "maybe", "1 ", "0 "} {
		v, _ := a.installRecommends(map[string]any{"APT::Install-Recommends": value})
		assert.False(t, v, "value %q", value)
	}
	v, _ := a.installRecommends(map[string]any{"APT::Install-Recommends": "0x1"})
	assert.True(t, v)
	v, _ = a.installRecommends(map[string]any{})
	assert.True(t, v, "absent: APT's built-in configuration")
}

// What `apt-config -o G03::B=<value> shell X G03::B/b` prints on Debian 9
// (apt 1.4) and Ubuntu 26.04 (apt 3.2). A number is a boolean only when it is
// 0 or 1 as strtol reads it; "2" used to read as true and "0x0" as true.
func TestAptStringToBool(t *testing.T) {
	for value, want := range map[string]bool{
		"0x0": false, "0x1": true, " 1": true, "+1": true, "-0": false,
		"TRUE": true, "On": true, "enable": true,
	} {
		assert.Equal(t, want, aptStringToBool(value, !want), "value %q", value)
	}
	// not a boolean: APT falls back to the default, either way
	for _, value := range []string{"2", "010", "07", "1_0", "bogus", "-1", "0x", "+", "18446744073709551617"} {
		assert.False(t, aptStringToBool(value, false), "value %q", value)
		assert.True(t, aptStringToBool(value, true), "value %q", value)
	}
	// Acquire::AllowInsecureRepositories "2" and APT::Install-Recommends "0x0"
	a := &mqlAptConfig{}
	v, _ := a.allowInsecureRepositories(map[string]any{
		"Acquire::AllowInsecureRepositories":            "2",
		"Acquire::AllowDowngradeToInsecureRepositories": "0",
	})
	assert.False(t, v)
	v, _ = a.installRecommends(map[string]any{"APT::Install-Recommends": "0x0"})
	assert.False(t, v)
}

// APT option names are case-insensitive, and apt-config dump prints a key in
// the case it was first set in. These lines are from Ubuntu 24.04 with an
// apt.conf.d file written in lower and upper case: Acquire::Check-Date has no
// built-in default, so the dump keeps the file's `check-date`, and
// `apt-config shell V Acquire::Check-Date/b` answers false. checkDate used to
// miss the key and report APT's default, true.
func TestAptConfigKeysIgnoreCase(t *testing.T) {
	a := &mqlAptConfig{}
	params := map[string]any{}
	for k, v := range parseAptConfigDump(`APT::Install-Recommends "false";
APT::Install-Suggests "yes";
Acquire::AllowInsecureRepositories "true";
Acquire::AllowWeakRepositories "on";
Acquire::AllowDowngradeToInsecureRepositories "true";
Acquire::check-date "no";
`) {
		params[k] = v
	}

	v, _ := a.checkDate(params)
	assert.False(t, v)
	v, _ = a.allowWeakRepositories(params)
	assert.True(t, v)

	assert.True(t, aptBoolParam(map[string]any{"acquire::allowinsecurerepositories": "true"}, "Acquire::AllowInsecureRepositories", false))
	assert.False(t, aptBoolParam(map[string]any{"APT::INSTALL-RECOMMENDS": "0"}, "APT::Install-Recommends", true))
}

// apt 1.4 (Debian 9) sets `Binary::apt-get::Acquire::AllowInsecureRepositories
// "1"` as a built-in default while the base option is "0". On the Debian 9
// sweep host `apt-get update` loaded an unsigned repository's indexes and
// `apt update` refused it, so the host accepts unsigned repositories.
func TestAptConfigDebianStretchApt14(t *testing.T) {
	a := aptConfigOfVersion(t, "apt 1.4.11 (arm64)")
	params := aptConfigFixture(t, "debian-stretch")
	require.Equal(t, "0", params["Acquire::AllowInsecureRepositories"])

	v, _ := a.allowInsecureRepositories(params)
	assert.True(t, v, "apt-get's built-in override")
	v, _ = a.allowWeakRepositories(params)
	assert.False(t, v)
	v, _ = a.allowDowngradeToInsecureRepositories(params)
	assert.False(t, v)
	// Measured: apt 1.4.11 loaded a repository dated 5 days ahead.
	v, err := a.checkDate(params)
	require.NoError(t, err)
	assert.False(t, v)
}

// Measured: Debian 8.11, apt 1.0.9.8.4, 2026-12-31. apt-get and apt loaded an
// unsigned repository, one that was signed before, one with MD5 hashes only and
// one dated 5 days ahead, without a warning and with each option set to refuse.
func TestAptConfigDebianJessieApt10(t *testing.T) {
	a := aptConfigOfVersion(t, "apt 1.0.9.8.4 for amd64 compiled on Dec 11 2016 09:48:19")
	params := aptConfigFixture(t, "debian-jessie")
	for range 2 {
		v, _ := a.allowInsecureRepositories(params)
		assert.True(t, v)
		v, _ = a.allowWeakRepositories(params)
		assert.True(t, v)
		v, _ = a.allowDowngradeToInsecureRepositories(params)
		assert.True(t, v)
		v, err := a.checkDate(params)
		require.NoError(t, err)
		assert.False(t, v)

		// the option has no effect in this apt
		params["Acquire::AllowInsecureRepositories"] = "0"
		params["Acquire::Check-Date"] = "1"
	}
}

func TestAptChecksDate(t *testing.T) {
	// Measured with a repository dated 5 days ahead, 2026-12-31: Ubuntu 14.04
	// and 16.04 loaded it, Ubuntu 18.04 and Debian 10 refused it.
	assert.False(t, aptChecksDate("apt 1.0.1ubuntu2.24 for arm64 compiled on Oct 10 2019 22:50:27"))
	assert.False(t, aptChecksDate("apt 1.2.35 (arm64)"))
	assert.True(t, aptChecksDate("apt 1.6.17 (arm64)"))
	assert.True(t, aptChecksDate("apt 1.8.2.3 (arm64)"))
	// Measured: the version line of Ubuntu 26.10.
	assert.True(t, aptChecksDate("apt 3.3.3ubuntu0.2 (arm64)"))
	// Synthetic: a version that cannot be read; no target showed this.
	assert.True(t, aptChecksDate(""))
}

func TestAptWeakestBool(t *testing.T) {
	const key = "Acquire::AllowInsecureRepositories"
	for _, tc := range []struct {
		name   string
		params map[string]any
		want   bool
	}{
		{"base weak", map[string]any{key: "1", "Binary::apt-get::" + key: "0"}, true},
		{"apt-get weak", map[string]any{key: "0", "Binary::apt-get::" + key: "true"}, true},
		{"apt weak, base unset", map[string]any{"Binary::apt::" + key: "yes"}, true},
		{"overrides strict", map[string]any{"Binary::apt::" + key: "no", "Binary::apt-get::" + key: "0"}, false},
		{"another binary's scope does not count", map[string]any{"Binary::apt-cache::" + key: "1"}, false},
		{"override in lower case", map[string]any{"binary::apt-get::acquire::allowinsecurerepositories": "1"}, true},
	} {
		assert.Equal(t, tc.want, aptWeakestBool(tc.params, key, false, true), tc.name)
	}

	// Acquire::Check-Date is weak when false
	assert.False(t, aptWeakestBool(map[string]any{"Binary::apt-get::Acquire::Check-Date": "false"}, "Acquire::Check-Date", true, false))
	assert.True(t, aptWeakestBool(map[string]any{"Binary::apt-get::Acquire::Check-Date": "true"}, "Acquire::Check-Date", true, false))
}

// apt-config dump as a non-root user on Ubuntu 18.04 and Debian 12, with an
// apt.conf.d fragment of mode 0600: it warns, exits 0 and dumps the defaults
// that fragment overrides (APT::Install-Recommends "1" where it sets "false").
func TestAptConfigReadError(t *testing.T) {
	err := aptConfigReadError("W: Unable to read /etc/apt/apt.conf.d/99g03secret - open (13: Permission denied)\n")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "/etc/apt/apt.conf.d/99g03secret")
	assert.True(t, errors.Is(err, llx.ErrForbidden))

	assert.NoError(t, aptConfigReadError(""))
	assert.NoError(t, aptConfigReadError("W: some unrelated warning\n"))
}
