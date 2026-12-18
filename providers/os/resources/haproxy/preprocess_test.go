// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package haproxy

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// oracleEnv is the environment testdata/conditions.cfg was measured with.
func oracleEnv(name string) (string, bool) {
	v, ok := map[string]string{
		"SETVAR":   "value",
		"EMPTYVAR": "",
		"WORDS":    "a b  c",
	}[name]
	return v, ok
}

func readBuildInfo(t *testing.T, name string) *BuildInfo {
	t.Helper()
	data, err := os.ReadFile("testdata/" + name)
	require.NoError(t, err)
	b := ParseBuildInfo(string(data))
	require.NotNil(t, b)
	return b
}

// parseOracle parses testdata/conditions.cfg as the given haproxy build
// would, and returns the arguments of every "taken" line it kept.
func parseOracle(t *testing.T, build *BuildInfo) ([][]string, []ParseError) {
	t.Helper()
	data, err := os.ReadFile("testdata/conditions.cfg")
	require.NoError(t, err)
	cfg, _ := ParseWithOptions("/c/env.cfg", strings.NewReader(string(data)), &ParseOptions{
		Env:     oracleEnv,
		Version: build.Version,
		Build:   func() *BuildInfo { return build },
	})
	require.Len(t, cfg.Sections, 1)
	var taken [][]string
	for _, d := range cfg.Sections[0].Directives {
		if d.Name == "taken" {
			taken = append(taken, d.Args)
		}
	}
	return taken, cfg.Errors
}

// oracleExpansions is what haproxy printed for the first lines of
// testdata/conditions.cfg, which expand variables (lines 2 to 15).
func oracleExpansions(branch string) [][]string {
	return [][]string{
		{"set=value"},
		{"bare=value!"},
		{"empty="},
		{"dflt-unset=fallback"},
		// The default replaces only a variable that is not set.
		{"dflt-empty="},
		{"file=/c/env.cfg line=7 section=global"},
		{"branch=" + branch},
		// Single quotes and `\$` keep the reference as written.
		{"single=${SETVAR}"},
		{"esc=${SETVAR}"},
		// A variable that is not set swallows its closing quote and the
		// spaces after it, so the next word joins the argument.
		{"unset=tail"},
		{"joined"},
		{"prepost"},
		{"words=a b  c"},
		// [*] splits the value into one argument per word; haproxy
		// printed "a" and rejected "b" as an extra argument.
		{"a", "b", "c"},
	}
}

func TestPreprocess_MeasuredHAProxy32(t *testing.T) {
	// Measured: haproxy 3.2.28 (haproxy:3.2 image, 2026-12-11).
	taken, errs := parseOracle(t, readBuildInfo(t, "vv-3.2.txt"))
	want := append(oracleExpansions("3.2"),
		[]string{"if-defined-set"},
		// defined() is true for a variable set to the empty string.
		[]string{"if-defined-empty"},
		[]string{"else-defined-unset"},
		[]string{"streq-exact"},
		// streq("$SETVAR", value) compares with " value": the words of
		// the line are joined with a space, and argument spaces are kept.
		[]string{"ver-ge-2.4"},
		[]string{"ver-eq-self"},
		[]string{"elif-ver-ge-3.2-dev1"},
		[]string{"feature-openssl-no-kqueue"},
		[]string{"feature-ssl"},
		[]string{"ossl-ge-3.0.0"},
		// openssl_version_atleast(3.5.9) is false on OpenSSL 3.5.9:
		// haproxy parses the argument in the pre-3.0 layout.
		[]string{"ossl-ge-1.1.1n"},
		[]string{"ossl-lt-3.6.0"},
		[]string{"ssllib-openssl"},
		[]string{"numbers"},
		[]string{"elif-after-dropped-if"},
		[]string{"if-taken"},
		[]string{"indented-if"},
	)
	assert.Equal(t, want, taken)
	assert.Empty(t, errs)
}

func TestPreprocess_MeasuredHAProxy26(t *testing.T) {
	// Measured: haproxy 2.6.37 (haproxy:2.6 image, 2026-12-11).
	taken, errs := parseOracle(t, readBuildInfo(t, "vv-2.6.txt"))
	want := append(oracleExpansions(""), // HAPROXY_BRANCH arrived in 2.8
		[]string{"if-defined-set"},
		[]string{"if-defined-empty"},
		[]string{"else-defined-unset"},
		[]string{"streq-exact"},
		[]string{"ver-ge-2.4"},
		[]string{"else-ver"},
		[]string{"feature-openssl-no-kqueue"},
		// 2.6 lists +OPENSSL but no SSL feature.
		[]string{"ossl-ge-3.0.0"},
		[]string{"ossl-ge-1.1.1n"},
		[]string{"ossl-lt-3.6.0"},
		[]string{"ssllib-openssl"},
		[]string{"numbers"},
		[]string{"elif-after-dropped-if"},
		[]string{"if-taken"},
		[]string{"indented-if"},
	)
	assert.Equal(t, want, taken)
	assert.Empty(t, errs)
}

func TestPreprocess_UnknownEnvironment(t *testing.T) {
	// Synthetic: without the environment, references stay as written and a
	// condition on them is not taken (and is reported).
	cfg, _ := ParseWithOptions("haproxy.cfg", strings.NewReader(`
global
    log "${LOG_TARGET}" local0
.if defined(ENABLE_TLS)
    ssl-default-bind-options ssl-min-ver TLSv1.0
.else
    ssl-default-bind-options ssl-min-ver TLSv1.2
.endif
`), &ParseOptions{Version: "3.2.28"})
	require.Len(t, cfg.Sections, 1)
	d := cfg.Sections[0].Directives
	require.Len(t, d, 2)
	assert.Equal(t, []string{"${LOG_TARGET}", "local0"}, d[0].Args)
	// defined() can't be answered, so the .if branch is dropped and the
	// .else branch is kept, as haproxy does for a variable that is unset.
	assert.Equal(t, []string{"ssl-min-ver", "TLSv1.2"}, d[1].Args)
	require.Len(t, cfg.Errors, 1)
	assert.Contains(t, cfg.Errors[0].Msg, "cannot evaluate '.if defined(ENABLE_TLS)'")
}

func TestPreprocess_ErrorsDoNotCarryExpandedValues(t *testing.T) {
	// Synthetic: an error on a line that expands a variable quotes the
	// line as written, not the value of the variable.
	cfg, _ := ParseWithOptions("haproxy.cfg", strings.NewReader(`
global
.if streq("$STATS_PASS",x) || version_atleast(2.5)
.endif
.if streq("$STATS_PASS" x)
.endif
`), &ParseOptions{Env: func(name string) (string, bool) {
		return "s3cret", name == "STATS_PASS"
	}})
	require.Len(t, cfg.Errors, 2)
	for _, e := range cfg.Errors {
		assert.NotContains(t, e.Msg, "s3cret")
		assert.Contains(t, e.Msg, "$STATS_PASS")
	}
}

func TestPreprocess_UnknownVersion(t *testing.T) {
	// Synthetic: without the version, a version condition and its negation
	// are both not taken.
	cfg, _ := ParseWithOptions("haproxy.cfg", strings.NewReader(`
global
.if version_atleast(2.5)
    nbthread 4
.endif
.if !version_atleast(2.5)
    nbproc 4
.endif
`), nil)
	require.Len(t, cfg.Sections, 1)
	assert.Empty(t, cfg.Sections[0].Directives)
	assert.Len(t, cfg.Errors, 2)
}

func TestPreprocess_ConditionErrors(t *testing.T) {
	// Synthetic: unbalanced blocks and bad expressions are reported.
	cases := []struct {
		name string
		src  string
		want string
	}{
		{"unknown predicate", ".if nosuch(1)\n.endif\n", "unparsable condition at position 1"},
		{"missing paren", ".if (1\n.endif\n", "expected ')' at position 3"},
		{"wrong arg count", ".if streq(a)\n.endif\n", "expects 2 arguments"},
		{"trailing text", ".if 1 x\n.endif\n", "unexpected character at position 3"},
		{"else twice", ".if 1\n.else\n.else\n.endif\n", "'.else' after '.else'"},
		{"elif after else", ".if 1\n.else\n.elif 1\n.endif\n", "'.elif' after '.else'"},
		{"stray endif", ".endif\n", "'.endif' with no matching '.if'"},
		{"missing endif", ".if 1\n", "missing .endif"},
		{"alert", ".alert \"unsupported\"\n", "stops haproxy"},
		{"predicate newer than the version", ".if strstr(ab,b)\n.endif\n", "unparsable condition"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, _ := ParseWithOptions("haproxy.cfg", strings.NewReader("global\n"+tc.src), &ParseOptions{Version: "2.6.12"})
			require.NotEmpty(t, cfg.Errors)
			assert.Contains(t, cfg.Errors[0].Msg, tc.want)
		})
	}
}

func TestPreprocess_ConditionWordsBefore26(t *testing.T) {
	// Measured: haproxy 2.4.36 (haproxy:2.4 image, 2026-12-11) reported
	// "Unexpected argument '&&' for '.if'" and still took the branch of
	// version_atleast(2.4) alone.
	cfg, _ := ParseWithOptions("haproxy.cfg", strings.NewReader(`
global
.if version_atleast(2.4) && !version_before(2.4)
    nbthread 4
.endif
`), &ParseOptions{Version: "2.4.36-3b892c605"})
	require.Len(t, cfg.Sections, 1)
	require.Len(t, cfg.Sections[0].Directives, 1)
	require.Len(t, cfg.Errors, 1)
	assert.Contains(t, cfg.Errors[0].Msg, "unexpected argument 2 for '.if'")
}

func TestPreprocess_ServerVerifyNone(t *testing.T) {
	// Synthetic: enabled(SERVER-SSL-VERIFY-NONE) follows the global
	// ssl-server-verify setting read so far.
	cfg, _ := ParseWithOptions("haproxy.cfg", strings.NewReader(`
global
.if enabled(SERVER-SSL-VERIFY-NONE)
    nbthread 1
.endif
    ssl-server-verify none
.if enabled(SERVER-SSL-VERIFY-NONE)
    nbthread 2
.endif
`), &ParseOptions{Version: "3.2.28"})
	require.Len(t, cfg.Sections, 1)
	d := cfg.Sections[0].Directives
	require.Len(t, d, 2)
	assert.Equal(t, []string{"2"}, d[1].Args)
}

func TestSplitVersion(t *testing.T) {
	// From the examples in the comment of split_version(), src/haproxy.c
	// (haproxy 3.2.0).
	cases := []struct {
		in   string
		want [7]int64
	}{
		{"1.2.1-pre2", [7]int64{1, 2, 1, 0, 2, 2, 0}},
		{"1.2.1", [7]int64{1, 2, 1, 0, 3, 0, 0}},
		{"1.2.10.1", [7]int64{1, 2, 10, 1, 3, 0, 0}},
		{"1.3.16-rc1", [7]int64{1, 3, 16, 0, 2, 1, 0}},
		{"1.4-dev3", [7]int64{1, 4, 0, 0, 1, 3, 0}},
		{"1.5-dev18", [7]int64{1, 5, 0, 0, 1, 18, 0}},
		{"1.5-dev18-43", [7]int64{1, 5, 0, 0, 1, 18, 43}},
		{"2.4-dev18-f6818d-20", [7]int64{2, 4, 0, 0, 1, 18, 20}},
		// Measured: haproxy -v on Debian 12 (bookworm) and the 3.2 image.
		{"2.6.12-1+deb12u4", [7]int64{2, 6, 12, 0, 3, 0, 0}},
		{"3.2.28-4a1fa39", [7]int64{3, 2, 28, 0, 3, 0, 0}},
	}
	for _, tc := range cases {
		got, ok := splitVersion(tc.in)
		assert.True(t, ok, tc.in)
		assert.Equal(t, tc.want, got, tc.in)
	}
	_, ok := splitVersion("")
	assert.False(t, ok)
	_, ok = splitVersion("2.x")
	assert.False(t, ok)
}

func TestCompareVersion(t *testing.T) {
	// Synthetic: ordering of releases, tags and commits.
	assert.Equal(t, 0, CompareVersion("2.8.0", "2.8"))
	assert.Equal(t, -1, CompareVersion("2.8.5", "2.8"))
	assert.Equal(t, 1, CompareVersion("2.8-dev3", "2.8"))
	assert.Equal(t, -1, CompareVersion("2.8-rc1", "2.8-dev9"))
	assert.Equal(t, -2, CompareVersion("", "2.8"))
	assert.Equal(t, -3, CompareVersion("2.8", "x"))
}

func TestParseCInteger(t *testing.T) {
	// Synthetic: strtol(s, &end, 0) as conditions use it.
	cases := []struct {
		in    string
		n     int64
		width int
		ok    bool
	}{
		{"1", 1, 1, true},
		{"0", 0, 1, true},
		{"0x10)", 16, 4, true},
		{"010", 8, 3, true},
		{"-2 ", -2, 2, true},
		{"defined(X)", 0, 0, false},
		{"(1)", 0, 0, false},
	}
	for _, tc := range cases {
		n, width, ok := parseCInteger(tc.in)
		assert.Equal(t, tc.ok, ok, tc.in)
		assert.Equal(t, tc.n, n, tc.in)
		assert.Equal(t, tc.width, width, tc.in)
	}
}
