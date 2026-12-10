// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package solarisadmin

import (
	"fmt"
	"net/url"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseIpsProperties(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-10. `pkg property -H` as an
	// unprivileged user, identical as root. preferred-authority is empty:
	// the name, its padding, and nothing after it.
	props, err := ParseIpsProperties(readFixture(t, "pkg-property.txt"))
	require.NoError(t, err)
	assert.Len(t, props, 15)
	assert.Equal(t, "verify", props["signature-policy"])
	assert.Equal(t, "[]", props["signature-required-names"])
	assert.Equal(t, "when-required", props["be-policy"])
	assert.Equal(t, "True", props["flush-content-cache-on-success"])
	assert.Equal(t, "/etc/openssl/certs", props["ca-path"])
	assert.Equal(t, "['solaris']", props["publisher-search-order"])
	v, ok := props["preferred-authority"]
	assert.True(t, ok)
	assert.Equal(t, "", v)

	// Measured: same host. One property named on the command line is
	// padded to its own length, leaving a single space.
	props, err = ParseIpsProperties("signature-policy verify\n")
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"signature-policy": "verify"}, props)

	// Synthetic: the require-names policy with names set, as pkg(1)
	// Example 19 configures it and Python's str() prints the list; no
	// target showed this.
	props, err = ParseIpsProperties("signature-policy               require-names\nsignature-required-names       ['oracle.com', \"it's\"]\n")
	require.NoError(t, err)
	assert.Equal(t, "require-names", props["signature-policy"])
	assert.Equal(t, "['oracle.com', \"it's\"]", props["signature-required-names"])

	// Synthetic: no output.
	props, err = ParseIpsProperties("")
	require.NoError(t, err)
	assert.Empty(t, props)

	// Synthetic: a continuation line has no property name.
	_, err = ParseIpsProperties("signature-policy verify\n   stray\n")
	assert.Error(t, err)
}

func TestParsePythonList(t *testing.T) {
	// Synthetic: list values as Python's repr prints them, the form pkg
	// property shows for signature-required-names; no target showed this.
	l, err := ParsePythonList("[]")
	require.NoError(t, err)
	assert.Equal(t, []string{}, l)

	l, err = ParsePythonList("['oracle.com']")
	require.NoError(t, err)
	assert.Equal(t, []string{"oracle.com"}, l)

	l, err = ParsePythonList(`['oracle.com', "it's", 'a\'b', 'c, d']`)
	require.NoError(t, err)
	assert.Equal(t, []string{"oracle.com", "it's", "a'b", "c, d"}, l)

	for _, bad := range []string{"", "verify", "[oracle.com]", "['a'", "['a' 'b']", "['a"} {
		_, err := ParsePythonList(bad)
		assert.Error(t, err, bad)
	}
}

func TestParseIpsPublishers(t *testing.T) {
	// Measured: Solaris 11.4.86, OCI, 2026-12-10. `pkg publisher -H -F tsv`
	// as an unprivileged user; `pkg publisher -n -H -F tsv` printed the same.
	measured := "solaris\ttrue\tfalse\ttrue\torigin\tonline\thttps://pkg.oracle.com/solaris/support-oci/\t-\n"
	pubs, err := ParseIpsPublishers(measured)
	require.NoError(t, err)
	require.Len(t, pubs, 1)
	assert.Equal(t, IpsPublisher{
		Name:            "solaris",
		Enabled:         true,
		Sticky:          true,
		Origins:         []string{"https://pkg.oracle.com/solaris/support-oci/"},
		DisabledOrigins: []string{},
		Mirrors:         []string{},
		Proxies:         map[string]string{},
	}, pubs[0])

	// Measured: same host after `pkg set-publisher --no-refresh -d -g
	// https://repo.example.com/extra/ --proxy <credentialed proxy> extra` and
	// `pkg set-publisher -m http://mirror.example.com/solaris/ solaris`.
	// ENABLED is the publisher's state on every row, false on the origin of
	// the disabled publisher, and the mirror row carries its publisher's
	// value. `pkg publisher -n` printed the same rows, disabled publisher
	// included. The proxy password is replaced here; the capture held one.
	measured = "solaris\ttrue\tfalse\ttrue\torigin\tonline\thttps://pkg.oracle.com/solaris/support-oci/\t-\n" +
		"solaris\ttrue\tfalse\ttrue\tmirror\tonline\thttp://mirror.example.com/solaris/\t-\n" +
		"extra\ttrue\tfalse\tfalse\torigin\tdisabled\thttps://repo.example.com/extra/\thttp://puser:pw9@proxy.example.com:3128\n"
	pubs, err = ParseIpsPublishers(measured)
	require.NoError(t, err)
	require.Len(t, pubs, 2)
	assert.Equal(t, IpsPublisher{
		Name:            "solaris",
		Enabled:         true,
		Sticky:          true,
		Origins:         []string{"https://pkg.oracle.com/solaris/support-oci/"},
		DisabledOrigins: []string{},
		Mirrors:         []string{"http://mirror.example.com/solaris/"},
		Proxies:         map[string]string{},
	}, pubs[0])
	assert.Equal(t, IpsPublisher{
		Name:            "extra",
		Enabled:         false,
		Sticky:          true,
		Origins:         []string{"https://repo.example.com/extra/"},
		DisabledOrigins: []string{"https://repo.example.com/extra/"},
		Mirrors:         []string{},
		Proxies:         map[string]string{"https://repo.example.com/extra/": "http://xxxxx@proxy.example.com:3128"},
	}, pubs[1])

	// Synthetic: the `pkg publisher -F tsv` example of "Displaying Publisher
	// Information", Updating Systems and Adding Software in Oracle Solaris
	// 11.4, without its header (-H) and with the tab separators the guide
	// renders as aligned spaces. Column order PUBLISHER STICKY SYSPUB ENABLED
	// TYPE STATUS URI PROXY; no target showed this.
	out := "solaris\ttrue\tfalse\ttrue\torigin\tonline\thttp://pkg.oracle.com/solaris/release/\t-\n" +
		"isvpub\tfalse\tfalse\ttrue\torigin\tonline\tfile:///var/share/pkgrepos/isvrepo/\t-\n" +
		"devtool\ttrue\tfalse\tfalse\torigin\tonline\thttp://pkg.example.com/\t-\n"
	pubs, err = ParseIpsPublishers(out)
	require.NoError(t, err)
	require.Len(t, pubs, 3)
	assert.Equal(t, "solaris", pubs[0].Name)
	assert.True(t, pubs[0].Sticky)
	assert.False(t, pubs[0].Syspub)
	assert.Equal(t, []string{"http://pkg.oracle.com/solaris/release/"}, pubs[0].Origins)
	assert.Empty(t, pubs[0].Mirrors)
	assert.Empty(t, pubs[0].Proxies)
	assert.Equal(t, "isvpub", pubs[1].Name)
	assert.False(t, pubs[1].Sticky)
	assert.Equal(t, []string{"file:///var/share/pkgrepos/isvrepo/"}, pubs[1].Origins)
	assert.Equal(t, "devtool", pubs[2].Name)

	assert.True(t, pubs[0].Enabled)
	assert.True(t, pubs[1].Enabled)
	assert.False(t, pubs[2].Enabled, "devtool is disabled in the guide's example")

	// Synthetic: the non-global zone example of "The System Repository and
	// Proxy Services", same guide: two origins of one publisher, one served
	// by the system repository, and proxies; no target showed this.
	out = "solaris\ttrue\ttrue\ttrue\torigin\tonline\thttp://pkg.oracle.com/solaris/release/\thttp://localhost:1008\n" +
		"solaris\ttrue\ttrue\ttrue\torigin\tonline\thttp://localhost:1008/solaris/35024e7d1859bedee9af156d22a591c433adc0ee/\t-\n" +
		"isvpub\ttrue\ttrue\ttrue\torigin\tonline\thttp://pkg.example2.com/\thttp://localhost:1008\n"
	pubs, err = ParseIpsPublishers(out)
	require.NoError(t, err)
	require.Len(t, pubs, 2)
	assert.True(t, pubs[0].Syspub)
	assert.Equal(t, []string{
		"http://pkg.oracle.com/solaris/release/",
		"http://localhost:1008/solaris/35024e7d1859bedee9af156d22a591c433adc0ee/",
	}, pubs[0].Origins)
	assert.Equal(t, map[string]string{"http://pkg.oracle.com/solaris/release/": "http://localhost:1008"}, pubs[0].Proxies)

	// Synthetic: an enabled publisher with one disabled origin, whose row
	// may say false, stays enabled; several proxies are joined with ", ";
	// a publisher without origins or mirrors prints one row with empty
	// TYPE, STATUS, URI and PROXY (_publisher_list in the pkg client,
	// client_api.py), its ENABLED alone deciding; no target showed this.
	out = "example\ttrue\tfalse\ttrue\torigin\tonline\thttps://pkg.example.com/\thttp://p1:3128, http://p2:3128\n" +
		"example\ttrue\tfalse\tfalse\torigin\tdisabled\thttp://old.example.com/\t-\n" +
		"example\ttrue\tfalse\tfalse\tmirror\tonline\thttp://mirror.example.com/\t-\n" +
		"empty\ttrue\tfalse\ttrue\t\t\t\t\n" +
		"off\ttrue\tfalse\tfalse\t\t\t\t\n"
	pubs, err = ParseIpsPublishers(out)
	require.NoError(t, err)
	require.Len(t, pubs, 3)
	assert.True(t, pubs[0].Enabled)
	assert.True(t, pubs[1].Enabled)
	assert.False(t, pubs[2].Enabled)
	assert.Equal(t, []string{"https://pkg.example.com/", "http://old.example.com/"}, pubs[0].Origins)
	assert.Equal(t, []string{"http://old.example.com/"}, pubs[0].DisabledOrigins)
	assert.Equal(t, []string{"http://mirror.example.com/"}, pubs[0].Mirrors)
	assert.Equal(t, map[string]string{"https://pkg.example.com/": "http://p1:3128, http://p2:3128"}, pubs[0].Proxies)
	assert.Equal(t, "empty", pubs[1].Name)
	assert.Equal(t, []string{}, pubs[1].Origins)
	assert.Equal(t, []string{}, pubs[1].Mirrors)

	// Synthetic: no publisher configured.
	pubs, err = ParseIpsPublishers("")
	require.NoError(t, err)
	assert.Empty(t, pubs)

	// Synthetic: an error names the line, never its content, which can
	// carry a proxy password; no target showed this.
	for _, bad := range []string{
		"x\ttrue\tfalse\ttrue\torigin\tonline\thttps://pkg.example.com/\thttp://u:pw9@proxy:3128\textra\n",
		"x\ttrue\tfalse\ttrue\trelay\tonline\thttps://pkg.example.com/\thttp://u:pw9@proxy:3128\n",
		"x\thttp://u:pw9@proxy\tfalse\ttrue\torigin\tonline\thttps://pkg.example.com/\t-\n",
		"\ttrue\tfalse\ttrue\torigin\tonline\thttps://pkg.example.com/\thttp://u:pw9@proxy:3128\n",
	} {
		_, err := ParseIpsPublishers("solaris\ttrue\tfalse\ttrue\torigin\tonline\thttps://pkg.oracle.com/\t-\n" + bad)
		require.Error(t, err)
		assert.NotContains(t, err.Error(), "pw9")
		assert.Contains(t, err.Error(), "line 2")
	}

	// Synthetic: malformed rows.
	for _, bad := range []string{
		"solaris\ttrue\tfalse\ttrue\torigin\tonline\thttp://pkg.oracle.com/\n",
		"solaris  true  false  true  origin  online  http://pkg.oracle.com/  -\n",
		"solaris\tyes\tfalse\ttrue\torigin\tonline\thttp://pkg.oracle.com/\t-\n",
		"solaris\ttrue\tfalse\ttrue\trelay\tonline\thttp://pkg.oracle.com/\t-\n",
		"\ttrue\tfalse\ttrue\torigin\tonline\thttp://pkg.oracle.com/\t-\n",
	} {
		_, err := ParseIpsPublishers(bad)
		assert.Error(t, err, bad)
	}
}

func TestRedactURI(t *testing.T) {
	// Synthetic: pkg set-publisher accepts proxy and origin URIs with
	// userinfo, and pkg publisher prints them as given; no target showed this.
	assert.Equal(t, "http://xxxxx@proxy.example.com:3128", RedactURI("http://user:secret@proxy.example.com:3128"))
	assert.Equal(t, "https://xxxxx@pkg.example.com/solaris/", RedactURI("https://user:secret@pkg.example.com/solaris/"))
	// A user alone can be a token.
	assert.Equal(t, "https://xxxxx@pkg.example.com/solaris/", RedactURI("https://TOKEN@pkg.example.com/solaris/"))
	assert.Equal(t, "https://pkg.oracle.com/solaris/support/", RedactURI("https://pkg.oracle.com/solaris/support/"))
	assert.Equal(t, "file:///var/share/pkgrepos/solaris/", RedactURI("file:///var/share/pkgrepos/solaris/"))
	assert.Equal(t, "", RedactURI(""))
	assert.Equal(t, "-", RedactURI("-"))

	// Unparseable values: credentials in the authority are still redacted,
	// up to the last @; a value without them stays as is.
	_, err := url.Parse("http://user:se cret@%zz/repo/")
	require.Error(t, err)
	assert.Equal(t, "http://xxxxx@%zz/repo/", RedactURI("http://user:se cret@%zz/repo/"))
	assert.Equal(t, "http://xxxxx@%zz", RedactURI("http://us@r:pw@%zz"))
	_, err = url.Parse("http://%zz/a@b")
	require.Error(t, err)
	assert.Equal(t, "http://%zz/a@b", RedactURI("http://%zz/a@b"))
	assert.Equal(t, "%zz", RedactURI("%zz"))

	// Synthetic: the authority of an unparseable value ends at a query or a
	// fragment as well as at a path; no target showed this.
	for _, v := range []string{"http://u:pw9@%zz?x=1", "http://u:pw9@%zz#frag", "http://u:pw9@%zz?next=/a"} {
		_, err := url.Parse(v)
		require.Error(t, err, v)
		r := RedactURI(v)
		assert.NotContains(t, r, "pw9", v)
		assert.Contains(t, r, "xxxxx@%zz", v)
	}
	assert.Equal(t, "http://xxxxx@%zz?x=1", RedactURI("http://u:pw9@%zz?x=1"))
	assert.Equal(t, "http://%zz?a=u:pw@b", RedactURI("http://%zz?a=u:pw@b"))
}

func TestParseIpsPublishersRedactsCredentials(t *testing.T) {
	// Synthetic: credentials in an origin, a mirror, and in two joined
	// proxies of one origin; no target showed this.
	out := "example\ttrue\tfalse\ttrue\torigin\tonline\thttps://u:pw1@pkg.example.com/\thttp://p:pw2@p1:3128, http://p2:3128\n" +
		"example\ttrue\tfalse\ttrue\torigin\tdisabled\thttp://u:pw3@old.example.com/\t-\n" +
		"example\ttrue\tfalse\ttrue\tmirror\tonline\thttp://u:pw4@mirror.example.com/\thttp://q:pw5@p3:3128\n"
	pubs, err := ParseIpsPublishers(out)
	require.NoError(t, err)
	require.Len(t, pubs, 1)
	p := pubs[0]
	assert.Equal(t, []string{"https://xxxxx@pkg.example.com/", "http://xxxxx@old.example.com/"}, p.Origins)
	assert.Equal(t, []string{"http://xxxxx@old.example.com/"}, p.DisabledOrigins)
	assert.Equal(t, []string{"http://xxxxx@mirror.example.com/"}, p.Mirrors)
	assert.Equal(t, map[string]string{
		"https://xxxxx@pkg.example.com/":   "http://xxxxx@p1:3128, http://p2:3128",
		"http://xxxxx@mirror.example.com/": "http://xxxxx@p3:3128",
	}, p.Proxies)
	assert.NotContains(t, fmt.Sprint(p), "pw")
}
