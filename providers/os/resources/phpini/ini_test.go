// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package phpini

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParse(t *testing.T) {
	// Synthetic: one line of each form PHP's ini scanner accepts; no target
	// showed all of them in one file.
	entries := Parse("\ufeff[PHP]\n" +
		"; a comment\n" +
		"# an old-style comment\n" +
		"display_errors = Off\n" +
		"expose_php=On ; inline comment\n" +
		"error_reporting = E_ALL & ~E_DEPRECATED & ~E_STRICT\n" +
		"open_basedir = \"/var/www;/tmp\"\n" +
		"session.save_path = '/var/lib/php/sessions'\n" +
		"user_agent = \"say \\\"hi\\\"\"\n" +
		"empty_value =\n" +
		"no_equals_sign\n" +
		"[PATH=/var/www/legacy]\n" +
		"display_errors = On\n" +
		"[Session]\n" +
		"session.cookie_httponly = yes\n")

	assert.Equal(t, []Entry{
		{Section: "PHP", Key: "display_errors", Value: ""},
		{Section: "PHP", Key: "expose_php", Value: "1"},
		{Section: "PHP", Key: "error_reporting", Value: "E_ALL & ~E_DEPRECATED & ~E_STRICT"},
		// A ';' inside quotes is part of the value, not a comment.
		{Section: "PHP", Key: "open_basedir", Value: "/var/www;/tmp"},
		{Section: "PHP", Key: "session.save_path", Value: "/var/lib/php/sessions"},
		{Section: "PHP", Key: "user_agent", Value: `say "hi"`},
		{Section: "PHP", Key: "empty_value", Value: ""},
		{Section: "PATH=/var/www/legacy", Key: "display_errors", Value: "1", Conditional: true},
		{Section: "Session", Key: "session.cookie_httponly", Value: "1"},
	}, entries)
}

func TestQuotedBooleanWordStaysAString(t *testing.T) {
	// Synthetic: PHP turns only unquoted words into booleans.
	assert.Equal(t, []Entry{{Key: "display_errors", Value: "Off"}}, Parse(`display_errors = "Off"`))
	// It still reads as off: "Off" is not a number.
	assert.False(t, DisplayErrors("Off"))
}

func TestBool(t *testing.T) {
	// Synthetic: the inputs of zend_ini_parse_bool.
	for v, want := range map[string]bool{
		"1": true, "On": true, "yes": true, "TRUE": true, "2": true, "1 ": true,
		"": false, "0": false, "off": false, "no": false, "foo": false, "-0": false,
	} {
		assert.Equal(t, want, Bool(v), "%q", v)
	}
}

func TestDisplayErrors(t *testing.T) {
	// Synthetic: display_errors also takes the stream to write to.
	assert.True(t, DisplayErrors("stderr"))
	assert.True(t, DisplayErrors("STDOUT"))
	assert.True(t, DisplayErrors("1"))
	assert.False(t, DisplayErrors(""))
}

func TestList(t *testing.T) {
	// Synthetic: disable_functions with spaces and an empty element.
	assert.Equal(t, []string{"exec", "passthru", "shell_exec"}, List("exec, passthru,,shell_exec ", ","))
	assert.Nil(t, List("", ","))
}
