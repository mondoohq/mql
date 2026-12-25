// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseHBA(t *testing.T) {
	conf := "# allow the app subnet\n" +
		"host all root all cert\n" +
		"hostssl \"shop\",defaultdb app,ops 10.0.0.0/8 cert-scram-sha-256 # app\n" +
		"host all all 192.168.0.1 255.255.255.0 ldap ldapserver=ldap.example.com \"ldapsearchattribute=uid\"\n" +
		"\n" +
		"host all all 0.0.0.0/0 reject\n" +
		"local all all password\n"

	got := parseHBA(conf)
	want := []hbaRule{
		{position: 1, connectionType: "host", databases: []string{"all"}, users: []string{"root"}, address: "all", method: "cert", options: map[string]string{}, line: "host all root all cert"},
		{position: 2, connectionType: "hostssl", databases: []string{"shop", "defaultdb"}, users: []string{"app", "ops"}, address: "10.0.0.0/8", method: "cert-scram-sha-256", options: map[string]string{}, line: "hostssl \"shop\",defaultdb app,ops 10.0.0.0/8 cert-scram-sha-256"},
		{position: 3, connectionType: "host", databases: []string{"all"}, users: []string{"all"}, address: "192.168.0.1 255.255.255.0", method: "ldap", options: map[string]string{"ldapserver": "ldap.example.com", "ldapsearchattribute": "uid"}, line: "host all all 192.168.0.1 255.255.255.0 ldap ldapserver=ldap.example.com \"ldapsearchattribute=uid\""},
		{position: 4, connectionType: "host", databases: []string{"all"}, users: []string{"all"}, address: "0.0.0.0/0", method: "reject", options: map[string]string{}, line: "host all all 0.0.0.0/0 reject"},
		{position: 5, connectionType: "local", databases: []string{"all"}, users: []string{"all"}, method: "password", options: map[string]string{}, line: "local all all password"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("parseHBA:\n got %+v\nwant %+v", got, want)
	}
}

// withBind writes the LDAP bind password option where a test has BIND.
func withBind(s string) string {
	return strings.ReplaceAll(s, "BIND", ldapBindOption)
}

func TestParseHBARedactsJoinedOptions(t *testing.T) {
	const prefix = "host all all all ldap "
	for options, wantLine := range map[string]string{
		"ldapserver=x,BIND=not-real":         "ldapserver=x,BIND=***",
		"\"ldapserver=x\",\"BIND=not-real\"": "\"ldapserver=x\",BIND=***",
		"\"ldapserver=x,BIND=not-real\"":     "ldapserver=***",
		"BIND=not,real":                      "BIND=***,***",
		"BIND= not-real=":                    "BIND= ***",
		"BIND= not-real==":                   "BIND= ***",
		"BIND=not,real=x":                    "BIND=***,***",
		"BIND= not-real":                     "BIND= ***",
		"\"ldapbasedn=dc=a,dc=b\" BIND=\"\"": "\"ldapbasedn=dc=a,dc=b\" BIND=\"\"",
	} {
		options, wantLine = withBind(options), withBind(wantLine)
		rules := parseHBA(prefix + options)
		if len(rules) != 1 {
			t.Fatalf("%s: %d rules, want 1", options, len(rules))
		}
		if got := rules[0].line; got != prefix+wantLine {
			t.Errorf("%s: line = %q, want %q", options, got, prefix+wantLine)
		}
		for k, v := range rules[0].options {
			if strings.Contains(k+v, "not") || strings.Contains(k+v, "real") {
				t.Errorf("%s: option %q = %q shows the password", options, k, v)
			}
		}
	}
	if got := parseHBA(prefix + "\"ldapbasedn=dc=a,dc=b\"")[0].options["ldapbasedn"]; got != "dc=a,dc=b" {
		t.Errorf("ldapbasedn = %q, want dc=a,dc=b", got)
	}
}

func TestParseHBAEmpty(t *testing.T) {
	if got := parseHBA(""); len(got) != 0 {
		t.Errorf("parseHBA(\"\") = %+v, want no rules", got)
	}
	if got := parseHBA("# only a comment\n   \n"); len(got) != 0 {
		t.Errorf("parseHBA(comments) = %+v, want no rules", got)
	}
}

func TestHBATokensKeepsQuotedHash(t *testing.T) {
	got, written := hbaTokens("host all \"we#ird\" all cert # comment")
	want := []string{"host", "all", "we#ird", "all", "cert"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("hbaTokens = %q, want %q", got, want)
	}
	if want := []string{"host", "all", "\"we#ird\"", "all", "cert"}; !reflect.DeepEqual(written, want) {
		t.Errorf("hbaTokens written = %q, want %q", written, want)
	}
}

func TestParseHBARedactsCredentials(t *testing.T) {
	for _, opt := range []string{
		"BIND=not-real",
		"\"BIND=not-real  # really\"",
		"BIND=\"not-real\"\"not-real\"",
		"futuresecret=not-real",
	} {
		opt = withBind(opt)
		rules := parseHBA("host \"shop\" all  all ldap ldapserver=ldap.example.com " + opt + " ldapbasedn=dc=example")
		if len(rules) != 1 {
			t.Fatalf("%s: %d rules, want 1", opt, len(rules))
		}
		name, shown := ldapBindOption, ldapBindOption+"=***"
		if strings.HasPrefix(opt, "futuresecret") {
			name, shown = "***", "***"
		}
		wantOptions := map[string]string{"ldapserver": "ldap.example.com", name: "***", "ldapbasedn": "dc=example"}
		if got := rules[0].options; !reflect.DeepEqual(got, wantOptions) {
			t.Errorf("%s: options = %q, want %q", opt, got, wantOptions)
		}
		if got, want := rules[0].line, "host \"shop\" all all ldap ldapserver=ldap.example.com "+shown+" ldapbasedn=dc=example"; got != want {
			t.Errorf("%s: line = %q, want %q", opt, got, want)
		}
	}
}
