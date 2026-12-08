// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package nftables

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// memFS builds a filesystem from path to content.
func memFS(t *testing.T, files map[string]string) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	for p, content := range files {
		require.NoError(t, afero.WriteFile(fs, p, []byte(content), 0o644))
	}
	return fs
}

func fixture(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	require.NoError(t, err)
	return string(data)
}

func chainByName(t *testing.T, cfg *Config, family, table, name string) *Chain {
	t.Helper()
	for _, tb := range cfg.Tables {
		if tb.Family != family || tb.Name != table {
			continue
		}
		for _, c := range tb.Chains {
			if c.Name == name {
				return c
			}
		}
	}
	t.Fatalf("chain %s %s %s not found", family, table, name)
	return nil
}

func ruleTexts(c *Chain) []string {
	out := []string{}
	for _, r := range c.Rules {
		out = append(out, r.Text)
	}
	return out
}

// Measured: debian:12, nftables 1.0.6-2+deb12u2, /etc/nftables.conf as
// installed (2026-12-07). `nft -f` then `nft list ruleset` on that host
// listed table inet filter with base chains input, forward and output, each
// `type filter hook <hook> priority 0; policy accept;` and no rules.
func TestLoadDebianDefault(t *testing.T) {
	fs := memFS(t, map[string]string{"/etc/nftables.conf": fixture(t, "debian-12-nftables.conf")})
	cfg, err := Load(fs, "/etc/nftables.conf", Options{})
	require.NoError(t, err)

	assert.Equal(t, []string{"/etc/nftables.conf"}, cfg.Files)
	require.Len(t, cfg.Tables, 1)
	assert.Equal(t, "inet", cfg.Tables[0].Family)
	assert.Equal(t, "filter", cfg.Tables[0].Name)
	require.Len(t, cfg.Tables[0].Chains, 3)
	for i, hook := range []string{"input", "forward", "output"} {
		c := cfg.Tables[0].Chains[i]
		assert.Equal(t, hook, c.Name)
		assert.Equal(t, "filter", c.Type)
		assert.Equal(t, hook, c.Hook)
		assert.True(t, c.PriorityOK)
		assert.Equal(t, int64(0), c.Priority)
		// the file sets no policy; nft applies accept
		assert.Equal(t, "", c.Policy)
		assert.True(t, c.IsBase())
		assert.Empty(t, c.Rules)
	}
}

// Measured: rockylinux:9, nftables 1.0.9-9.el9_8, /etc/sysconfig/nftables.conf
// as installed (2026-12-07). Every include is commented out; `nft -f` on it
// left an empty ruleset.
func TestLoadRockyDefaultIsEmpty(t *testing.T) {
	fs := memFS(t, map[string]string{"/etc/sysconfig/nftables.conf": fixture(t, "rocky-9-sysconfig-nftables.conf")})
	cfg, err := Load(fs, "/etc/sysconfig/nftables.conf", Options{})
	require.NoError(t, err)
	assert.Empty(t, cfg.Tables)
	assert.Equal(t, []string{"/etc/sysconfig/nftables.conf"}, cfg.Files)
}

// Measured: rockylinux:9, nftables 1.0.9-9.el9_8, the samples
// /etc/nftables/{main,router,nat}.nft as installed (2026-12-07).
// Synthetic: the entry file that includes all three; no host ships it. nft
// loaded that entry file into chains allow, INPUT (filter input 20 accept),
// FORWARD (filter forward 20 accept), do_masquerade and POSTROUTING (nat
// postrouting 120 accept) with 4, 2, 2, 2 and 2 rules.
func TestLoadRockySamplesThroughIncludes(t *testing.T) {
	fs := memFS(t, map[string]string{
		"/etc/sysconfig/nftables.conf": "include \"/etc/nftables/main.nft\"\ninclude \"/etc/nftables/router.nft\"\ninclude \"/etc/nftables/nat.nft\"\n",
		"/etc/nftables/main.nft":       fixture(t, "rocky-9-main.nft"),
		"/etc/nftables/router.nft":     fixture(t, "rocky-9-router.nft"),
		"/etc/nftables/nat.nft":        fixture(t, "rocky-9-nat.nft"),
	})
	cfg, err := Load(fs, "/etc/sysconfig/nftables.conf", Options{})
	require.NoError(t, err)

	assert.Equal(t, []string{
		"/etc/sysconfig/nftables.conf",
		"/etc/nftables/main.nft",
		"/etc/nftables/router.nft",
		"/etc/nftables/nat.nft",
	}, cfg.Files)
	require.Len(t, cfg.Tables, 2)
	assert.Equal(t, "inet", cfg.Tables[0].Family)
	assert.Equal(t, "ip", cfg.Tables[1].Family)

	allow := chainByName(t, cfg, "inet", "nftables_svc", "allow")
	assert.False(t, allow.IsBase())
	assert.False(t, allow.PriorityOK)
	assert.Equal(t, []string{
		"ct state established,related accept",
		"meta l4proto @allowed_protocols accept",
		"iifname @allowed_interfaces accept",
		"tcp dport @allowed_tcp_dports accept",
	}, ruleTexts(allow))

	input := chainByName(t, cfg, "inet", "nftables_svc", "INPUT")
	assert.Equal(t, "filter", input.Type)
	assert.Equal(t, "input", input.Hook)
	assert.Equal(t, int64(20), input.Priority)
	assert.Equal(t, "accept", input.Policy)
	assert.Equal(t, "/etc/nftables/main.nft", input.File)
	require.Len(t, input.Rules, 2)
	assert.Equal(t, "jump", input.Rules[0].Verdict)
	assert.Equal(t, "allow", input.Rules[0].VerdictTarget)
	assert.Equal(t, "reject", input.Rules[1].Verdict)
	assert.Equal(t, "reject with icmpx type port-unreachable", input.Rules[1].Text)

	forward := chainByName(t, cfg, "inet", "nftables_svc", "FORWARD")
	assert.Equal(t, "forward", forward.Hook)
	assert.Equal(t, int64(20), forward.Priority)
	assert.Equal(t, "/etc/nftables/router.nft", forward.File)
	assert.Len(t, forward.Rules, 2)

	post := chainByName(t, cfg, "ip", "nftables_svc", "POSTROUTING")
	assert.Equal(t, "nat", post.Type)
	assert.Equal(t, "postrouting", post.Hook)
	assert.Equal(t, int64(120), post.Priority)
	assert.Equal(t, []string{
		"iifname @masq_interfaces oifname != @masq_interfaces jump do_masquerade",
		"ip saddr @masq_ips jump do_masquerade",
	}, ruleTexts(post))
	assert.Len(t, chainByName(t, cfg, "ip", "nftables_svc", "do_masquerade").Rules, 2)
}

// Measured: alpine:3.20, nftables 1.0.9-r2, /etc/nftables.nft as installed
// (2026-12-07). nft loaded input (policy drop) with 9 rules, forward (policy
// drop) and output (policy accept), all at priority filter. The file ends
// with two glob includes that match nothing on a fresh install, and its
// rules continue over lines with a backslash and carry comments inside
// anonymous sets.
func TestLoadAlpineDefault(t *testing.T) {
	fs := memFS(t, map[string]string{"/etc/nftables.nft": fixture(t, "alpine-3.20-nftables.nft")})
	require.NoError(t, fs.MkdirAll("/etc/nftables.d", 0o755))
	cfg, err := Load(fs, "/etc/nftables.nft", Options{})
	require.NoError(t, err)

	input := chainByName(t, cfg, "inet", "filter", "input")
	assert.Equal(t, "drop", input.Policy)
	assert.Equal(t, int64(0), input.Priority)
	require.Len(t, input.Rules, 9)
	var verdicts, comments []string
	for _, r := range input.Rules {
		verdicts = append(verdicts, r.Verdict)
		comments = append(comments, r.Comment)
	}
	assert.Equal(t, []string{"accept", "accept", "drop", "reject", "accept", "accept", "accept", "accept", "accept"}, verdicts)
	assert.Equal(t, "Accept any localhost traffic", comments[0])
	assert.Equal(t, "Accept DHCPv6 replies from IPv6 link-local addresses", comments[8])
	assert.Equal(t, `iifname lo accept comment "Accept any localhost traffic"`, input.Rules[0].Text)
	assert.Equal(t, `ip protocol icmp icmp type { echo-reply, destination-unreachable, echo-request, time-exceeded, parameter-problem, } accept comment "Accept ICMP"`, input.Rules[4].Text)
	assert.Equal(t, 13, input.Rules[0].Line)

	assert.Equal(t, "drop", chainByName(t, cfg, "inet", "filter", "forward").Policy)
	assert.Equal(t, "accept", chainByName(t, cfg, "inet", "filter", "output").Policy)
	assert.Equal(t, []string{"/etc/nftables.nft"}, cfg.Files)
}

func TestLoadIncludes(t *testing.T) {
	base := "table inet f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t}\n}\n"
	rule := func(port string) string {
		return "add rule inet f input tcp dport " + port + " accept\n"
	}

	t.Run("bare relative name is searched in the include paths, not next to the including file", func(t *testing.T) {
		// Synthetic: nft 1.0.6 and 1.0.9 both failed `include "sub/inc.nft"`
		// from /tmp/rel.nft with "File not found" until -I /tmp was given.
		fs := memFS(t, map[string]string{
			"/srv/main.nft":        base + "include \"sub/a.nft\"\n",
			"/srv/sub/a.nft":       rule("1"),
			"/opt/rules/sub/a.nft": rule("2"),
		})
		_, err := Load(fs, "/srv/main.nft", Options{})
		require.ErrorContains(t, err, `include "sub/a.nft": file not found`)

		cfg, err := Load(fs, "/srv/main.nft", Options{IncludePaths: []string{"/etc", "/opt/rules"}})
		require.NoError(t, err)
		assert.Equal(t, []string{"tcp dport 2 accept"}, ruleTexts(chainByName(t, cfg, "inet", "f", "input")))
	})

	t.Run("default include path is /etc", func(t *testing.T) {
		fs := memFS(t, map[string]string{
			"/etc/nftables.conf":    base + "include \"nftables.d/a.nft\"\n",
			"/etc/nftables.d/a.nft": rule("22"),
		})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		assert.Equal(t, []string{"tcp dport 22 accept"}, ruleTexts(chainByName(t, cfg, "inet", "f", "input")))
	})

	t.Run("dot relative name resolves against the working directory", func(t *testing.T) {
		fs := memFS(t, map[string]string{
			"/srv/main.nft": base + "include \"./a.nft\"\n",
			"/srv/a.nft":    rule("1"),
			"/a.nft":        rule("2"),
			"/work/a.nft":   rule("3"),
		})
		cfg, err := Load(fs, "/srv/main.nft", Options{})
		require.NoError(t, err)
		assert.Equal(t, []string{"tcp dport 2 accept"}, ruleTexts(chainByName(t, cfg, "inet", "f", "input")))

		cfg, err = Load(fs, "/srv/main.nft", Options{WorkDir: "/work"})
		require.NoError(t, err)
		assert.Equal(t, []string{"tcp dport 3 accept"}, ruleTexts(chainByName(t, cfg, "inet", "f", "input")))
	})

	t.Run("glob includes matches in lexical order, skipping dot files and directories", func(t *testing.T) {
		fs := memFS(t, map[string]string{
			"/etc/nftables.conf":            base + "include \"/etc/nftables.d/*.nft\"\n",
			"/etc/nftables.d/20-web.nft":    rule("80"),
			"/etc/nftables.d/10-ssh.nft":    rule("22"),
			"/etc/nftables.d/.hidden.nft":   rule("666"),
			"/etc/nftables.d/30.nft/x.nft":  rule("777"),
			"/etc/nftables.d/99-other.conf": rule("888"),
		})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		assert.Equal(t, []string{"tcp dport 22 accept", "tcp dport 80 accept"}, ruleTexts(chainByName(t, cfg, "inet", "f", "input")))
		assert.Equal(t, []string{"/etc/nftables.conf", "/etc/nftables.d/10-ssh.nft", "/etc/nftables.d/20-web.nft"}, cfg.Files)
	})

	t.Run("glob that matches nothing loads nothing", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": base + "include \"/var/lib/nftables/*.nft\"\n"})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		assert.Len(t, cfg.Tables, 1)
	})

	t.Run("missing plain include fails the whole load", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": base + "include \"/etc/missing.nft\"\n"})
		_, err := Load(fs, "/etc/nftables.conf", Options{})
		require.ErrorContains(t, err, "/etc/nftables.conf:6: include \"/etc/missing.nft\": file not found")
	})

	t.Run("missing entry file is an error", func(t *testing.T) {
		_, err := Load(memFS(t, nil), "/etc/nftables.conf", Options{})
		require.ErrorContains(t, err, "could not read nftables file /etc/nftables.conf")
	})

	t.Run("include loop is an error", func(t *testing.T) {
		fs := memFS(t, map[string]string{
			"/etc/a.nft": "include \"/etc/b.nft\"\n",
			"/etc/b.nft": "include \"/etc/a.nft\"\n",
		})
		_, err := Load(fs, "/etc/a.nft", Options{})
		require.ErrorContains(t, err, "include loop: /etc/a.nft includes itself")
	})

	t.Run("nesting deeper than nft allows is an error", func(t *testing.T) {
		files := map[string]string{}
		for i := 0; i < 20; i++ {
			files["/etc/n"+string(rune('a'+i))+".nft"] = "include \"/etc/n" + string(rune('a'+i+1)) + ".nft\"\n"
		}
		files["/etc/nu.nft"] = ""
		_, err := Load(memFS(t, files), "/etc/na.nft", Options{})
		require.ErrorContains(t, err, "include nested too deeply")
	})

	t.Run("a file included twice is applied twice and listed once", func(t *testing.T) {
		fs := memFS(t, map[string]string{
			"/etc/nftables.conf": base + "include \"/etc/r.nft\"\ninclude \"/etc/r.nft\"\n",
			"/etc/r.nft":         rule("22"),
		})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		assert.Len(t, chainByName(t, cfg, "inet", "f", "input").Rules, 2)
		assert.Equal(t, []string{"/etc/nftables.conf", "/etc/r.nft"}, cfg.Files)
	})

	t.Run("include inside a chain body adds rules to that chain", func(t *testing.T) {
		fs := memFS(t, map[string]string{
			"/etc/nftables.conf": "table inet f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n\t\tinclude \"/etc/input.d/*.nft\"\n\t}\n}\n",
			"/etc/input.d/a.nft": "tcp dport 22 accept\n",
		})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		c := chainByName(t, cfg, "inet", "f", "input")
		require.Len(t, c.Rules, 1)
		assert.Equal(t, "/etc/input.d/a.nft", c.Rules[0].File)
		assert.Equal(t, 1, c.Rules[0].Line)
	})
}

// Synthetic: the command forms of nft(8); no distribution ships them in its
// default file. nft 1.0.6 on debian:12 loaded each with `nft -f`, and `nft
// list ruleset` showed the tables, chains, policies and rule order asserted
// here. The flowtable and ct helper blocks were refused by the container's
// kernel, which lacks those modules; the rest of that file loaded.
func TestLoadCommands(t *testing.T) {
	t.Run("flat add commands, insert prepends, index is dropped", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": `add table inet f
add chain inet f input { type filter hook input priority filter + 10 ; policy drop ; }
add chain inet f extra
add rule inet f input tcp dport 22 accept
add rule inet f input index 0 tcp dport 80 accept
insert rule inet f input iif lo accept
rule inet f extra counter
table f
`})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		require.Len(t, cfg.Tables, 2)
		assert.Equal(t, "ip", cfg.Tables[1].Family)
		input := chainByName(t, cfg, "inet", "f", "input")
		assert.Equal(t, int64(10), input.Priority)
		assert.Equal(t, "drop", input.Policy)
		assert.Equal(t, []string{"iif lo accept", "tcp dport 22 accept", "tcp dport 80 accept"}, ruleTexts(input))
		extra := chainByName(t, cfg, "inet", "f", "extra")
		assert.Equal(t, []string{"counter"}, ruleTexts(extra))
		assert.Equal(t, "", extra.Rules[0].Verdict)
	})

	t.Run("flush ruleset drops what came before it", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": "table inet old {\n\tchain c {\n\t\ttype filter hook input priority 0; policy accept;\n\t}\n}\nflush ruleset\ntable inet new {\n}\n"})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		require.Len(t, cfg.Tables, 1)
		assert.Equal(t, "new", cfg.Tables[0].Name)
	})

	t.Run("flush ruleset with a family only drops that family", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": "add table ip a\nadd table inet b\nflush ruleset ip\n"})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		require.Len(t, cfg.Tables, 1)
		assert.Equal(t, "b", cfg.Tables[0].Name)
	})

	t.Run("delete table, delete chain and flush chain", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": `table inet a {
	chain x {
		tcp dport 1 accept
	}
	chain y {
		tcp dport 2 accept
	}
	chain z {
		tcp dport 3 accept
	}
}
table ip gone {
}
delete table ip gone
delete chain inet a y
flush chain inet a z
`})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		require.Len(t, cfg.Tables, 1)
		require.Len(t, cfg.Tables[0].Chains, 2)
		assert.Equal(t, []string{"tcp dport 1 accept"}, ruleTexts(cfg.Tables[0].Chains[0]))
		assert.Equal(t, "z", cfg.Tables[0].Chains[1].Name)
		assert.Empty(t, cfg.Tables[0].Chains[1].Rules)
	})

	t.Run("redeclared table and chain merge", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": "table inet f {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n\t\ttcp dport 22 accept\n\t}\n}\ntable inet f {\n\tchain input {\n\t\tpolicy drop\n\t\ttcp dport 80 accept\n\t}\n}\n"})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		require.Len(t, cfg.Tables, 1)
		input := chainByName(t, cfg, "inet", "f", "input")
		assert.Equal(t, "drop", input.Policy)
		assert.Equal(t, []string{"tcp dport 22 accept", "tcp dport 80 accept"}, ruleTexts(input))
	})

	t.Run("sets, maps and flowtables are skipped, their braces do not end the table", func(t *testing.T) {
		fs := memFS(t, map[string]string{"/etc/nftables.conf": `table inet f {
	set blocked {
		type ipv4_addr
		flags interval
		elements = { 192.0.2.0/24,
			198.51.100.0/24 }
	}
	map ports {
		type inet_service : verdict
		elements = { 22 : accept }
	}
	flowtable ft {
		hook ingress priority 0; devices = { lo }
	}
	ct helper ftp {
		type "ftp" protocol tcp
	}
	chain input {
		type filter hook input priority 0; policy drop;
		ip saddr @blocked drop
		tcp dport vmap @ports
	}
}
`})
		cfg, err := Load(fs, "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		require.Len(t, cfg.Tables[0].Chains, 1)
		input := cfg.Tables[0].Chains[0]
		assert.Equal(t, []string{"ip saddr @blocked drop", "tcp dport vmap @ports"}, ruleTexts(input))
		assert.Equal(t, "", input.Rules[1].Verdict)
	})
}

// Synthetic: variables, the forms admins write; not from a distribution. nft
// refuses the undefined $PRIO and $UNSET; they are here to show that an
// unresolved variable is left as written rather than guessed.
func TestLoadDefines(t *testing.T) {
	fs := memFS(t, map[string]string{"/etc/nftables.conf": `define SSH = 22
define WEB = { 80, 443 }
define POLICY = drop
define ALL = { $SSH, 8080 }
table inet f {
	chain input {
		type filter hook input priority $PRIO; policy $POLICY;
		tcp dport $SSH accept
		tcp dport $WEB accept
		tcp dport $ALL accept
		log prefix "$SSH " drop
		tcp dport $UNSET accept
	}
}
`})
	cfg, err := Load(fs, "/etc/nftables.conf", Options{})
	require.NoError(t, err)
	input := chainByName(t, cfg, "inet", "f", "input")
	assert.Equal(t, "drop", input.Policy)
	assert.False(t, input.PriorityOK, "an undefined priority variable does not resolve")
	assert.Equal(t, []string{
		"tcp dport 22 accept",
		"tcp dport { 80, 443 } accept",
		"tcp dport { 22, 8080 } accept",
		`log prefix "$SSH " drop`,
		"tcp dport $UNSET accept",
	}, ruleTexts(input))
}

func TestNewRuleVerdict(t *testing.T) {
	cases := []struct {
		text, verdict, target, comment string
	}{
		{"iif lo accept", "accept", "", ""},
		{"ct state invalid drop comment \"Drop invalid\"", "drop", "", "Drop invalid"},
		{"jump allow", "jump", "allow", ""},
		{"meta l4proto tcp goto tcp_in", "goto", "tcp_in", ""},
		{"ct state vmap { established : accept, related : accept, invalid : drop }", "", "", ""},
		{`log prefix "drop: " counter`, "", "", ""},
		{"tcp dport 113 reject with tcp reset", "reject", "", ""},
		{"queue num 1 bypass", "queue", "", ""},
		{"return", "return", "", ""},
	}
	for _, tc := range cases {
		r := newRule(tc.text, "/f", 1)
		assert.Equal(t, tc.verdict, r.Verdict, tc.text)
		assert.Equal(t, tc.target, r.VerdictTarget, tc.text)
		assert.Equal(t, tc.comment, r.Comment, tc.text)
	}
}

func TestLoadSyntaxErrors(t *testing.T) {
	cases := map[string]string{
		"unclosed block":         "table inet f {\n\tchain c {\n",
		"stray close":            "}\n",
		"unterminated string":    "table inet f {\n\tchain c {\n\t\taccept comment \"open\n\t}\n}\n",
		"unclosed anonymous set": "add rule inet f c tcp dport { 22, 80 accept\n",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": content}), "/etc/nftables.conf", Options{})
			assert.Error(t, err)
		})
	}
}

func TestResolvePriority(t *testing.T) {
	cases := []struct {
		family, expr string
		want         int64
		ok           bool
	}{
		{"inet", "0", 0, true},
		{"inet", "-150", -150, true},
		{"inet", "filter", 0, true},
		{"inet", "filter + 20", 20, true},
		{"ip", "srcnat + 20", 120, true},
		{"ip", "dstnat - 5", -105, true},
		{"ip", "mangle", -150, true},
		{"ip", "raw", -300, true},
		{"ip", "security", 50, true},
		{"bridge", "filter", -200, true},
		{"bridge", "out", 100, true},
		{"ip", "out", 0, false},
		{"inet", "$PRIO", 0, false},
		{"inet", "bogus", 0, false},
	}
	for _, tc := range cases {
		got, ok := ResolvePriority(tc.family, tc.expr)
		assert.Equal(t, tc.ok, ok, tc.family+" "+tc.expr)
		assert.Equal(t, tc.want, got, tc.family+" "+tc.expr)
	}
}

func TestLaunchFromArgs(t *testing.T) {
	// Measured: ExecStart of nftables.service on debian:12 (nftables
	// 1.0.6-2+deb12u2) and rockylinux:9 (nftables 1.0.9-9.el9_8).
	assert.Equal(t, Launch{File: "/etc/nftables.conf"}, LaunchFromArgs([]string{"-f", "/etc/nftables.conf"}))
	assert.Equal(t, Launch{File: "/etc/sysconfig/nftables.conf"}, LaunchFromArgs([]string{"-f", "/etc/sysconfig/nftables.conf"}))

	// Synthetic: the other spellings nft accepts.
	assert.Equal(t, Launch{File: "/a.nft", IncludePaths: []string{"/x", "/y", "/z"}},
		LaunchFromArgs([]string{"-I", "/x", "--includepath=/y", "-I/z", "--file=/a.nft"}))
	assert.Equal(t, Launch{File: "/b.nft", IncludePaths: []string{"/w"}}, LaunchFromArgs([]string{"--includepath", "/w", "--file", "/b.nft"}))
	assert.Equal(t, Launch{File: "/c.nft"}, LaunchFromArgs([]string{"-f/c.nft"}))
	assert.Equal(t, Launch{}, LaunchFromArgs([]string{"flush", "ruleset"}))
}

// Synthetic: variables that expand to nothing; nft refuses these files, the
// parser must not panic on them.
func TestLoadEmptyExpansion(t *testing.T) {
	for name, content := range map[string]string{
		"statement":         "define EMPTY =\n$EMPTY\n",
		"brace after empty": "define EMPTY =\n$EMPTY {\n}\n",
		"table body":        "define EMPTY =\ntable inet f {\n\t$EMPTY\n\t$EMPTY {\n\t}\n}\n",
		"chain body":        "define EMPTY =\ntable inet f {\n\tchain c {\n\t\t$EMPTY\n\t}\n}\n",
		"quoted empty":      "define EMPTY = \"\"\n$EMPTY\n",
		"add then empty":    "define EMPTY =\nadd $EMPTY {\n}\n",
	} {
		t.Run(name, func(t *testing.T) {
			assert.NotPanics(t, func() {
				_, _ = Load(memFS(t, map[string]string{"/etc/nftables.conf": content}), "/etc/nftables.conf", Options{})
			})
		})
	}

	cfg, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": "define EMPTY =\ntable inet f {\n\tchain c {\n\t\t$EMPTY\n\t\taccept\n\t}\n}\n"}), "/etc/nftables.conf", Options{})
	require.NoError(t, err)
	assert.Equal(t, []string{"accept"}, ruleTexts(chainByName(t, cfg, "inet", "f", "c")))
}

// Synthetic: files built to exhaust the parser.
func TestLoadLimits(t *testing.T) {
	t.Run("define doubling", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("define v0 = x\n")
		for i := 1; i <= 30; i++ {
			fmt.Fprintf(&b, "define v%d = $v%d $v%d\n", i, i-1, i-1)
		}
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": b.String()}), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "define v")
	})

	t.Run("many references on one line", func(t *testing.T) {
		big := strings.Repeat("a", 60<<10)
		line := strings.Repeat("$big ", 100)
		content := "define big = " + big + "\nadd rule inet f c " + line + "accept\n"
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": content}), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "statement longer than")
	})

	t.Run("total define size", func(t *testing.T) {
		var b strings.Builder
		val := strings.Repeat("a", 60<<10)
		for i := 0; i < 20; i++ {
			fmt.Fprintf(&b, "define d%d = %s\n", i, val)
		}
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": b.String()}), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "defines exceed")
	})

	t.Run("redefining one variable does not count twice", func(t *testing.T) {
		var b strings.Builder
		val := strings.Repeat("a", 60<<10)
		for i := 0; i < 40; i++ {
			fmt.Fprintf(&b, "redefine d = %s\n", val)
		}
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": b.String()}), "/etc/nftables.conf", Options{})
		require.NoError(t, err)
	})

	t.Run("glob fan-out across levels", func(t *testing.T) {
		// every file includes all files of the next level: 10 per level and
		// 4 levels is 10^4 loads, below the depth limit
		files := map[string]string{"/etc/nftables.conf": "include \"/etc/l1/*.nft\"\n"}
		for level := 1; level <= 4; level++ {
			for i := 0; i < 10; i++ {
				files[fmt.Sprintf("/etc/l%d/%d.nft", level, i)] = fmt.Sprintf("include \"/etc/l%d/*.nft\"\n", level+1)
			}
		}
		_, err := Load(memFS(t, files), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "file loads")
	})

	t.Run("statement budget", func(t *testing.T) {
		// one 20,000-line file loaded 10 times through a glob
		files := map[string]string{"/etc/nftables.conf": "table inet f {\n}\ninclude \"/etc/r/*.nft\"\n"}
		rules := strings.Repeat("add rule inet f c accept\n", 20_000)
		for i := 0; i < 10; i++ {
			files[fmt.Sprintf("/etc/r/%d.nft", i)] = rules
		}
		_, err := Load(memFS(t, files), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "statements")
	})

	t.Run("oversized file", func(t *testing.T) {
		content := strings.Repeat("# padding\n", (16<<20)/10+1)
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": content}), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
	})
}

// endlessFS serves the files in endless as an infinite stream of bytes,
// reporting the mode in modes. It stands in for a FIFO or a device such as
// /dev/zero that an include points at.
type endlessFS struct {
	afero.Fs
	modes map[string]fs.FileMode
}

type endlessFile struct {
	afero.File
	mode fs.FileMode
}

type endlessInfo struct {
	fs.FileInfo
	mode fs.FileMode
}

func (i endlessInfo) Mode() fs.FileMode { return i.mode }
func (i endlessInfo) Size() int64       { return 0 }

func (f endlessFile) Read(b []byte) (int, error) {
	for i := range b {
		b[i] = '#'
	}
	return len(b), nil
}

func (f endlessFile) Stat() (fs.FileInfo, error) {
	fi, err := f.File.Stat()
	return endlessInfo{fi, f.mode}, err
}

func (e endlessFS) Open(name string) (afero.File, error) {
	f, err := e.Fs.Open(name)
	if mode, ok := e.modes[name]; ok && err == nil {
		return endlessFile{f, mode}, nil
	}
	return f, err
}

func (e endlessFS) Stat(name string) (fs.FileInfo, error) {
	fi, err := e.Fs.Stat(name)
	if mode, ok := e.modes[name]; ok && err == nil {
		return endlessInfo{fi, mode}, nil
	}
	return fi, err
}

// Synthetic: a ruleset that includes something that is not a regular file,
// or a file whose size the filesystem does not report.
func TestLoadNonRegularAndEndlessFiles(t *testing.T) {
	base := memFS(t, map[string]string{
		"/etc/nftables.conf": "include \"/etc/nftables.d/*\"\n",
		"/etc/nftables.d/a":  "",
	})

	t.Run("character device", func(t *testing.T) {
		efs := endlessFS{base, map[string]fs.FileMode{"/etc/nftables.d/a": fs.ModeDevice | fs.ModeCharDevice | 0o666}}
		_, err := Load(efs, "/etc/nftables.conf", Options{})
		require.ErrorContains(t, err, "/etc/nftables.d/a is not a regular file")
	})

	t.Run("regular file that never ends", func(t *testing.T) {
		efs := endlessFS{base, map[string]fs.FileMode{"/etc/nftables.d/a": 0o644}}
		_, err := Load(efs, "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "/etc/nftables.d/a is larger than")
	})
}

// Synthetic: many block headers and no other statements.
func TestLoadManyBlocks(t *testing.T) {
	t.Run("tables and chains", func(t *testing.T) {
		var b strings.Builder
		for i := 0; i < 5000; i++ {
			fmt.Fprintf(&b, "table inet t%d {\n}\n", i)
		}
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": b.String()}), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "tables and chains")
	})

	t.Run("skipped blocks count as statements", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("table inet f {\n")
		for i := 0; i < 110_000; i++ {
			fmt.Fprintf(&b, "counter c%d {\n}\n", i)
		}
		b.WriteString("}\n")
		_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": b.String()}), "/etc/nftables.conf", Options{})
		require.ErrorIs(t, err, ErrLimitExceeded)
		assert.ErrorContains(t, err, "statements")
	})

	t.Run("insert rule keeps its order", func(t *testing.T) {
		cfg, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": "add rule inet f c accept\ninsert rule inet f c tcp dport 1 accept\ninsert rule inet f c tcp dport 2 accept\nadd rule inet f c drop\n"}), "/etc/nftables.conf", Options{})
		require.NoError(t, err)
		assert.Equal(t, []string{"tcp dport 2 accept", "tcp dport 1 accept", "accept", "drop"}, ruleTexts(chainByName(t, cfg, "inet", "f", "c")))
	})
}

// Synthetic: statements each just under the per-statement size limit,
// which together pass the budget for all statements.
func TestLoadExpandedBudget(t *testing.T) {
	var b strings.Builder
	b.WriteString("define big = " + strings.Repeat("a", 60<<10) + "\n")
	b.WriteString("table inet f {\n\tset s {\n")
	line := strings.Repeat("$big ", 16) + "\n"
	for i := 0; i < 80; i++ {
		b.WriteString(line)
	}
	b.WriteString("\t}\n}\n")
	_, err := Load(memFS(t, map[string]string{"/etc/nftables.conf": b.String()}), "/etc/nftables.conf", Options{})
	require.ErrorIs(t, err, ErrLimitExceeded)
	assert.ErrorContains(t, err, "after substitution")
}

// Synthetic: braces inside a chain, from a variable and written out, stay
// part of the rule. nft 1.0.6 on debian:12 accepted this file with
// `nft -c -f`.
func TestLoadBracesInChain(t *testing.T) {
	fs := memFS(t, map[string]string{"/etc/nftables.conf": `define SET = { 22, 80 }
table inet f {
	chain input {
		type filter hook input priority 0; policy drop;
		tcp dport $SET accept
		tcp dport { 443 } accept
	}
}
`})
	cfg, err := Load(fs, "/etc/nftables.conf", Options{})
	require.NoError(t, err)
	input := chainByName(t, cfg, "inet", "f", "input")
	assert.Equal(t, "drop", input.Policy)
	assert.Equal(t, []string{"tcp dport { 22, 80 } accept", "tcp dport { 443 } accept"}, ruleTexts(input))
}
