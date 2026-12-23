// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package logrotate_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/resources/logrotate"
)

func TestParseContent_EmptyContent(t *testing.T) {
	global, entries := logrotate.ParseContent("/etc/logrotate.conf", "")
	assert.Empty(t, global)
	assert.Empty(t, entries)
}

func TestParseContent_OnlyComments(t *testing.T) {
	content := `# This is a comment
# Another comment`
	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)
	assert.Empty(t, global)
	assert.Empty(t, entries)
}

func TestParseContent_GlobalDirectives(t *testing.T) {
	content := `# Global options
weekly
rotate 4
create
dateext
compress`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, "", global["weekly"])
	assert.Equal(t, "4", global["rotate"])
	assert.Equal(t, "", global["create"])
	assert.Equal(t, "", global["dateext"])
	assert.Equal(t, "", global["compress"])
	assert.Empty(t, entries)
}

func TestParseContent_SinglePathBlock(t *testing.T) {
	content := `/var/log/wtmp {
    monthly
    create 0664 root utmp
    minsize 1M
    rotate 1
}`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Empty(t, global)
	require.Len(t, entries, 1)

	e := entries[0]
	assert.Equal(t, "/etc/logrotate.conf", e.File)
	assert.Equal(t, 1, e.LineNumber)
	assert.Equal(t, "/var/log/wtmp", e.Path)
	assert.Equal(t, "", e.Config["monthly"])
	assert.Equal(t, "0664 root utmp", e.Config["create"])
	assert.Equal(t, "1M", e.Config["minsize"])
	assert.Equal(t, "1", e.Config["rotate"])
}

func TestParseContent_MultipleBlocks(t *testing.T) {
	content := `/var/log/wtmp {
    monthly
    rotate 1
}

/var/log/btmp {
    missingok
    monthly
    rotate 1
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 2)

	assert.Equal(t, "/var/log/wtmp", entries[0].Path)
	assert.Equal(t, 1, entries[0].LineNumber)
	assert.Equal(t, "1", entries[0].Config["rotate"])

	assert.Equal(t, "/var/log/btmp", entries[1].Path)
	assert.Equal(t, 6, entries[1].LineNumber)
	assert.Equal(t, "", entries[1].Config["missingok"])
}

func TestParseContent_MultiPathBlock(t *testing.T) {
	content := `/var/log/cron /var/log/maillog /var/log/messages {
    missingok
    sharedscripts
    rotate 7
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 3)

	assert.Equal(t, "/var/log/cron", entries[0].Path)
	assert.Equal(t, "/var/log/maillog", entries[1].Path)
	assert.Equal(t, "/var/log/messages", entries[2].Path)

	// All entries share the same config
	for _, e := range entries {
		assert.Equal(t, 1, e.LineNumber)
		assert.Equal(t, "", e.Config["missingok"])
		assert.Equal(t, "", e.Config["sharedscripts"])
		assert.Equal(t, "7", e.Config["rotate"])
	}
}

func TestParseContent_MultiPathOnSeparateLines(t *testing.T) {
	// Synthetic: one path per line and { on its own line; no target showed this exact file.
	content := `/var/log/cron
/var/log/maillog
{
    rotate 5
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, []string{"/var/log/cron", "/var/log/maillog"}, entryPaths(entries))
	for _, e := range entries {
		assert.Equal(t, 1, e.LineNumber, "the block starts on the line of its first path")
		assert.Equal(t, map[string]string{"rotate": "5"}, e.Config)
	}
}

func TestParseContent_GlobPath(t *testing.T) {
	content := `/var/log/nginx/*.log {
    daily
    rotate 14
    compress
    delaycompress
    notifempty
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 1)
	assert.Equal(t, "/var/log/nginx/*.log", entries[0].Path)
	assert.Equal(t, "", entries[0].Config["daily"])
	assert.Equal(t, "14", entries[0].Config["rotate"])
	assert.Equal(t, "", entries[0].Config["compress"])
	assert.Equal(t, "", entries[0].Config["delaycompress"])
	assert.Equal(t, "", entries[0].Config["notifempty"])
}

func TestParseContent_ScriptBlock(t *testing.T) {
	content := `/var/log/syslog {
    daily
    rotate 7
    postrotate
        /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
    compress
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 1)
	e := entries[0]
	assert.Equal(t, "", e.Config["daily"])
	assert.Equal(t, "7", e.Config["rotate"])
	assert.Equal(t, "", e.Config["compress"])
	// Script content should not appear as directives
	_, hasKill := e.Config["/usr/bin/systemctl"]
	assert.False(t, hasKill)
}

func TestParseContent_IncludeSkipped(t *testing.T) {
	content := `weekly
rotate 4
include /etc/logrotate.d`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, "", global["weekly"])
	assert.Equal(t, "4", global["rotate"])
	// include should be skipped (not in global config)
	_, hasInclude := global["include"]
	assert.False(t, hasInclude)
	assert.Empty(t, entries)
}

func TestParseContent_TabooextSkipped(t *testing.T) {
	content := `tabooext + .bak .old
weekly`

	global, _ := logrotate.ParseContent("/etc/logrotate.conf", content)

	_, hasTaboo := global["tabooext"]
	assert.False(t, hasTaboo)
	assert.Equal(t, "", global["weekly"])
}

func TestParseContent_InlineComments(t *testing.T) {
	content := `/var/log/test.log {
    rotate 7  # keep 7 rotations
    compress  # enable compression
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 1)
	assert.Equal(t, "7", entries[0].Config["rotate"])
	assert.Equal(t, "", entries[0].Config["compress"])
}

func TestParseContent_BooleanDirectives(t *testing.T) {
	content := `/var/log/test.log {
    compress
    missingok
    notifempty
    copytruncate
    delaycompress
    sharedscripts
    dateext
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 1)
	for _, directive := range []string{"compress", "missingok", "notifempty", "copytruncate", "delaycompress", "sharedscripts", "dateext"} {
		val, ok := entries[0].Config[directive]
		assert.True(t, ok, "missing directive: %s", directive)
		assert.Equal(t, "", val, "directive %s should have empty value", directive)
	}
}

func TestParseContent_ValueDirectives(t *testing.T) {
	content := `/var/log/test.log {
    rotate 14
    size 100M
    maxage 365
    create 0644 root adm
    su root syslog
    olddir /var/log/old
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 1)
	e := entries[0]
	assert.Equal(t, "14", e.Config["rotate"])
	assert.Equal(t, "100M", e.Config["size"])
	assert.Equal(t, "365", e.Config["maxage"])
	assert.Equal(t, "0644 root adm", e.Config["create"])
	assert.Equal(t, "root syslog", e.Config["su"])
	assert.Equal(t, "/var/log/old", e.Config["olddir"])
}

func TestParseContent_RealWorldConfig(t *testing.T) {
	content := `# see "man logrotate" for details

# global options
weekly
rotate 4
create
dateext

# RPM packages drop log rotation information into this directory
include /etc/logrotate.d

# system-specific logs may also be configured here.

/var/log/wtmp {
    monthly
    create 0664 root utmp
    minsize 1M
    rotate 1
}

/var/log/btmp {
    missingok
    monthly
    create 0600 root utmp
    rotate 1
}`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	// Global directives
	assert.Equal(t, "", global["weekly"])
	assert.Equal(t, "4", global["rotate"])
	assert.Equal(t, "", global["create"])
	assert.Equal(t, "", global["dateext"])

	// Entries
	require.Len(t, entries, 2)

	assert.Equal(t, "/var/log/wtmp", entries[0].Path)
	assert.Equal(t, "", entries[0].Config["monthly"])
	assert.Equal(t, "0664 root utmp", entries[0].Config["create"])
	assert.Equal(t, "1M", entries[0].Config["minsize"])
	assert.Equal(t, "1", entries[0].Config["rotate"])

	assert.Equal(t, "/var/log/btmp", entries[1].Path)
	assert.Equal(t, "", entries[1].Config["missingok"])
	assert.Equal(t, "", entries[1].Config["monthly"])
	assert.Equal(t, "0600 root utmp", entries[1].Config["create"])
	assert.Equal(t, "1", entries[1].Config["rotate"])
}

func TestParseContent_RealWorldSyslog(t *testing.T) {
	content := `/var/log/cron
/var/log/maillog
/var/log/messages
/var/log/secure
/var/log/spooler
{
    missingok
    sharedscripts
    postrotate
        /usr/bin/systemctl kill -s HUP rsyslog.service >/dev/null 2>&1 || true
    endscript
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.d/syslog", content)

	assert.Equal(t, []string{"/var/log/cron", "/var/log/maillog", "/var/log/messages", "/var/log/secure", "/var/log/spooler"}, entryPaths(entries))
	for _, e := range entries {
		assert.Equal(t, 1, e.LineNumber)
		assert.Equal(t, map[string]string{"missingok": "", "sharedscripts": ""}, e.Config,
			"the script body is not read as directives")
	}
}

func TestParseContent_MultipleScriptBlocks(t *testing.T) {
	content := `/var/log/test.log {
    daily
    prerotate
        echo "before"
    endscript
    postrotate
        echo "after"
    endscript
    rotate 5
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.d/test", content)

	require.Len(t, entries, 1)
	assert.Equal(t, "", entries[0].Config["daily"])
	assert.Equal(t, "5", entries[0].Config["rotate"])
}

func TestParseContent_ConfigCopyIndependence(t *testing.T) {
	// Verify that multi-path blocks get independent config copies
	content := `/var/log/a.log /var/log/b.log {
    rotate 5
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 2)

	// Modify one entry's config - should not affect the other
	entries[0].Config["extra"] = "value"
	_, hasExtra := entries[1].Config["extra"]
	assert.False(t, hasExtra, "entries should have independent config maps")
}

func TestParseContent_FrequencyDirectives(t *testing.T) {
	content := `/var/log/daily.log {
    daily
}

/var/log/weekly.log {
    weekly
}

/var/log/monthly.log {
    monthly
}

/var/log/yearly.log {
    yearly
}`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	require.Len(t, entries, 4)
	_, hasDaily := entries[0].Config["daily"]
	assert.True(t, hasDaily)
	_, hasWeekly := entries[1].Config["weekly"]
	assert.True(t, hasWeekly)
	_, hasMonthly := entries[2].Config["monthly"]
	assert.True(t, hasMonthly)
	_, hasYearly := entries[3].Config["yearly"]
	assert.True(t, hasYearly)
}

func entryPaths(entries []logrotate.Entry) []string {
	paths := make([]string, 0, len(entries))
	for _, e := range entries {
		paths = append(paths, e.Path)
	}
	return paths
}

// The paths of the SUSE syslog block, in the order logrotate -d lists them.
var suseSyslogPaths = []string{
	"/var/log/warn", "/var/log/messages", "/var/log/allmessages", "/var/log/localmessages",
	"/var/log/firewall", "/var/log/acpid", "/var/log/NetworkManager",
	"/var/log/mail", "/var/log/mail.info", "/var/log/mail.warn", "/var/log/mail.err",
	"/var/log/news/news.crit", "/var/log/news/news.err", "/var/log/news/news.notice",
}

func TestParseContent_SLESSyslogFromIssue(t *testing.T) {
	// Measured: SLES 15 SP7 stock /etc/logrotate.d/syslog, from the issue report.
	// The report elides the directives after "rotate 99"; they are left out here.
	content := `/var/log/warn /var/log/messages /var/log/allmessages /var/log/localmessages
/var/log/firewall /var/log/acpid /var/log/NetworkManager
/var/log/mail /var/log/mail.info /var/log/mail.warn /var/log/mail.err
/var/log/news/news.crit /var/log/news/news.err /var/log/news/news.notice
{
    compress
    dateext
    maxage 365
    rotate 99
}
`

	global, entries := logrotate.ParseContent("/etc/logrotate.d/syslog", content)

	assert.Empty(t, global, "no path line is a global directive")
	assert.Equal(t, suseSyslogPaths, entryPaths(entries))
	for _, e := range entries {
		assert.Equal(t, 1, e.LineNumber)
		assert.Equal(t, map[string]string{"compress": "", "dateext": "", "maxage": "365", "rotate": "99"}, e.Config)
	}
}

func TestParseContent_SUSEPackagedFiles(t *testing.T) {
	// Measured: registry.suse.com/bci/bci-base:15.6 with
	// rsyslog-8.2406.0-150600.12.8.1 and logrotate-3.18.1-150400.3.10.1,
	// 2026-12-04. logrotate -d /etc/logrotate.conf on that container rotates
	// the 14 paths in suseSyslogPaths from this file.
	syslog := `#
# Please note, that changing of log file permissions in this
# file is not sufficient if syslog-ng is used as log daemon.
#
# It is required to specify the permissions in the syslog-ng
# configuration file /etc/syslog-ng/syslog-ng.conf as well.
#

# the firewall,acpid,NetworkManager log files
# are used by syslog-ng and rsyslog only, the
# other by all syslog daemons.
# the mail log files are used by all syslog daemons
# the news log files are used by all syslog daemons
/var/log/warn /var/log/messages /var/log/allmessages /var/log/localmessages
/var/log/firewall /var/log/acpid /var/log/NetworkManager
/var/log/mail /var/log/mail.info /var/log/mail.warn /var/log/mail.err
/var/log/news/news.crit /var/log/news/news.err /var/log/news/news.notice
{
    compress
    dateext
    maxage 365
    rotate 99
    missingok
    notifempty
    size +4096k
    sharedscripts
    postrotate
        /usr/bin/systemctl reload syslog.service > /dev/null
    endscript
}
`
	global, entries := logrotate.ParseContent("/etc/logrotate.d/syslog", syslog)

	assert.Empty(t, global)
	assert.Equal(t, suseSyslogPaths, entryPaths(entries))
	for _, e := range entries {
		assert.Equal(t, 14, e.LineNumber, "line of /var/log/warn, the first path")
		assert.Equal(t, map[string]string{
			"compress": "", "dateext": "", "maxage": "365", "rotate": "99",
			"missingok": "", "notifempty": "", "size": "+4096k", "sharedscripts": "",
		}, e.Config)
	}

	// Measured: same container, /etc/logrotate.d/wtmp from the logrotate
	// package. logrotate -d reports "/var/log/wtmp /var/log/btmp 409600 bytes",
	// so it reads "size=+400k" as size +400k.
	wtmp := `/var/log/wtmp /var/log/btmp {
    compress
    dateext
    maxage 365
    rotate 99
    size=+400k
    notifempty
    missingok
    copytruncate
}
`
	_, entries = logrotate.ParseContent("/etc/logrotate.d/wtmp", wtmp)

	assert.Equal(t, []string{"/var/log/wtmp", "/var/log/btmp"}, entryPaths(entries))
	require.NotEmpty(t, entries)
	assert.Equal(t, "+400k", entries[0].Config["size"])
	assert.NotContains(t, entries[0].Config, "size=+400k")
}

func TestParseContent_DebianRsyslog(t *testing.T) {
	// Measured: debian:trixie with rsyslog 8.2504.0-1+deb13u2 and logrotate
	// 3.22.0-1+b2, /etc/logrotate.d/rsyslog, 2026-12-04. Tab-indented.
	content := "/var/log/syslog\n/var/log/mail.log\n/var/log/kern.log\n/var/log/auth.log\n/var/log/user.log\n/var/log/cron.log\n" +
		"{\n\trotate 4\n\tweekly\n\tmissingok\n\tnotifempty\n\tcompress\n\tdelaycompress\n\tsharedscripts\n" +
		"\tpostrotate\n\t\t/usr/lib/rsyslog/rsyslog-rotate\n\tendscript\n}\n"

	_, entries := logrotate.ParseContent("/etc/logrotate.d/rsyslog", content)

	assert.Equal(t, []string{
		"/var/log/syslog", "/var/log/mail.log", "/var/log/kern.log",
		"/var/log/auth.log", "/var/log/user.log", "/var/log/cron.log",
	}, entryPaths(entries))
	for _, e := range entries {
		assert.Equal(t, 1, e.LineNumber)
		assert.Equal(t, map[string]string{
			"rotate": "4", "weekly": "", "missingok": "", "notifempty": "",
			"compress": "", "delaycompress": "", "sharedscripts": "",
		}, e.Config)
	}
}

func TestParseContent_DirectivesBetweenBlocksAreNotPaths(t *testing.T) {
	// Synthetic: top-level directives between two blocks, the second with its
	// paths above a lone {; no target showed this.
	content := `/var/log/one.log {
    rotate 1
}
weekly
include /etc/logrotate.d
compress

/var/log/two.log
{
    rotate 2
}
`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, map[string]string{"weekly": "", "compress": ""}, global)
	assert.Equal(t, []string{"/var/log/one.log", "/var/log/two.log"}, entryPaths(entries))
	require.Len(t, entries, 2)
	assert.Equal(t, 8, entries[1].LineNumber)
	assert.Equal(t, map[string]string{"rotate": "2"}, entries[1].Config)
}

func TestParseContent_PathListLayouts(t *testing.T) {
	// Synthetic: comments between path lines, paths and { on the same line,
	// a directive after the {, quoted paths with spaces, text after }, a
	// dropped block and keyword=value; no target showed this. logrotate
	// 3.22.0 -d on this file rotates exactly a.log, b.log, "with space.log",
	// c/*.log, "q d.log" and after.log, reports "unexpected text after }"
	// and skips the block of bad.log.
	content := `weekly
/var/log/a.log
# a comment between path lines
  /var/log/b.log "/var/log/with space.log" { rotate 3
    compress
} trailing text
rotate 7
/var/log/c/*.log '/var/log/q d.log' {
    daily
}
/var/log/bad.log {
    /var/log/nested.log
    rotate 2
  }
}
/var/log/after.log {
    size=10k
}
`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, map[string]string{"weekly": "", "rotate": "7"}, global,
		"text after } is not a directive")
	assert.Equal(t, []string{
		"/var/log/a.log", "/var/log/b.log", "/var/log/with space.log",
		"/var/log/c/*.log", "/var/log/q d.log",
		"/var/log/after.log",
	}, entryPaths(entries))
	require.Len(t, entries, 6)

	for _, e := range entries[:3] {
		assert.Equal(t, 2, e.LineNumber)
		assert.Equal(t, map[string]string{"rotate": "3", "compress": ""}, e.Config)
	}
	for _, e := range entries[3:5] {
		assert.Equal(t, 8, e.LineNumber)
		assert.Equal(t, map[string]string{"daily": ""}, e.Config)
	}
	// An indented } does not end a dropped block; the one in column 1 does.
	assert.Equal(t, 16, entries[5].LineNumber)
	assert.Equal(t, map[string]string{"size": "10k"}, entries[5].Config)
}

func TestParseContent_QuotingAndEscapes(t *testing.T) {
	// Synthetic: popt quoting rules; no target showed this. logrotate 3.22.0
	// -d on this file considers exactly these four paths.
	content := `/var/log/a\ b.log "/var/log/x\"y.log" '/var/log/back\slash.log' "/var/log/#hash.log" {
    rotate 1
}
`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, []string{
		"/var/log/a b.log", `/var/log/x"y.log`, `/var/log/back\slash.log`, "/var/log/#hash.log",
	}, entryPaths(entries))
}

func TestParseContent_ErrorsOutsideBlockStopTheFile(t *testing.T) {
	// Synthetic: each file holds an error outside any block; no target showed
	// these. logrotate stops reading the file and keeps the blocks before it
	// (checked with logrotate 3.22.0 -d for the stray } and the trailing
	// backslash).
	cases := map[string]string{
		"stray }": `/var/log/first.log {
    rotate 1
}
}
/var/log/never.log {
    rotate 1
}
`,
		"relative path": `/var/log/first.log {
    rotate 1
}
var/log/never.log {
    rotate 1
}
`,
		"no { after paths": `/var/log/first.log {
    rotate 1
}
/var/log/never.log
`,
		"} before {": `/var/log/first.log {
    rotate 1
}
/var/log/never.log }
{
    rotate 1
}
`,
		"trailing backslash": `/var/log/first.log {
    rotate 1
}
/var/log/never.log \
{
    rotate 1
}
`,
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)
			assert.Equal(t, []string{"/var/log/first.log"}, entryPaths(entries))
		})
	}
}

func TestParseContent_ErrorsInsideBlockDropTheBlock(t *testing.T) {
	// Synthetic: a keyword running into a digit and a script without
	// endscript; no target showed this. logrotate 3.22.0 -d reports both
	// errors and considers only kept.log.
	content := `/var/log/dropped.log {
    rotate5
}
/var/log/kept.log {
    rotate 5
}
/var/log/noendscript.log {
    postrotate
        true
`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, []string{"/var/log/kept.log"}, entryPaths(entries))
}

func TestParseContent_UnclosedBlockIsKept(t *testing.T) {
	// Synthetic: the file ends inside a block; no target showed this.
	// logrotate 3.22.0 -d still considers open.log.
	content := `/var/log/open.log {
    rotate 2`

	_, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, []string{"/var/log/open.log"}, entryPaths(entries))
	require.Len(t, entries, 1)
	assert.Equal(t, map[string]string{"rotate": "2"}, entries[0].Config)
}

// A path line above a lone brace is not a global directive.
func TestParseContent_LoneBraceDoesNotLeakPathIntoGlobalConfig(t *testing.T) {
	// Synthetic: lone-brace and same-line blocks after globals; no target showed this.
	content := `weekly
rotate 4

/var/log/lonebrace.log
{
    daily
    rotate 9
    compress
}

/var/log/sameline.log {
    monthly
}
`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, map[string]string{"weekly": "", "rotate": "4"}, global,
		"only the real global directives belong in globalConfig")
	assert.Equal(t, []string{"/var/log/lonebrace.log", "/var/log/sameline.log"}, entryPaths(entries))
	require.Len(t, entries, 2)
	assert.Equal(t, "9", entries[0].Config["rotate"], "the block still parses")
}

func TestParseContent_LoneBraceMultiplePaths(t *testing.T) {
	// Synthetic: several paths on the line before a lone brace; no target showed this.
	content := `su root adm

/var/log/a.log /var/log/b.log
{
    rotate 3
}
`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, map[string]string{"su": "root adm"}, global)
	assert.Equal(t, []string{"/var/log/a.log", "/var/log/b.log"}, entryPaths(entries))
}

func TestParseContent_LoneBraceWithInterveningComment(t *testing.T) {
	// Synthetic: a comment and a blank line between the paths and the brace;
	// no target showed this.
	content := `compress

/var/log/commented.log
# rotate this one aggressively

{
    rotate 1
}
`

	global, entries := logrotate.ParseContent("/etc/logrotate.conf", content)

	assert.Equal(t, map[string]string{"compress": ""}, global)
	assert.Equal(t, []string{"/var/log/commented.log"}, entryPaths(entries))
	require.Len(t, entries, 1)
	assert.Equal(t, 3, entries[0].LineNumber)
}

// Measured: logrotate 3.22.0 on Ubuntu 26.04.1 arm64, 2026-12-23. `logrotate -d`
// accepts each of these. The third reports "after 1 days ... (7 rotations)",
// so both directives of the first line apply.
func TestParseContent_FlagsShareALine(t *testing.T) {
	_, entries := logrotate.ParseContent("/etc/logrotate.d/q", `/var/log/a.log { nocompress }
/var/log/b.log { missingok compress daily # c }
}
/var/log/c.log { daily rotate 7
 missingok }
/var/log/d.log {
  rotate 3
}
`)
	got := map[string]map[string]string{}
	for _, e := range entries {
		got[e.Path] = e.Config
	}
	assert.Equal(t, map[string]map[string]string{
		"/var/log/a.log": {"nocompress": ""},
		"/var/log/b.log": {"missingok": "", "compress": "", "daily": ""},
		"/var/log/c.log": {"daily": "", "rotate": "7", "missingok": ""},
		"/var/log/d.log": {"rotate": "3"},
	}, got)

	global, _ := logrotate.ParseContent("/etc/logrotate.conf", "compress daily\nrotate 4\n")
	assert.Equal(t, map[string]string{"compress": "", "daily": "", "rotate": "4"}, global)
}
