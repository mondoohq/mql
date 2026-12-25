// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package crontab

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// Measured: Ubuntu 26.10, cron 3.0pl1-209ubuntu1, 2026-12-05. Each schedule
// was written to its own /etc/cron.d file as
// `<schedule> /usr/bin/touch /var/tmp/g04cron/vN`; the rejected ones logged
// "Error: bad <field>; while reading /etc/cron.d/..." and "Syntax error, this
// crontab file will be ignored", the accepted ones logged nothing.
func TestDebianCronLoads_SystemSchedules(t *testing.T) {
	rejected := []string{
		"-*/10 * * * * root", // cronie's no-syslog prefix: bad minute
		"1/20 * * * * root",  // step after a single value
		"5-64/30 * * * * root",
		"*/0 * * * * root",
		"60 * * * * root",
		"* 24 * * * root",
		"* * 0 * * root",
		"* * 32 * * root",
		"* * * 13 * root",
		"* * * * 8 root",
		"* * * * monday root",
		"*/5abc * * * * root",
		"@foo root",
		"@Daily root", // keywords are case-sensitive
		"1, * * * * root",
		"* * * * root", // four fields: "root" is a bad day-of-week
		"jan * * * * root",
		"-5 * * * * root",
		"5-* * * * * root",
		"0x5 * * * * root",
		"* * * * mon/2 root",
		"99999999999 * * * * root",
	}
	for _, schedule := range rejected {
		content := schedule + " /usr/bin/touch /var/tmp/g04cron/v\n"
		assert.False(t, DebianCronLoads(content, true), schedule)
	}

	accepted := []string{
		"* * * * 7 root",
		"* * * jan-DEC * root",
		"* * * * Mon-fri root",
		"5-3 * * * * root", // never runs, but no error
		"5; * * * * root",  // the rest of the element is skipped
		"** * * * * root",
		"@hourly root",
		"*/5/2 * * * * root",
		"*/60 * * * * root", // only a warning about the step
		"* * * 1-jun * root",
		"* * * * */2 root",
		"* * * * sun,7 root",
		"00 01 * * * root",
		"*-5 * * * * root",
		"1-5/2,10,20-30/3 * * * * root",
		"*,5 * * * * root",
		"  \t* * * * * root",
		"@annually\troot",
		"*/99999999999 * * * * root", // the step wraps to 1215752191
	}
	for _, schedule := range accepted {
		content := schedule + " /usr/bin/touch /var/tmp/g04cron/v\n"
		assert.True(t, DebianCronLoads(content, true), schedule)
	}
}

// Measured: the same host, with a second line after the one under test.
func TestDebianCronLoads_Lines(t *testing.T) {
	job := "* * * * * root /usr/bin/touch /var/tmp/g04cron/v\n"
	// variable assignments, with spaces around '=' and a quoted name
	assert.True(t, DebianCronLoads("FOO = bar\n"+job, true))
	assert.True(t, DebianCronLoads("\"Q R\" = 1\n"+job, true))
	// a user name followed by a blank and no command is an empty command
	assert.True(t, DebianCronLoads("* * * * * root \n"+job, true))

	// a quoted value followed by more text is not an assignment
	assert.False(t, DebianCronLoads("A=\"x\" y\n"+job, true))
	assert.False(t, DebianCronLoads("X\n"+job, true))
	// no blank after the user name: bad username
	assert.False(t, DebianCronLoads("* * * * * root\n"+job, true))
	// CRLF: the blank "\r" line is a bad minute
	assert.False(t, DebianCronLoads("* * * * * root /usr/bin/touch /var/tmp/g04cron/v\r\n\r\n", true))
}

// Measured: /etc/cron.d/g04 on Ubuntu 26.10, 2026-12-05. cron logged "Error:
// bad minute; while reading /etc/cron.d/g04" and the marker job on the last
// line never ran. Without the "-*/10" line the file loads.
func TestDebianCronLoads_G04Fixture(t *testing.T) {
	const g04 = `# g04 cron.d
SHELL=/bin/bash
MAILTO=root
*/5 * * * * root /usr/bin/true g04-a
0 3 1-15 1,6 mon-fri nobody /usr/bin/echo "g04 b" > /dev/null 2>&1
@reboot root /usr/bin/true g04-reboot
@daily root /usr/bin/true g04-daily
-*/10 * * * * root /usr/bin/true g04-nolog
* * * * * root /usr/bin/touch /var/tmp/g04cron/g04
`
	assert.False(t, DebianCronLoads(g04, true))
	assert.True(t, DebianCronLoads(strings.Replace(g04, "-*/10 * * * * root /usr/bin/true g04-nolog\n", "", 1), true))
}

// Synthetic: rules read from entry.c and env.c; no target showed these.
func TestDebianCronLoads_FromSource(t *testing.T) {
	// a user crontab has no user field, and a command starting with '*'
	// means a sixth time field
	assert.False(t, DebianCronLoads("* * * * * * /bin/true\n", false))
	assert.True(t, DebianCronLoads("*/5 * * * * /usr/bin/backup.sh\n", false))
	// an entry without a command in a user crontab is an empty command
	assert.True(t, DebianCronLoads("* * * * *\n", false))
	// a command of MAX_COMMAND-1 bytes is taken as truncated
	assert.False(t, DebianCronLoads("* * * * * root "+strings.Repeat("x", 999)+"\n", true))
	assert.True(t, DebianCronLoads("* * * * * root "+strings.Repeat("x", 998)+"\n", true))
	// comments, blank lines, and an empty file
	assert.True(t, DebianCronLoads("", true))
	assert.True(t, DebianCronLoads("\n  # comment\n\t\n", true))
	// a single-quoted value, and a quoted name containing '='
	assert.True(t, DebianCronLoads("MAILTO='root'\n", true))
	assert.False(t, DebianCronLoads("\"A=B\"=1\n", true))
	// every line counts, not just the first
	assert.False(t, DebianCronLoads("* * * * * root /bin/true\n61 * * * * root /bin/true\n", true))
}

// Measured: Ubuntu 26.04.1 arm64, cron 3.0pl1-200ubuntu1, 2026-12-23. Each
// schedule was the first line of its own /etc/cron.d file, followed by
// `* * * * * root logger CTnn`. The marker of an accepted file was logged every
// minute, the rejected files never ran it. `-*/10`, `1/20`, `-5`, `5-*` and
// `mon/2` are rejected on amd64 (TestDebianCronLoads_SystemSchedules).
func TestDebianCronLoadsUnsignedChar(t *testing.T) {
	const marker = " logger CT\n* * * * * root logger CT00\n"
	for _, schedule := range []string{
		"-*/10 * * * * root",
		"1/20 * * * * root",
		"-5 * * * * root",
		"5-* * * * * root",
		"* * * * mon/2 root",
		"* * * * -1 root",
		"-15 4 * * * root",
	} {
		assert.True(t, DebianCronLoadsUnsignedChar(schedule+marker, true), schedule)
		assert.False(t, DebianCronLoads(schedule+marker, true), schedule)
	}
	for _, schedule := range []string{
		"5-64/30 * * * * root",
		"*/0 * * * * root",
		"60 * * * * root",
		"* 24 * * * root",
		"* * 0 * * root",
		"* * 32 * * root",
		"* * * 13 * root",
		"* * * * 8 root",
		"* * * * monday root",
		"*/5abc * * * * root",
		"@foo root",
		"@Daily root",
		"1, * * * * root",
		"* * * * root",
		"jan * * * * root",
		"0x5 * * * * root",
		"99999999999 * * * * root",
		"5- * * * * root",
	} {
		assert.False(t, DebianCronLoadsUnsignedChar(schedule+marker, true), schedule)
	}

	// Synthetic: valid lines read the same on both, whatever the spacing; no
	// target showed these.
	for _, line := range []string{
		"*/5  1-3,7\t* jan mon-fri\troot  /bin/true\n",
		"@daily root /bin/true\n",
		"A = b\n5; * * * * root /bin/true\n",
	} {
		assert.True(t, DebianCronLoadsUnsignedChar(line, true), line)
	}
}

// Measured: the arm64 name is what `uname -m` prints on Ubuntu 26.04.1 arm64.
// Synthetic: the other names, from the architectures' Linux ABIs; no target
// showed these.
func TestUnsignedChar(t *testing.T) {
	for _, arch := range []string{"aarch64", "arm64", "armv7l", "ppc64le", "s390x", "riscv64"} {
		assert.True(t, UnsignedChar(arch), arch)
	}
	for _, arch := range []string{"x86_64", "amd64", "i386", ""} {
		assert.False(t, UnsignedChar(arch), arch)
	}
}
