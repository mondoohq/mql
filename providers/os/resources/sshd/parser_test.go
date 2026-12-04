// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshd

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParser(t *testing.T) {
	t.Run("commented out line", func(t *testing.T) {
		text := []rune(" # This line is commented out")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{}, line)
	})

	t.Run("key arg", func(t *testing.T) {
		text := []rune(" \tkey arg \t\n")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "arg"}, line)
	})

	t.Run("key arg with equal sign", func(t *testing.T) {
		text := []rune(" \tkey=arg \t\n")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "arg"}, line)
	})

	t.Run("key quoted arg with equal sign", func(t *testing.T) {
		// Need to unescape string
		t.Skip()

		text := []rune(" \tkey=\" \\\"this is an arg \"\t arg1\n")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "\" this is an arg \" arg1"}, line)
	})

	t.Run("fancy quoting requiring escapes", func(t *testing.T) {
		text := []rune(" \tkey=\" \\\"this is an arg \"\t\n")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "\" \\\"this is an arg \""}, line)
	})

	t.Run("key arg with equal sign with varying spaces", func(t *testing.T) {
		text := []rune(" \tkey \t=\t  arg \t\n")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "arg"}, line)
	})

	t.Run("multiple args with varying spaces", func(t *testing.T) {
		text := []rune(" \tkey arg0\targ1   arg2 ")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "arg0 arg1 arg2"}, line)
	})

	t.Run("key with equal and multiple args with varying spaces", func(t *testing.T) {
		text := []rune(" \tkey= arg0\targ1   arg2 ")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "arg0 arg1 arg2"}, line)
	})

	t.Run("inline comment", func(t *testing.T) {
		text := []rune("key arg1 # arg2 ")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "arg1"}, line)
	})

	t.Run("arg with unit minute", func(t *testing.T) {
		text := []rune("LoginGraceTime=1m")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "LoginGraceTime", args: "60"}, line)
	})

	t.Run("arg with unit second", func(t *testing.T) {
		text := []rune("LoginGraceTime=42s")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "LoginGraceTime", args: "42"}, line)
	})

	t.Run("arg with unit hour", func(t *testing.T) {
		text := []rune("LoginGraceTime=2h")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "LoginGraceTime", args: "7200"}, line)
	})

	t.Run("arg with complex duration", func(t *testing.T) {
		text := []rune("LoginGraceTime=2h10m42s")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "LoginGraceTime", args: "7842"}, line)
	})

	t.Run("arg with complex duration, but non-matching key", func(t *testing.T) {
		text := []rune("key=2h10m42s")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "key", args: "2h10m42s"}, line)
	})

	// sshd_config keywords are case-insensitive, so the time-value conversion
	// must apply regardless of how the keyword is cased in the file.
	t.Run("time value converted for lowercase keyword", func(t *testing.T) {
		text := []rune("logingracetime 1m")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "logingracetime", args: "60"}, line)
	})

	t.Run("time value converted for uppercase keyword", func(t *testing.T) {
		text := []rune("CLIENTALIVEINTERVAL 5m")
		line, err := ParseLine(text)
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "CLIENTALIVEINTERVAL", args: "300"}, line)
	})
	// Measured: ubuntu:26.10 (OpenSSH_10.5p1) and ubuntu:22.04 (OpenSSH_8.9p1),
	// 2026-12-04: `sshd -T -o ClientAliveInterval=5M` prints 300.
	t.Run("time value with uppercase unit", func(t *testing.T) {
		line, err := ParseLine([]rune("ClientAliveInterval 5M"))
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "ClientAliveInterval", args: "300"}, line)
	})

	// Synthetic: a value sshd rejects stays as written; no target showed this.
	t.Run("invalid time value kept as written", func(t *testing.T) {
		line, err := ParseLine([]rune("LoginGraceTime 1.5h"))
		require.NoError(t, err)
		require.Equal(t, SshdLine{key: "LoginGraceTime", args: "1.5h"}, line)
	})
}

func TestConvtime(t *testing.T) {
	// Measured: `sshd -T -o ClientAliveInterval=<value>` on ubuntu:26.10
	// (OpenSSH_10.5p1), ubuntu:24.04 (OpenSSH_9.6p1), debian:bookworm
	// (OpenSSH_9.2p1) and ubuntu:22.04 (OpenSSH_8.9p1), 2026-12-04. All four
	// printed these seconds.
	valid := map[string]int{
		"90":         90,
		"0":          0,
		"07":         7,
		"5s":         5,
		"5M":         300,
		"1d":         86400,
		"1w":         604800,
		"1m30s":      90,
		"1m30":       90,
		"1h30":       3630,
		"1d30":       86430,
		"1w30":       604830,
		"1m30m":      1860,
		"30m1":       1801,
		"1H2m3S":     3723,
		"1w1w":       1209600,
		"2147483647": 2147483647,
	}
	// Measured: OpenSSH_10.5p1 on ubuntu:26.10 only, 2026-12-04; OpenSSH 9
	// rejects fractions.
	valid["1.5"] = 1
	valid["1.5s"] = 1
	valid["2s3m"] = 182
	// Measured: OpenSSH_9.2p1 on debian:bookworm and 9.6p1 on ubuntu:24.04,
	// 2026-12-04; OpenSSH 10.5 rejects a second seconds term.
	valid["1s30"] = 31
	for in, want := range valid {
		got, ok := convtime(in)
		assert.True(t, ok, in)
		assert.Equal(t, want, got, in)
	}

	// Measured: all four sshd versions above printed "invalid time value", or
	// refused the empty value, 2026-12-04.
	for _, in := range []string{"", "10x", "m", "-5", "2147483648", "1ms", "1500ms", "1.5m", "1.", ".", "1.2.3"} {
		_, ok := convtime(in)
		assert.False(t, ok, in)
	}
	// Synthetic: a space inside the value; no target showed this (sshd reads
	// it as two arguments).
	_, ok := convtime("1 m")
	assert.False(t, ok)
}
