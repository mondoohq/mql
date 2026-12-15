// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package planner_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	. "go.mondoo.com/mql/exec/planner"
	"go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

func TestRoots(t *testing.T) {
	rt := testutils.LinuxMock()
	roots := func(query string) []string {
		program, err := vm.Compile(compileBundle(t, rt, query).CodeV2, rt.Schema())
		require.NoError(t, err, query)
		return Roots(program)
	}

	assert.Equal(t, []string{"sshd.config"}, roots(`sshd.config.params["Port"] == "22"`))
	assert.Equal(t, []string{"user uid=0"}, roots(`user(uid: 0).name == "root"`))
	assert.Equal(t, []string{"user uid=0"}, roots(`user(uid: 0).name == "root" && user(uid: 0).uid == 0`),
		"a resource named twice is one root")
	assert.Equal(t, []string{"sshd.config", "users"}, roots(`users.any(name == "root") || sshd.config.params["Port"] == "22"`),
		"what only runs under a condition is a root too")
	assert.Equal(t, []string{"file", "users"}, roots(`users.all(file(home).exists)`),
		"an argument that is only known at run time leaves the name")
}

func TestPartition(t *testing.T) {
	rt := testutils.LinuxMock()
	queries := []string{
		`sshd.config.params["Port"] == "22"`,           // 0
		`user(uid: 0).name == "root"`,                  // 1
		`sshd.config.params["X"] == null`,              // 2: with 0
		`users.any(name == "root")`,                    // 3
		`users.length > 0 && user(uid: 0).uid == 0`,    // 4: ties 1 and 3
		`file("/etc/passwd").exists`,                   // 5
		`asset.platform == "x" && file("/etc").exists`, // 6
		`asset.platform == "y"`,                        // 7
	}
	programs := make([]*vm.Program, len(queries))
	for i, query := range queries {
		program, err := vm.Compile(compileBundle(t, rt, query).CodeV2, rt.Schema())
		require.NoError(t, err, query)
		programs[i] = program
	}
	group := func(groups [][]int) map[int]int {
		of := map[int]int{}
		for g, members := range groups {
			for _, i := range members {
				of[i] = g
			}
		}
		require.Len(t, of, len(queries), "every program is in one group")
		return of
	}
	asset := func(root string) bool { return root == "asset" }

	of := group(Partition(programs, 3, asset))
	assert.Equal(t, of[0], of[2], "both read sshd.config")
	assert.Equal(t, of[1], of[4], "both read user 0")
	assert.Equal(t, of[3], of[4], "both read users")
	assert.NotEqual(t, of[0], of[1], "nothing ties them, and there is room")

	tied := group(Partition(programs, 3, nil))
	assert.Equal(t, tied[6], tied[7], "without the exception the asset ties them")

	one := Partition(programs, 1, asset)
	require.Len(t, one, 1)
	assert.Equal(t, []int{0, 1, 2, 3, 4, 5, 6, 7}, one[0], "in the order they were given")

	many := Partition(programs, 16, asset)
	assert.Len(t, many, 16, "more connections than sets leaves groups empty")
}

func TestSpread(t *testing.T) {
	rt := testutils.LinuxMock()
	queries := []string{
		`sshd.config.params["Port"] == "22"`,                       // 0
		`user(uid: 0).name == "root"`,                              // 1
		`asset.platform == "x" && sshd.config.params["X"] == null`, // 2: with 0
		`asset.platform == "x" && user(uid: 0).uid == 0`,           // 3: with 1
		`asset.platform == "y"`,                                    // 4
	}
	codes := make([]*llx.CodeV2, len(queries)+1)
	for i, query := range queries {
		codes[i] = compileBundle(t, rt, query).CodeV2
	}
	// The last one is code the vm does not take.

	on := Spread(codes, rt.Schema(), 2)
	require.Len(t, on, len(codes))
	for _, group := range on {
		assert.Contains(t, []int{0, 1}, group)
	}
	assert.Equal(t, on[0], on[2], "both read sshd.config")
	assert.Equal(t, on[1], on[3], "both read user 0")
	assert.NotEqual(t, on[0], on[1], "only the asset ties them, and it is of the core provider")

	assert.Equal(t, []int{0, 0, 0, 0, 0, 0}, Spread(codes, rt.Schema(), 1))
	assert.Equal(t, []int{0, 0, 0, 0, 0, 0}, Spread(codes, rt.Schema(), 0), "fewer than one connection is one")
}
