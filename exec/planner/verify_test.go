// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package planner_test

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	. "go.mondoo.com/mql/exec/planner"
	"go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
)

func TestVerify(t *testing.T) {
	rt := testutils.LinuxMock()
	program := func(query string) *vm.Program {
		p, err := vm.Compile(compileBundle(t, rt, query).CodeV2, rt.Schema())
		require.NoError(t, err, query)
		return p
	}
	rules := func(query string) []string {
		var out []string
		for _, f := range Verify(program(query)) {
			out = append(out, f.Rule)
		}
		return out
	}

	for _, query := range []string{
		`user(uid: 0).name == "root"`,
		`user(uid: 0).name == "root" && user(uid: 0).uid == 0`,
		`users.where(uid == 0).length == 1`,
		`users.all(name != "")`,
		`sshd.config.params["Port"] == 22`,
		`users.where(uid == 0) { name == "root" }`,
	} {
		assert.Empty(t, rules(query), query)
	}

	assert.Equal(t, []string{RuleSameOnBothSides}, rules(`user(uid: 0).name == user(uid: 0).name`))
	assert.Equal(t, []string{RuleSameOnBothSides}, rules(`sshd.config.params["a"] != sshd.config.params["a"]`))
	assert.Equal(t, []string{RuleTwoConstants}, rules(`1 == 1`))
	assert.Equal(t, []string{RuleTwoConstants}, rules(`users.length > 0 && "a" == "b"`))
	const dict = `parse.json('/dummy.json').params`
	assert.Equal(t, []string{RuleTruthiness}, rules(dict+`["a"] && `+dict+`["b"]`))
	assert.Equal(t, []string{RuleTruthiness}, rules(`sshd.config.params["a"] || users.length > 0`))
	assert.Equal(t, []string{RuleSameOnBothSides}, rules(dict+`["a"] == `+dict+`["a"]`))
	assert.Empty(t, rules(dict+`["a"] == `+dict+`["b"]`), "another key is another value")
	assert.Equal(t, []string{RuleOrderAgainstDict}, rules(`5 > `+dict+`["a"]`))
	assert.Empty(t, rules(dict+`["a"] > 5`), "a dict on the left was never backwards")
	assert.Equal(t, []string{RuleNothingToJudge}, rules(`user(uid: 0).name`))
	assert.Equal(t, []string{RuleNothingToJudge}, rules(`sshd.config.params["a"]`))

	detail := Verify(program(dict + `["a"] && ` + dict + `["b"]`))[0].Detail
	assert.Equal(t, "dict && dict", detail)
}

func TestUnconditional(t *testing.T) {
	rt := testutils.LinuxMock()
	reads := func(query string) []string {
		p, err := vm.Compile(compileBundle(t, rt, query).CodeV2, rt.Schema())
		require.NoError(t, err, query)
		return Unconditional(p)
	}

	assert.Equal(t, []string{"package"}, reads(`package("openssh-server").installed`))
	assert.Equal(t, []string{"asset"}, reads(`asset.family.contains("linux") && package("openssh-server").installed`),
		"the package is only looked at on an asset of the family")
	assert.Equal(t, []string{"asset", "package"}, reads("asset.family.contains(\"linux\")\npackage(\"openssh-server\").installed"),
		"a second statement runs whatever the first says")
	assert.Equal(t, []string{"asset", "users"}, reads(`asset.platform == "x" || asset.platform == "y"`+"\n"+`users.length > 0`),
		"an || in one statement does not hide the next")
	assert.Equal(t, []string{"users"}, reads(`users.all(file(home).exists)`), "what a loop reads depends on the list")
}
