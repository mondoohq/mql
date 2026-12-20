// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package planner

import (
	"fmt"
	"sort"
	"strings"

	"go.mondoo.com/mql/exec/vm"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

// This file is what a program can say about its reads before it runs.
//
// A provider answers one read at a time: the fields of its resources are
// computed without a lock, so two reads on one connection at the same time
// are not safe. Two connections to the same system are independent of each
// other, as two assets are. Queries can therefore run at the same time if
// they run on different connections, and what makes that worth doing is
// putting queries that read the same resource on the same connection, where
// the second finds what the first read. Which resources a query reads is in
// its program.

// Roots are the resources a program creates by name: `sshd.config`,
// `file path="/etc/passwd"`. Everything a program reads from a system it
// reads from one of these, or from what one of them leads to. A resource
// created with an argument that is only known when the program runs is
// listed by its name alone.
//
// The list is sorted and has every root once. It covers the whole program,
// including what only runs under a condition or inside a loop.
func Roots(p *vm.Program) []string {
	seen := map[string]bool{}
	for i := range p.Creates {
		seen[rootOf(&p.Creates[i])] = true
	}
	roots := make([]string, 0, len(seen))
	for root := range seen {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	return roots
}

func rootOf(spec *vm.CreateSpec) string {
	var b strings.Builder
	b.WriteString(spec.Resource)
	for i := range spec.Args {
		arg := &spec.Args[i]
		if arg.Const == nil {
			return spec.Resource
		}
		fmt.Fprintf(&b, " %s=%v", arg.Name, arg.Const.RawData().Value)
	}
	return b.String()
}

// Partition splits programs into at most n groups, for n connections to one
// system. Programs that share a root are in the same group, so no resource a
// program names is read on two connections. The groups are as even in size
// as that allows; a group may be empty.
//
// A root for which shared reports true does not tie programs together. That
// is for resources nearly every query reads and that cost nothing to read
// again, like the asset itself.
//
// The result holds, for each group, the indexes of its programs in the order
// they were given.
func Partition(programs []*vm.Program, n int, shared func(root string) bool) [][]int {
	if n < 1 {
		n = 1
	}
	// Programs that share a root, directly or through others, form a set.
	parent := make([]int, len(programs))
	for i := range parent {
		parent[i] = i
	}
	find := func(i int) int {
		for parent[i] != i {
			parent[i] = parent[parent[i]]
			i = parent[i]
		}
		return i
	}
	first := map[string]int{}
	for i, program := range programs {
		if program == nil {
			continue
		}
		for _, root := range Roots(program) {
			if shared != nil && shared(root) {
				continue
			}
			if j, ok := first[root]; ok {
				parent[find(i)] = find(j)
			} else {
				first[root] = i
			}
		}
	}
	sets := map[int][]int{}
	for i := range programs {
		sets[find(i)] = append(sets[find(i)], i)
	}
	ordered := make([][]int, 0, len(sets))
	for _, set := range sets {
		ordered = append(ordered, set)
	}
	// The largest set first, each into the group that is smallest so far.
	sort.Slice(ordered, func(a, b int) bool {
		if len(ordered[a]) != len(ordered[b]) {
			return len(ordered[a]) > len(ordered[b])
		}
		return ordered[a][0] < ordered[b][0]
	})
	groups := make([][]int, n)
	for _, set := range ordered {
		smallest := 0
		for g := range groups {
			if len(groups[g]) < len(groups[smallest]) {
				smallest = g
			}
		}
		groups[smallest] = append(groups[smallest], set...)
	}
	for g := range groups {
		sort.Ints(groups[g])
	}
	return groups
}

// Spread says, for each piece of compiled code, which of n connections to
// one system to run it on: the index of its group in a Partition of their
// programs. Resources of the core provider, which every query reads and
// which cost nothing to read again, do not tie queries together. Code the vm
// does not take is spread like the rest, as if it read nothing.
func Spread(codes []*llx.CodeV2, schema resources.ResourcesSchema, n int) []int {
	programs := make([]*vm.Program, len(codes))
	for i, code := range codes {
		// What the vm does not take stays nil.
		if program, err := vm.Compile(code, schema); err == nil {
			programs[i] = program
		}
	}
	core := func(root string) bool {
		name, _, _ := strings.Cut(root, " ")
		info := schema.Lookup(name)
		return info != nil && strings.HasSuffix(info.Provider, "/core")
	}
	on := make([]int, len(codes))
	for group, members := range Partition(programs, n, core) {
		for _, i := range members {
			on[i] = group
		}
	}
	return on
}
