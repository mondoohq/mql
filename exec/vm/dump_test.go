// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build debugtest

package vm_test

import (
	"fmt"
	. "go.mondoo.com/mql/exec/vm"
	"os"
	"strings"
	"testing"

	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/mqlc"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers-sdk/v1/testutils"
	"go.mondoo.com/mql/types"
)

func refStr(r uint64) string { return fmt.Sprintf("%d:%d", r>>32, uint32(r)) }

func primStr(p *llx.Primitive) string {
	if p == nil {
		return "<nil>"
	}
	t := types.Type(p.Type)
	if t == types.Ref {
		r, _ := p.RefV2()
		return "ref(" + refStr(r) + ")"
	}
	if t.IsFunction() {
		r, _ := p.RefV2()
		return "block(" + refStr(r) + ")"
	}
	if len(p.Array) != 0 {
		parts := make([]string, len(p.Array))
		for i := range p.Array {
			parts[i] = primStr(p.Array[i])
		}
		return t.Label() + "[" + strings.Join(parts, ", ") + "]"
	}
	return fmt.Sprintf("%s(%v)", t.Label(), p.RawData().Value)
}

func dumpCode(code *llx.CodeV2) string {
	var sb strings.Builder
	for bi, b := range code.Blocks {
		fmt.Fprintf(&sb, "block %d: params=%d single=%v entry=%v data=%v\n", bi+1, b.Parameters, b.SingleValue, refs(b.Entrypoints), refs(b.Datapoints))
		for ci, c := range b.Chunks {
			ref := refStr(uint64(bi+1)<<32 | uint64(ci+1))
			if c.Call == llx.Chunk_PRIMITIVE {
				fmt.Fprintf(&sb, "  %-5s prim %s\n", ref, primStr(c.Primitive))
				continue
			}
			f := c.Function
			if f == nil {
				fmt.Fprintf(&sb, "  %-5s call %q\n", ref, c.Id)
				continue
			}
			args := make([]string, len(f.Args))
			for i := range f.Args {
				args[i] = primStr(f.Args[i])
			}
			bind := "-"
			if f.Binding != 0 {
				bind = refStr(f.Binding)
			}
			fmt.Fprintf(&sb, "  %-5s call %-14q bind=%-5s -> %-22s args=[%s]\n", ref, c.Id, bind, types.Type(f.Type).Label(), strings.Join(args, ", "))
		}
	}
	return sb.String()
}

func refs(rs []uint64) []string {
	out := make([]string, len(rs))
	for i := range rs {
		out[i] = refStr(rs[i])
	}
	return out
}

func TestDumpCode(t *testing.T) {
	if os.Getenv("MQL_DUMP") == "" {
		t.Fatal("set MQL_DUMP to a query to see its compiled code")
	}
	// MQL_DUMP_SCHEMAS=all compiles against every provider in the repository
	// instead of the recorded Linux system.
	conf := mqlc.NewConfigFrom(testutils.LinuxMock(), mql.DefaultFeatures)
	var schema resources.ResourcesSchema = testutils.LinuxMock().Schema()
	if os.Getenv("MQL_DUMP_SCHEMAS") == "all" {
		all := surveySchema(t, nil)
		conf, schema = mqlc.NewConfig(all, mql.DefaultFeatures), all
	}
	for _, q := range strings.Split(os.Getenv("MQL_DUMP"), ";;") {
		bundle, err := mqlc.Compile(q, nil, conf)
		if err != nil {
			t.Fatalf("%s: %v", q, err)
		}
		fmt.Printf("=== %s\n%s", q, dumpCode(bundle.CodeV2))
		if program, err := Compile(bundle.CodeV2, schema); err != nil {
			fmt.Printf("vm: %v\n", err)
		} else {
			fmt.Print(program)
		}
	}
}
