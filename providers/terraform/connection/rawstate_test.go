// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"maps"
	"path/filepath"
	"reflect"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// The fixtures in testdata/rawstate come from real runs, 2026-12-29:
//
//   - config/ is the configuration. terraform/ and opentofu/ hold what
//     Terraform v1.17.3 and OpenTofu v1.13.14 wrote for it: apply1 after
//     `apply`, apply2 after a second `apply -var generation=2` (its
//     provisioner fails, leaving terraform_data.replaced tainted with a
//     deposed object) followed by `taint 'null_resource.counted[1]'`. Each
//     `.tfstate` is the raw state file copied after the step, each
//     `.show.json` the `show -json` output taken right after it.
//   - aws/ is `terraform apply` of aws/main.tf with Terraform v1.17.3 and the
//     hashicorp/aws provider v6.75.0 against a local AWS emulator (moto),
//     which answers for account 123456789012.

func openStateFile(t *testing.T, path string) *State {
	t.Helper()
	conn, err := NewStateConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{Type: "state", Options: map[string]string{"path": path}}},
	})
	require.NoError(t, err)
	state, err := conn.State()
	require.NoError(t, err)
	require.NotNil(t, state)
	return state
}

// allStateResources lists the resources of every module, the way
// terraform.state.resources walks them.
func allStateResources(s *State) []*Resource {
	if s.Values == nil || s.Values.RootModule == nil {
		return nil
	}
	res := append([]*Resource{}, s.Values.RootModule.Resources...)
	s.Values.RootModule.WalkChildModules(func(m *Module) { res = append(res, m.Resources...) })
	return res
}

// resourceShape is a state resource without its values, which are compared
// apart so that a difference names the address and never prints a value. The
// identity is part of the shape: it names the object and holds no secret.
type resourceShape struct {
	Address, Mode, Type, Name, ProviderName string
	SchemaVersion                           uint64
	DependsOn                               []string
	Tainted                                 bool
	DeposedKey                              string
	Identity                                map[string]any
	IdentitySchemaVersion                   *uint64
}

func shapeOf(r *Resource) resourceShape {
	return resourceShape{
		Address: r.Address, Mode: r.Mode, Type: r.Type, Name: r.Name, ProviderName: r.ProviderName,
		SchemaVersion: r.SchemaVersion, DependsOn: r.DependsOn, Tainted: r.Tainted, DeposedKey: r.DeposedKey,
		Identity: r.IdentityValues, IdentitySchemaVersion: r.IdentitySchemaVersion,
	}
}

type moduleShape struct {
	Address   string
	Resources []resourceShape
	Children  []string
}

func modulesOf(s *State) []moduleShape {
	var res []moduleShape
	add := func(m *Module) {
		ms := moduleShape{Address: m.Address}
		for _, r := range m.Resources {
			ms.Resources = append(ms.Resources, shapeOf(r))
		}
		for _, c := range m.ChildModules {
			ms.Children = append(ms.Children, c.Address)
		}
		res = append(res, ms)
	}
	add(s.Values.RootModule)
	s.Values.RootModule.WalkChildModules(add)
	return res
}

// unwrapDynamicAttributes undoes the one way the values of the two forms
// differ. The raw form writes an attribute of dynamic type (any type, such as
// `input` of terraform_data) as an object holding `value` and `type`; the show
// form writes the value alone. Which attributes are dynamic is in the
// provider's schema, which neither file holds, so the reader keeps the raw
// form as written. The test asserts each named attribute is wrapped.
func unwrapDynamicAttributes(t *testing.T, values map[string]any, names ...string) map[string]any {
	t.Helper()
	res := maps.Clone(values)
	for _, name := range names {
		if res[name] == nil {
			continue
		}
		wrapped, ok := res[name].(map[string]any)
		require.Truef(t, ok, "%s is not wrapped", name)
		_, hasType := wrapped["type"]
		require.Truef(t, hasType && len(wrapped) == 2, "%s is not wrapped", name)
		res[name] = wrapped["value"]
	}
	return res
}

func decodeRawJSON(t *testing.T, raw json.RawMessage) any {
	t.Helper()
	if len(raw) == 0 {
		return nil
	}
	var v any
	require.NoError(t, json.Unmarshal(raw, &v))
	return v
}

// Measured: one state read in both forms gives the same modules, resources,
// addresses, values and outputs, for both tools and both applies.
func TestRawStateEqualsShowForm(t *testing.T) {
	for _, tool := range []string{"terraform", "opentofu"} {
		for _, step := range []string{"apply1", "apply2"} {
			t.Run(tool+"/"+step, func(t *testing.T) {
				dir := filepath.Join("testdata", "rawstate", tool)
				raw := openStateFile(t, filepath.Join(dir, step+".tfstate"))
				show := openStateFile(t, filepath.Join(dir, step+".show.json"))

				assert.Equal(t, "4", raw.FormatVersion)
				assert.Equal(t, "1.0", show.FormatVersion)
				assert.Equal(t, show.TerraformVersion, raw.TerraformVersion)

				require.NotNil(t, raw.Values)
				require.NotNil(t, show.Values)
				assert.Equal(t, modulesOf(show), modulesOf(raw))

				rawRes, showRes := allStateResources(raw), allStateResources(show)
				require.Len(t, rawRes, len(showRes))
				for i := range showRes {
					rawValues := rawRes[i].AttributeValues
					if rawRes[i].Type == "terraform_data" {
						rawValues = unwrapDynamicAttributes(t, rawValues, "input", "output", "triggers_replace")
					}
					assert.Truef(t, reflect.DeepEqual(showRes[i].AttributeValues, rawValues),
						"values of %s (deposed %q) differ between the forms", showRes[i].Address, showRes[i].DeposedKey)
				}

				require.Equal(t, slices.Sorted(maps.Keys(show.Values.Outputs)), slices.Sorted(maps.Keys(raw.Values.Outputs)))
				for name, so := range show.Values.Outputs {
					ro := raw.Values.Outputs[name]
					assert.Equal(t, so.Sensitive, ro.Sensitive, "output %s", name)
					assert.Equal(t, decodeRawJSON(t, so.Type), decodeRawJSON(t, ro.Type), "output %s", name)
					assert.Truef(t, reflect.DeepEqual(decodeRawJSON(t, so.Value), decodeRawJSON(t, ro.Value)),
						"value of output %s differs between the forms", name)
				}
			})
		}
	}
}

// Measured: addresses under count, for_each (with keys that need quoting), a
// child module, a module under for_each, one under count, and a module that
// holds no resource itself, read from the raw form. The expected list is
// `jq` over terraform/apply2.show.json.
func TestRawStateAddresses(t *testing.T) {
	state := openStateFile(t, "testdata/rawstate/terraform/apply2.tfstate")
	var got []string
	for _, r := range allStateResources(state) {
		a := r.Address
		if r.Tainted {
			a += " tainted"
		}
		if r.DeposedKey != "" {
			a += " deposed " + r.DeposedKey
		}
		got = append(got, a)
	}
	assert.Equal(t, []string{
		`data.local_file.input`,
		`null_resource.counted[0]`,
		`null_resource.counted[1] tainted`,
		`random_pet.aliased`,
		`random_pet.each["a"]`,
		`random_pet.each["q\"uote"]`,
		`random_pet.each["with space"]`,
		`terraform_data.plain`,
		`terraform_data.replaced tainted`,
		`terraform_data.replaced deposed fd873723`,
		`module.child.terraform_data.in_child`,
		`module.child.module.leaf["x"].null_resource.leaf`,
		`module.child.module.leaf["y"].null_resource.leaf`,
		`module.counted[0].null_resource.leaf`,
		`module.wrapper.module.leaf.null_resource.leaf`,
	}, got)

	// The aliased provider configuration is named by its provider alone, as
	// in the show form.
	for _, r := range allStateResources(state) {
		if r.Address == "random_pet.aliased" {
			assert.Equal(t, "registry.terraform.io/hashicorp/random", r.ProviderName)
		}
		if r.Address == "terraform_data.plain" {
			assert.Equal(t, []string{"null_resource.counted"}, r.DependsOn)
		}
	}
}

// Measured: a second apply of the same configuration keeps the lineage and
// raises the serial; the show form has neither.
func TestRawStateSerialAndLineage(t *testing.T) {
	tests := []struct {
		tool             string
		serial1, serial2 int64
		lineage          string
	}{
		{"terraform", 14, 17, "3653b7d4-eff9-4139-fa15-ae1f58804a13"},
		{"opentofu", 1, 3, "e6ee966f-5edb-618f-0227-1c7e82936506"},
	}
	for _, tc := range tests {
		t.Run(tc.tool, func(t *testing.T) {
			dir := filepath.Join("testdata", "rawstate", tc.tool)
			first := openStateFile(t, filepath.Join(dir, "apply1.tfstate"))
			second := openStateFile(t, filepath.Join(dir, "apply2.tfstate"))

			require.NotNil(t, first.Serial)
			require.NotNil(t, second.Serial)
			assert.Equal(t, tc.serial1, *first.Serial)
			assert.Equal(t, tc.serial2, *second.Serial)
			require.NotNil(t, first.Lineage)
			require.NotNil(t, second.Lineage)
			assert.Equal(t, tc.lineage, *first.Lineage)
			assert.Equal(t, tc.lineage, *second.Lineage)

			for _, step := range []string{"apply1", "apply2"} {
				show := openStateFile(t, filepath.Join(dir, step+".show.json"))
				assert.Nil(t, show.Serial, step)
				assert.Nil(t, show.Lineage, step)
			}
		})
	}
}

// Measured: the raw form of an OpenTofu state is recognised as OpenTofu by its
// provider addresses, as the show form is.
func TestRawStateDialect(t *testing.T) {
	assert.Equal(t, DialectOpenTofu, documentConnectionDialect(t, NewStateConnection, "testdata/rawstate/opentofu/apply1.tfstate", ""))
	assert.Equal(t, DialectTerraform, documentConnectionDialect(t, NewStateConnection, "testdata/rawstate/terraform/apply1.tfstate", ""))
}

// Measured: the provider's id of each resource, equal in both forms. The
// expected values are `jq` over aws/aws.show.json.
func TestStateResourceObjectID(t *testing.T) {
	want := map[string]string{
		"aws_iam_policy.read_logs":           "arn:aws:iam::123456789012:policy/fixture-read-logs",
		"aws_iam_role.app":                   "fixture-app",
		"aws_iam_role_policy_attachment.app": "fixture-app/arn:aws:iam::123456789012:policy/fixture-read-logs",
		"aws_s3_bucket.logs":                 "fixture-logs",
		"aws_sqs_queue.jobs":                 "http://127.0.0.1:45123/123456789012/fixture-jobs",
	}
	for _, file := range []string{"aws.tfstate", "aws.show.json"} {
		t.Run(file, func(t *testing.T) {
			state := openStateFile(t, filepath.Join("testdata", "rawstate", "aws", file))
			got := map[string]string{}
			for _, r := range allStateResources(state) {
				require.NotNil(t, r.ObjectID(), r.Address)
				got[r.Address] = *r.ObjectID()
			}
			assert.Equal(t, want, got)
		})
	}
}

// Synthetic: an `id` that is not a string, and a resource with no values; no
// target showed these.
func TestStateResourceObjectIDAbsent(t *testing.T) {
	notString := &Resource{ProviderName: "registry.terraform.io/hashicorp/aws", AttributeValues: map[string]any{"id": 7.0}}
	assert.Nil(t, notString.ObjectID())

	noValues := &Resource{ProviderName: "registry.opentofu.org/hashicorp/aws"}
	assert.Nil(t, noValues.ObjectID())
}

// Measured: the resource identity and its schema version, equal in both forms.
// The expected values are `jq` over aws/aws.show.json; the SQS queue's
// identity schema is at version 1, the others at 0.
func TestStateResourceIdentity(t *testing.T) {
	type identity struct {
		values        map[string]any
		schemaVersion uint64
	}
	want := map[string]identity{
		"aws_iam_policy.read_logs": {map[string]any{"arn": "arn:aws:iam::123456789012:policy/fixture-read-logs"}, 0},
		"aws_iam_role.app":         {map[string]any{"account_id": "123456789012", "name": "fixture-app"}, 0},
		"aws_iam_role_policy_attachment.app": {map[string]any{
			"account_id": "123456789012", "policy_arn": "arn:aws:iam::123456789012:policy/fixture-read-logs", "role": "fixture-app",
		}, 0},
		"aws_s3_bucket.logs": {map[string]any{"account_id": "123456789012", "bucket": "fixture-logs", "region": "us-east-1"}, 0},
		"aws_sqs_queue.jobs": {map[string]any{"url": "http://127.0.0.1:45123/123456789012/fixture-jobs"}, 1},
	}
	dir := filepath.Join("testdata", "rawstate", "aws")
	for _, file := range []string{"aws.tfstate", "aws.show.json"} {
		t.Run(file, func(t *testing.T) {
			state := openStateFile(t, filepath.Join(dir, file))
			got := map[string]identity{}
			for _, r := range allStateResources(state) {
				require.NotNil(t, r.IdentitySchemaVersion, r.Address)
				got[r.Address] = identity{r.IdentityValues, *r.IdentitySchemaVersion}
			}
			assert.Equal(t, want, got)
		})
	}

	raw := openStateFile(t, filepath.Join(dir, "aws.tfstate"))
	show := openStateFile(t, filepath.Join(dir, "aws.show.json"))
	assert.Equal(t, modulesOf(show), modulesOf(raw))
}

// Measured: the providers in the terraform/ and opentofu/ fixtures record no
// identity. The raw form written by Terraform still writes an
// `identity_schema_version` of 0 for each object; the show form leaves both
// out. Both read as no identity and no identity schema version.
func TestStateResourceNoIdentity(t *testing.T) {
	for _, tool := range []string{"terraform", "opentofu"} {
		for _, file := range []string{"apply1.tfstate", "apply1.show.json"} {
			t.Run(tool+"/"+file, func(t *testing.T) {
				state := openStateFile(t, filepath.Join("testdata", "rawstate", tool, file))
				resources := allStateResources(state)
				require.NotEmpty(t, resources)
				for _, r := range resources {
					assert.Nil(t, r.IdentityValues, r.Address)
					assert.Nil(t, r.IdentitySchemaVersion, r.Address)
				}
			})
		}
	}
}

// Synthetic: a raw state with no resource and no output reads like the show
// form of an empty state, with no values; no target showed this.
func TestRawStateEmpty(t *testing.T) {
	conn, err := newStateConnectionFromJSON(t, `{"version":4,"terraform_version":"1.17.3","serial":1,"lineage":"l","outputs":{},"resources":[],"check_results":null}`)
	require.NoError(t, err)
	state, err := conn.State()
	require.NoError(t, err)
	assert.Nil(t, state.Values)
	require.NotNil(t, state.Serial)
	assert.Equal(t, int64(1), *state.Serial)
}

// Synthetic: raw states whose content is malformed; no target showed these.
func TestRawStateMalformed(t *testing.T) {
	for name, doc := range map[string]string{
		"version is not a number": `{"version":"four","resources":[]}`,
		"index key is a list":     `{"version":4,"resources":[{"mode":"managed","type":"a","name":"b","instances":[{"index_key":[1]}]}]}`,
		"module address":          `{"version":4,"resources":[{"module":"mod.x","mode":"managed","type":"a","name":"b","instances":[{}]}]}`,
		"resources is an object":  `{"version":4,"resources":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := newStateConnectionFromJSON(t, doc)
			require.Error(t, err)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_MALFORMED_DATA, llx.KindOf(err))
		})
	}
}

// Synthetic: keys whose quoting no fixture holds.
func TestQuoteAddressKey(t *testing.T) {
	tests := map[string]string{
		"":          `""`,
		"a":         `"a"`,
		`q"uote`:    `"q\"uote"`,
		`back\`:     `"back\\"`,
		"tab\tnl\n": `"tab\tnl\n"`,
		"${var}":    `"$${var}"`,
		"%{if}":     `"%%{if}"`,
		"$5 %d":     `"$5 %d"`,
		"bell\a":    `"bell\u0007"`,
	}
	for in, want := range tests {
		assert.Equal(t, want, quoteAddressKey(in), "%q", in)
	}
}

// Synthetic: module addresses whose keys hold `.` and `]`; no fixture holds
// these.
func TestModuleAncestors(t *testing.T) {
	tests := map[string][]string{
		"":                               nil,
		"module.a":                       {"module.a"},
		"module.a[0].module.b":           {"module.a[0]", "module.a[0].module.b"},
		`module.a["x.y]"].module.b["k"]`: {`module.a["x.y]"]`, `module.a["x.y]"].module.b["k"]`},
		`module.a["q\"]"]`:               {`module.a["q\"]"]`},
	}
	for in, want := range tests {
		got, err := moduleAncestors(in)
		require.NoError(t, err, in)
		assert.Equal(t, want, got, in)
	}

	for _, bad := range []string{"module.", "module.a[0", `module.a["x]`, "module.a.b", "resource.a"} {
		_, err := moduleAncestors(bad)
		assert.Error(t, err, bad)
	}
}

func TestProviderFromConfigAddress(t *testing.T) {
	tests := map[string]string{
		// Measured: written by Terraform v1.17.3 (testdata/rawstate/terraform).
		`provider["registry.terraform.io/hashicorp/null"]`:          "registry.terraform.io/hashicorp/null",
		`provider["registry.terraform.io/hashicorp/random"].second`: "registry.terraform.io/hashicorp/random",
		`provider["terraform.io/builtin/terraform"]`:                "terraform.io/builtin/terraform",
		// Synthetic: a configuration held in a child module, and the layout
		// Terraform 0.12 wrote; no fixture holds these.
		`module.net.provider["registry.terraform.io/hashicorp/aws"].west`: "registry.terraform.io/hashicorp/aws",
		`provider.aws`: "provider.aws",
	}
	for in, want := range tests {
		assert.Equal(t, want, providerFromConfigAddress(in), in)
	}
}
