// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package lrcore

import (
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/types"
)

const provider = "🐱"

func schemaFor(t *testing.T, s string) *resources.Schema {
	ast := parse(t, s)
	ast.Options = map[string]string{"provider": provider}
	res, err := Schema(ast)
	require.NoError(t, err)
	return res
}

func TestSchema(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		res := schemaFor(t, "")
		assert.Empty(t, res.Resources)
	})

	t.Run("chain resource creation", func(t *testing.T) {
		res := schemaFor(t, `
			platform.has.name {
				str string
				comp() string
				}
		`)
		require.NotEmpty(t, res.Resources)
		expectedPlatform := &resources.ResourceInfo{
			Id:          "platform",
			IsExtension: true,
			Fields: map[string]*resources.Field{
				"has": {
					Name:               "has",
					Type:               string(types.Resource("platform.has")),
					Provider:           provider,
					IsImplicitResource: true,
				},
			},
		}
		expectedPlatforHas := &resources.ResourceInfo{
			Id:          "platform.has",
			IsExtension: true,
			Fields: map[string]*resources.Field{
				"name": {
					Name:               "name",
					Type:               string(types.Resource("platform.has.name")),
					Provider:           provider,
					IsImplicitResource: true,
				},
			},
		}
		expectedPlatformHasName := &resources.ResourceInfo{
			Id:       "platform.has.name",
			Provider: provider,
			Name:     "platform.has.name",
			Fields: map[string]*resources.Field{
				"str": {
					Name: "str",
					Type: string(types.String),
					// is mandatory because its's static (not computed)
					IsMandatory: true,
					Refs:        []string{},
					Provider:    provider,
				},
				"comp": {
					Name:     "comp",
					Type:     string(types.String),
					Refs:     []string{},
					Provider: provider,
				},
			},
		}
		assert.Equal(t, expectedPlatform, res.Resources["platform"])
		assert.Equal(t, expectedPlatforHas, res.Resources["platform.has"])
		assert.Equal(t, expectedPlatformHasName, res.Resources["platform.has.name"])
	})
}

func TestSchemaMaturity(t *testing.T) {
	t.Run("resource maturity propagates to schema", func(t *testing.T) {
		res := schemaFor(t, `name @maturity("experimental") { field string }`)
		assert.Equal(t, "experimental", res.Resources["name"].Maturity)
	})

	t.Run("field maturity propagates to schema", func(t *testing.T) {
		res := schemaFor(t, `name { field @maturity("deprecated") string }`)
		assert.Equal(t, "deprecated", res.Resources["name"].Fields["field"].Maturity)
	})

	t.Run("maturity propagates to implicit fields", func(t *testing.T) {
		res := schemaFor(t, `platform.config @maturity("experimental") { value string }`)
		require.NotNil(t, res.Resources["platform"])
		require.NotNil(t, res.Resources["platform"].Fields["config"])
		assert.Equal(t, "experimental", res.Resources["platform"].Fields["config"].Maturity)
	})

	t.Run("invalid maturity is rejected", func(t *testing.T) {
		ast := parse(t, `name @maturity("bogus") { field string }`)
		ast.Options = map[string]string{"provider": provider}
		_, err := Schema(ast)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid maturity")
	})

	t.Run("invalid field maturity is rejected", func(t *testing.T) {
		ast := parse(t, `name { field @maturity("bogus") string }`)
		ast.Options = map[string]string{"provider": provider}
		_, err := Schema(ast)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "invalid maturity")
	})

	t.Run("implicit intermediate inherits maturity from leaf", func(t *testing.T) {
		// x is stable (default), x.y.z is deprecated.
		// x.y is implicitly created and should inherit deprecated from x.y.z.
		res := schemaFor(t, `
			x { val string }
			x.y.z @maturity("deprecated") { val string }
		`)
		require.NotNil(t, res.Resources["x.y"])
		require.NotNil(t, res.Resources["x.y"].Fields["z"])
		assert.Equal(t, "deprecated", res.Resources["x.y"].Fields["z"].Maturity,
			"implicit field z on x.y should inherit deprecated from x.y.z")
		// x.y itself (the implicit resource) has no maturity annotation
		assert.Equal(t, "", res.Resources["x.y"].Maturity)
		// x's field "y" pointing to x.y should inherit x.y.z's maturity
		require.NotNil(t, res.Resources["x"].Fields["y"])
		assert.Equal(t, "deprecated", res.Resources["x"].Fields["y"].Maturity)
	})

	t.Run("explicit intermediate is not affected by leaf maturity", func(t *testing.T) {
		// x, x.y, and x.y.z are all declared. x.y.z is deprecated.
		// x.y is explicitly declared (stable), so x's field "y" should be stable.
		res := schemaFor(t, `
			x { val string }
			x.y { val string }
			x.y.z @maturity("deprecated") { val string }
		`)
		require.NotNil(t, res.Resources["x.y"])
		// x.y is explicitly declared with no maturity = stable
		assert.Equal(t, "", res.Resources["x.y"].Maturity)
		// x.y's field "z" should still be deprecated (from x.y.z)
		require.NotNil(t, res.Resources["x.y"].Fields["z"])
		assert.Equal(t, "deprecated", res.Resources["x.y"].Fields["z"].Maturity)
		// x's field "y" should be stable because x.y is explicitly declared
		require.NotNil(t, res.Resources["x"].Fields["y"])
		assert.Equal(t, "", res.Resources["x"].Fields["y"].Maturity,
			"explicit x.y is stable, so x's field y should be stable too")
	})
}

func TestDetermnisticSchema(t *testing.T) {
	lrSchema, err := os.ReadFile("testdata/new.lr")
	require.NoError(t, err)
	ast := parse(t, string(lrSchema))
	schema, err := Schema(ast)
	require.NoError(t, err)
	for range 100 {
		newAst := parse(t, string(lrSchema))
		newSchema, err := Schema(newAst)
		require.NoError(t, err)
		require.Equal(t, schema, newSchema)
	}
}

func TestReplacedBy(t *testing.T) {
	// The annotation is a pointer with no runtime behavior (ADR 040): what it
	// buys is a deprecation notice that names a real destination, so the only
	// thing that can go wrong is the destination not existing.
	schemaWithErr := func(t *testing.T, s string) error {
		ast := parse(t, s)
		ast.Options = map[string]string{"provider": provider}
		_, err := Schema(ast)
		return err
	}

	t.Run("field target", func(t *testing.T) {
		res := schemaFor(t, `
			os @maturity("deprecated") @replaced_by("os.base") {
				hostname() @maturity("deprecated") @replaced_by("os.base.hostname") string
			}
			os.base @root {
				hostname() string
			}
		`)
		assert.Equal(t, "os.base", res.Resources["os"].ReplacedBy)
		assert.Equal(t, "os.base.hostname", res.Resources["os"].Fields["hostname"].ReplacedBy)
		// The target itself carries nothing; only the deprecated side points.
		assert.Empty(t, res.Resources["os.base"].ReplacedBy)
		assert.Empty(t, res.Resources["os.base"].Fields["hostname"].ReplacedBy)
	})

	t.Run("unknown resource target", func(t *testing.T) {
		err := schemaWithErr(t, `
			os @maturity("deprecated") @replaced_by("osbase") {
				hostname() string
			}
		`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `@replaced_by("osbase") does not name a resource or field`)
	})

	t.Run("dotted target falls back to the field reading", func(t *testing.T) {
		// `os.nope` is ambiguous on its face: it could be a resource we do not
		// have, or a field on one we do. The resource lookup misses and the
		// field lookup hits an owner that exists, so the specific message wins.
		err := schemaWithErr(t, `
			os @maturity("deprecated") @replaced_by("os.nope") {
				hostname() string
			}
		`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `resource "os" has no field "nope"`)
	})

	t.Run("unknown field on a known resource", func(t *testing.T) {
		err := schemaWithErr(t, `
			os @maturity("deprecated") {
				hostname() @replaced_by("os.base.hostnaem") string
			}
			os.base @root {
				hostname() string
			}
		`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `resource "os.base" has no field "hostnaem"`)
	})

	t.Run("self reference", func(t *testing.T) {
		err := schemaWithErr(t, `
			os {
				hostname() @replaced_by("os.hostname") string
			}
		`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "points at itself")
	})
}

// Existence is not enough: the replacement has to still be addressable once the
// root is the namespace (ADR 031 v15). Catching it when the provider is built
// is the whole point - the alternative is a user reading a notice that points
// at something they cannot type.
func TestReplacedByReachability(t *testing.T) {
	schemaWithErr := func(t *testing.T, s string) error {
		ast := parse(t, s)
		ast.Options = map[string]string{"provider": provider}
		_, err := Schema(ast)
		return err
	}

	t.Run("reached through a member, not an embed", func(t *testing.T) {
		// `sshd.config` hangs off no embed chain, but `_.sshd.config` resolves,
		// so it survives the cutover and is a legal target.
		ast := parse(t, `
			os @maturity("deprecated") @replaced_by("sshd.config.params") {
				sshd() @maturity("deprecated") string
			}
			os.base @root {
				sshd() sshd
			}
			sshd {
				config() sshd.config
			}
			sshd.config {
				params() string
			}
		`)
		ast.Options = map[string]string{"provider": provider}
		_, err := Schema(ast)
		require.NoError(t, err)
	})

	t.Run("target hanging off nothing", func(t *testing.T) {
		err := schemaWithErr(t, `
			os @maturity("deprecated") @replaced_by("orphan.thing") {
				hostname() string
			}
			os.base @root {
				hostname() string
			}
			orphan.thing {
				name() string
			}
		`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `@replaced_by target "orphan.thing" cannot be reached from any asset root`)
	})

	t.Run("a provider with no roots is not asked the question", func(t *testing.T) {
		// Nothing to be outside of yet. Rejecting here would block every
		// provider that has not been rooted from recording a replacement.
		ast := parse(t, `
			thing @maturity("deprecated") @replaced_by("other.name") {
				name() string
			}
			other {
				name string
			}
		`)
		ast.Options = map[string]string{"provider": provider}
		_, err := Schema(ast)
		require.NoError(t, err)
	})
}

// `asset` is true of every root and always the same shape, so the builder
// attaches it rather than each provider restating it. A provider declaring a
// root gets it without knowing this exists - which is the point, because
// forgetting it would be quiet: `asset` is `@global`, so a bare mention still
// resolves, to whichever runtime is executing rather than to the asset the
// query is standing on (ADR 031).
func TestRootsCarryAsset(t *testing.T) {
	res := schemaFor(t, `
		os.base @root {
			hostname() string
		}
		os.windows @root {
			hostname() string
		}
		notARoot {
			name string
		}
	`)

	for _, root := range []string{"os.base", "os.windows"} {
		field := res.Resources[root].Fields["asset"]
		require.NotNil(t, field, "root %s carries asset", root)
		// It names core's `asset` directly. An alias would generate a separate
		// resource holding only what this provider extends onto it, which then
		// has to be reconciled with the real one somewhere else.
		assert.Equal(t, string(types.Resource("asset")), field.Type)
		assert.True(t, field.IsImplicitResource)
	}

	assert.Nil(t, res.Resources["notARoot"].Fields["asset"], "only roots get it")
	assert.NotContains(t, res.Resources, "os.base.asset", "no bridging resource is generated")
}

// A provider that declares its own `asset` member keeps it. The attachment
// fills a gap; it does not overrule a schema that says something deliberate.
func TestRootsCarryAssetDoesNotOverwrite(t *testing.T) {
	res := schemaFor(t, `
		mine {
			name string
		}
		os.base @root {
			asset() mine
		}
	`)

	assert.Equal(t, string(types.Resource("mine")), res.Resources["os.base"].Fields["asset"].Type)
}

// A replacement can live in a peer provider. Every rooted provider carries
// `asset`, which core owns, so retiring a provider's own scalar `version` in
// favour of the canonical `asset.version` is the natural migration - and it is
// only expressible if the gate can see across the import.
//
// Seeing across it is not the same as trusting it: the peer's members are
// recorded while imports resolve, so a target is still checked down to the
// field. A cross-provider pointer nobody verifies is exactly the kind that rots.
func TestReplacedByAcrossProviders(t *testing.T) {
	schemaOf := func(t *testing.T, src string) error {
		t.Helper()
		files := map[string]string{
			"providers/demo/resources/demo.lr": src,
			"providers/core/resources/core.lr": `
option provider = "go.mondoo.com/mql/providers/core"
option go_package = "go.mondoo.com/mql/providers/core/resources"

asset @global {
  version string
  platform string
}
`,
		}
		res, err := Resolve("providers/demo/resources/demo.lr", func(path string) ([]byte, error) {
			raw, ok := files[path]
			require.Truef(t, ok, "unexpected read of %q", path)
			return []byte(raw), nil
		})
		require.NoError(t, err)
		_, err = Schema(res)
		return err
	}

	const header = `
import core

option provider = "go.mondoo.com/mql/providers/demo"
option go_package = "go.mondoo.com/mql/providers/demo/resources"
option root = "demo.instance"
`

	t.Run("a field on a peer's resource", func(t *testing.T) {
		err := schemaOf(t, header+`
demo.instance @root {
  version @maturity("deprecated") @replaced_by("asset.version") string
}
`)
		require.NoError(t, err)
	})

	t.Run("the peer's resource itself", func(t *testing.T) {
		err := schemaOf(t, header+`
demo.instance @root {
  details @maturity("deprecated") @replaced_by("asset") dict
}
`)
		require.NoError(t, err)
	})

	// Crossing a provider boundary must not turn the check off.
	t.Run("a field the peer does not have", func(t *testing.T) {
		err := schemaOf(t, header+`
demo.instance @root {
  version @maturity("deprecated") @replaced_by("asset.noSuchField") string
}
`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `"asset" is imported but has no field "noSuchField"`)
	})

	t.Run("a resource no provider here has", func(t *testing.T) {
		err := schemaOf(t, header+`
demo.instance @root {
  version @maturity("deprecated") @replaced_by("nosuch.thing") string
}
`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), "does not name a resource or field")
	})
}

// Two peers can contribute to the same resource: at runtime `Schema.Add` unions
// the fields of same-named resources across providers, which is how `os`
// extends core's `asset`. So what a `@replaced_by` may name is everything the
// imports contribute together, not whatever the last one to load happened to
// declare.
func TestReplacedByAcrossProvidersMergesPeers(t *testing.T) {
	files := map[string]string{
		"providers/demo/resources/demo.lr": `
import core
import os

option provider = "go.mondoo.com/mql/providers/demo"
option go_package = "go.mondoo.com/mql/providers/demo/resources"
option root = "demo.instance"

demo.instance @root {
  version @maturity("deprecated") @replaced_by("asset.version") string
  build @maturity("deprecated") @replaced_by("asset.buildId") string
}
`,
		"providers/core/resources/core.lr": `
option provider = "go.mondoo.com/mql/providers/core"
option go_package = "go.mondoo.com/mql/providers/core/resources"

asset @global {
  version string
}
`,
		// Loaded after core, and extending the same resource. Its `buildId` has
		// to be visible without core's `version` disappearing.
		"providers/os/resources/os.lr": `
option provider = "go.mondoo.com/mql/providers/os"
option go_package = "go.mondoo.com/mql/providers/os/resources"

extend asset {
  buildId string
}
`,
	}

	res, err := Resolve("providers/demo/resources/demo.lr", func(path string) ([]byte, error) {
		raw, ok := files[path]
		require.Truef(t, ok, "unexpected read of %q", path)
		return []byte(raw), nil
	})
	require.NoError(t, err)

	_, err = Schema(res)
	require.NoError(t, err)
}

// TestSchemaAliasOrderIsDeterministic pins the bug where AWS codegen reported
// three phantom "breaking schema change" warnings on roughly half of its runs.
//
// aws.lr declares `aws.accessanalyzer` and `aws.accessAnalyzer` as aliases of
// the same resource, and likewise for their `.analyzer` children. An alias and
// its target share one *ResourceInfo, so both children wrote the same `analyzer`
// field on the same object and the first writer won. The finalization loop
// ordered names by depth only, which left the two same-depth spellings in map
// order, so the winner -- and therefore the field's type in the emitted schema
// -- changed from run to run on identical input.
func TestSchemaAliasOrderIsDeterministic(t *testing.T) {
	src := `
option provider = "🐱"

alias x.thing = x.y.Thing
alias x.Thing = x.y.Thing
alias x.thing.leaf = x.y.Thing.leaf
alias x.Thing.leaf = x.y.Thing.leaf

x.y.Thing {
  name string
}

x.y.Thing.leaf {
  val string
}
`
	read := func(string) ([]byte, error) { return []byte(src), nil }

	schemaOf := func(t *testing.T) *resources.Schema {
		t.Helper()
		ast, err := Resolve("providers/x/resources/x.lr", read)
		require.NoError(t, err)
		schema, err := Schema(ast)
		require.NoError(t, err)
		return schema
	}

	first := schemaOf(t)
	target := first.Resources["x.y.Thing"]
	require.NotNil(t, target)
	require.NotNil(t, target.Fields["leaf"])

	// Both alias spellings sit at the same depth, so the tie-break is the name:
	// "x.Thing.leaf" sorts before "x.thing.leaf" (uppercase T is the lower byte).
	assert.Equal(t, string(types.Resource("x.Thing.leaf")), target.Fields["leaf"].Type,
		"the lexicographically first spelling must win the shared field")

	for range 50 {
		next := schemaOf(t)
		require.Equal(t, first, next, "identical input must produce an identical schema")
	}
}

// identityFixture is a valid set of identity resources that exercises every
// role, a list-type resource as a list, an int id, owner as a scalar, a
// resource and a list, and the secret-name exemption for fields that cannot
// hold a value (`passwordLastUsed time`, `passwordCredentials []…`).
const identityFixture = `
x @root {
  users() []x.user
  groups() []x.group
  apps() []x.app
}

private x.user @identity("human") {
  id @identity_field("id") string
  login @identity_field("name") string
  mail @identity_field("email") string
  scimId @identity_field("external_id") int
  state @identity_field("status=ACTIVE") string
  created @identity_field("created_at") time
  passwordLastUsed @identity_field("last_used") time
  groups() @identity_field("member_of") []x.group
  keys() @identity_field("credentials") []x.user.key
  passwordCredentials() @identity_field("credentials") []x.user.key
  notes string
}

private x.user.key @identity("credential") {
  keyId @identity_field("id") string
  user() @identity_field("owner") x.user
  username @identity_field("owner") string
  expires @identity_field("expires_at") time
  active @identity_field("enabled") bool
}

private x.group @identity("group") {
  gid @identity_field("id") int
  members() @identity_field("members") x.group.members
  owners() @identity_field("owner") []x.user
}

private x.group.members {
  []x.user
}

private x.app @identity("integration") {
  id @identity_field("id") string
  disabled @identity_field("disabled") bool
  ownerIds @identity_field("owner") []string
}
`

// Synthetic: a valid annotation set lands in the schema as written; no target
// showed this.
func TestIdentitySchema(t *testing.T) {
	res := schemaFor(t, identityFixture)

	user := res.Resources["x.user"]
	require.NotNil(t, user.GetIdentity())
	assert.Equal(t, resources.IdentityKindHuman, user.GetIdentity().GetKind())
	assert.Equal(t, "id", user.Fields["id"].GetIdentityRole())
	assert.Equal(t, "status=ACTIVE", user.Fields["state"].GetIdentityRole(),
		"the role is stored as written, value included")
	assert.Equal(t, "credentials", user.Fields["passwordCredentials"].GetIdentityRole())
	assert.Empty(t, user.Fields["notes"].GetIdentityRole())

	assert.Equal(t, resources.IdentityKindCredential, res.Resources["x.user.key"].GetIdentity().GetKind())
	assert.Equal(t, "members", res.Resources["x.group"].Fields["members"].GetIdentityRole())

	// Unannotated resources, including the implicit and list ones, carry none.
	assert.Nil(t, res.Resources["x"].GetIdentity())
	assert.Nil(t, res.Resources["x.group.members"].GetIdentity())
	assert.Empty(t, res.Resources["x"].Fields["users"].GetIdentityRole())
}

// Synthetic: one case per codegen rule; no target showed this. Each case is a
// schema that only that rule refuses, and asserts that rule's message, so
// removing the check fails the case.
func TestIdentityValidation(t *testing.T) {
	schemaErr := func(t *testing.T, s string) error {
		t.Helper()
		ast, err := Parse(s)
		require.NoError(t, err)
		ast.Options = map[string]string{"provider": provider}
		_, err = Schema(ast)
		return err
	}

	// A credential and a group the cases can point at.
	const targets = `
private y.key @identity("credential") {
  id @identity_field("id") string
}
private y.group @identity("group") {
  id @identity_field("id") string
}
private y.thing {
  id string
}
`

	cases := []struct {
		name string
		src  string
		msg  string
	}{
		// Rule 1: closed kind and role lists.
		{"unknown kind", `x @identity("person") { id @identity_field("id") string }`,
			`resource x: @identity("person") is not an identity kind, use one of human, service-account, role, group, workload, credential, integration`},
		{"empty kind", `x @identity("") { id @identity_field("id") string }`,
			`resource x: @identity("") is not an identity kind`},
		{"unknown role", `x @identity("human") { id @identity_field("id") string
			login @identity_field("login") string }`,
			`resource x field login: @identity_field("login") is not an identity role`},
		{"empty role", `x @identity("human") { id @identity_field("id") string
			login @identity_field("") string }`,
			`resource x field login: @identity_field needs a role`},

		// Rule 2: roles only on identity resources.
		{"role without @identity", `x { id @identity_field("id") string }`,
			`resource x field id: @identity_field("id") is set on a resource without @identity`},
		{"@identity on extend", `extend x @identity("human") { id @identity_field("id") string }`,
			`resource x: @identity cannot be set on an extend resource`},

		// Rule 3: exactly one id; single-valued roles at most once.
		{"no id", `x @identity("human") { login @identity_field("name") string }`,
			`resource x: @identity("human") needs exactly one field with @identity_field("id"), found none`},
		{"two ids", `x @identity("human") { a @identity_field("id") string
			b @identity_field("id") string }`,
			`resource x: @identity("human") needs exactly one field with @identity_field("id"), found 2: a, b`},
		{"two names", `x @identity("human") { id @identity_field("id") string
			a @identity_field("name") string
			b @identity_field("name") string }`,
			`resource x: @identity_field("name") is set on more than one field: a, b`},

		// Rule 4: the field type matches the role.
		{"id of type bool", `x @identity("human") { id @identity_field("id") bool }`,
			`resource x field id: @identity_field("id") needs a field of type string or int, found bool`},
		{"name of type int", `x @identity("human") { id @identity_field("id") string
			login @identity_field("name") int }`,
			`resource x field login: @identity_field("name") needs a field of type string, found int`},
		{"created_at of type string", `x @identity("human") { id @identity_field("id") string
			created @identity_field("created_at") string }`,
			`resource x field created: @identity_field("created_at") needs a field of type time, found string`},
		{"enabled of type string", `x @identity("human") { id @identity_field("id") string
			on @identity_field("enabled") string }`,
			`resource x field on: @identity_field("enabled") needs a field of type bool, found string`},
		{"credentials not a list", targets + `x @identity("human") { id @identity_field("id") string
			key() @identity_field("credentials") y.key }`,
			`resource x field key: @identity_field("credentials") needs a field of type list of identity resources, found y.key`},
		{"owner of type dict", `x @identity("credential") { id @identity_field("id") string
			by @identity_field("owner") dict }`,
			`resource x field by: @identity_field("owner") needs a field of type string, int, an identity resource or a list of them, found dict`},

		// Rule 5: what a role points at has the kind the role needs.
		{"credentials pointing at a group", targets + `x @identity("human") { id @identity_field("id") string
			keys() @identity_field("credentials") []y.group }`,
			`resource x field keys: @identity_field("credentials") needs resources with @identity("credential"), y.group has @identity("group")`},
		{"member_of pointing at a credential", targets + `x @identity("human") { id @identity_field("id") string
			groups() @identity_field("member_of") []y.key }`,
			`resource x field groups: @identity_field("member_of") needs resources with @identity("group"), y.key has @identity("credential")`},
		{"member_of pointing at an unannotated resource", targets + `x @identity("human") { id @identity_field("id") string
			groups() @identity_field("member_of") []y.thing }`,
			`resource x field groups: @identity_field("member_of") points at y.thing, which has no @identity`},
		{"members pointing at an unannotated resource", targets + `x @identity("group") { id @identity_field("id") string
			members() @identity_field("members") []y.thing }`,
			`resource x field members: @identity_field("members") points at y.thing, which has no @identity`},
		{"owner pointing at an unannotated resource", targets + `x @identity("credential") { id @identity_field("id") string
			by() @identity_field("owner") y.thing }`,
			`resource x field by: @identity_field("owner") points at y.thing, which has no @identity`},
		{"owner pointing at a credential", targets + `x @identity("credential") { id @identity_field("id") string
			by() @identity_field("owner") []y.key }`,
			`resource x field by: @identity_field("owner") points at y.key, a credential`},

		// Rule 6: roles restricted to kinds.
		{"credentials on a credential", targets + `x @identity("credential") { id @identity_field("id") string
			keys() @identity_field("credentials") []y.key }`,
			`resource x: @identity_field("credentials") is only allowed on identities other than credentials, not on @identity("credential") (field keys)`},
		{"member_of on a credential", targets + `x @identity("credential") { id @identity_field("id") string
			groups() @identity_field("member_of") []y.group }`,
			`resource x: @identity_field("member_of") is only allowed on identities other than credentials, not on @identity("credential") (field groups)`},
		{"expires_at on a human", `x @identity("human") { id @identity_field("id") string
			until @identity_field("expires_at") time }`,
			`resource x: @identity_field("expires_at") is only allowed on @identity("credential"), not on @identity("human") (field until)`},
		{"members on a human", targets + `x @identity("human") { id @identity_field("id") string
			members() @identity_field("members") []y.group }`,
			`resource x: @identity_field("members") is only allowed on @identity("group"), not on @identity("human") (field members)`},

		// Rule 7: one lifecycle field; `=` only, and always, on status.
		{"enabled and status", `x @identity("human") { id @identity_field("id") string
			on @identity_field("enabled") bool
			state @identity_field("status=ACTIVE") string }`,
			`resource x: at most one field may carry enabled, disabled or status, found: on, state`},
		{"enabled and disabled", `x @identity("human") { id @identity_field("id") string
			on @identity_field("enabled") bool
			off @identity_field("disabled") bool }`,
			`resource x: at most one field may carry enabled, disabled or status, found: off, on`},
		{"status without a value", `x @identity("human") { id @identity_field("id") string
			state @identity_field("status") string }`,
			`resource x field state: @identity_field("status") needs the active value, written status=<active value>`},
		{"status with an empty value", `x @identity("human") { id @identity_field("id") string
			state @identity_field("status=") string }`,
			`resource x field state: @identity_field("status=") needs the active value`},
		{"a value on another role", `x @identity("human") { id @identity_field("id=x") string }`,
			`resource x field id: @identity_field("id=x") - only the status role takes a value after '='`},

		// Rule 8: a collection can read the field.
		{"field with arguments", `x @identity("human") { id @identity_field("id") string
			login(id) @identity_field("name") string }`,
			`resource x field login: @identity_field("name") cannot be set on a field with arguments`},
		{"deprecated field", `x @identity("human") { id @identity_field("id") string
			login @maturity("deprecated") @identity_field("name") string }`,
			`resource x field login: @identity_field("name") cannot be set on a deprecated field`},

		// Rule 9: never on a field whose name says it holds a secret.
		{"secret word", `x @identity("credential") { id @identity_field("id") string
			keyString @identity_field("name") string }`,
			`resource x field keyString: @identity_field("name") cannot be set on a field whose name says it holds a secret`},
		{"secret word in a longer name", `x @identity("credential") { id @identity_field("id") string
			tokenLastEight @identity_field("name") string }`,
			`resource x field tokenLastEight: @identity_field("name") cannot be set on a field whose name says it holds a secret`},
		{"secret whole name", `x @identity("credential") { id @identity_field("id") string
			key @identity_field("name") string }`,
			`resource x field key: @identity_field("name") cannot be set on a field whose name says it holds a secret`},
		{"hint", `x @identity("credential") { id @identity_field("id") string
			hint @identity_field("name") string }`,
			`resource x field hint: @identity_field("name") cannot be set on a field whose name says it holds a secret`},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := schemaErr(t, c.src)
			require.Error(t, err)
			assert.Contains(t, err.Error(), c.msg)
		})
	}

	t.Run("every violation is reported in one run", func(t *testing.T) {
		err := schemaErr(t, `
			x @identity("human") { login @identity_field("name") int }
			y @identity("nope") { id @identity_field("id") string }
		`)
		require.Error(t, err)
		assert.Contains(t, err.Error(), `resource x: @identity("human") needs exactly one field`)
		assert.Contains(t, err.Error(), `resource x field login: @identity_field("name") needs a field of type string`)
		assert.Contains(t, err.Error(), `resource y: @identity("nope") is not an identity kind`)
	})

	t.Run("an alias is checked once, under its canonical id", func(t *testing.T) {
		// Aliases are bound when imports are resolved, so this one goes
		// through Resolve rather than Parse.
		ast, err := resolveFixture(t, map[string]string{
			"providers/demo/resources/demo.lr": `
option provider = "go.mondoo.com/mql/providers/demo"

alias x.person = x.user

x.user @identity("human") {
  login @identity_field("name") string
}
`,
		}, "providers/demo/resources/demo.lr")
		require.NoError(t, err)
		_, err = Schema(ast)
		require.Error(t, err)
		assert.Equal(t, 1, strings.Count(err.Error(), "found none"), err.Error())
		assert.Contains(t, err.Error(), "resource x.user:")
	})

	t.Run("a secret-shaped name that cannot hold a value is allowed", func(t *testing.T) {
		require.NoError(t, schemaErr(t, identityFixture))
	})
}
