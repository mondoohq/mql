// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package recording

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func TestCreateLookupKey(t *testing.T) {
	const sep = "\x1e\x1e"

	t.Run("no arguments", func(t *testing.T) {
		key, ok := CreateLookupKey("sshd.config", nil)
		require.True(t, ok)
		assert.Equal(t, "sshd.config"+sep, key)
	})

	t.Run("arguments are ordered by name and carry their length", func(t *testing.T) {
		key, ok := CreateLookupKey("files.find", map[string]*llx.Primitive{
			"type":        llx.StringPrimitive("file"),
			"from":        llx.StringPrimitive("/etc"),
			"xdev":        llx.BoolPrimitive(false),
			"permissions": llx.IntPrimitive(420),
		})
		require.True(t, ok)
		assert.Equal(t, "files.find"+sep+"from=s4:/etc,permissions=i3:420,type=s4:file,xdev=b5:false", key)
	})

	t.Run("a value may hold the characters of the format", func(t *testing.T) {
		a, ok := CreateLookupKey("command", map[string]*llx.Primitive{"command": llx.StringPrimitive("a,b=s1:x")})
		require.True(t, ok)
		b, ok := CreateLookupKey("command", map[string]*llx.Primitive{"command": llx.StringPrimitive("a"), "b": llx.StringPrimitive("x")})
		require.True(t, ok)
		assert.NotEqual(t, a, b)
		assert.Equal(t, "command"+sep+"command=s8:a,b=s1:x", a)
	})

	t.Run("the length counts bytes", func(t *testing.T) {
		key, ok := CreateLookupKey("file", map[string]*llx.Primitive{"path": llx.StringPrimitive("/é")})
		require.True(t, ok)
		assert.Equal(t, "file"+sep+"path=s3:/é", key)
	})

	t.Run("other argument types have no key", func(t *testing.T) {
		for name, arg := range map[string]*llx.Primitive{
			"float": llx.FloatPrimitive(1.5),
			"null":  llx.NilPrimitive,
			"list":  llx.ArrayPrimitive([]*llx.Primitive{llx.StringPrimitive("a")}, "\a"),
			"nil":   nil,
		} {
			_, ok := CreateLookupKey("x", map[string]*llx.Primitive{"a": arg})
			assert.False(t, ok, name)
		}
	})
}

func TestAddDataKeepsWhatACreateProduced(t *testing.T) {
	const sep = "\x1e\x1e"
	newRecording := func() *recording { return newTestRecording(t, "asset", []string{"pid-1"}, 1) }
	create := func(r *recording, resource, id string, args map[string]*llx.Primitive, known bool) {
		r.AddData(llx.AddDataReq{ConnectionID: 1, Resource: resource, ResourceID: id, Create: true, CreateArgs: args, CreateOnly: known})
	}

	t.Run("each call has its own entry", func(t *testing.T) {
		r := newRecording()
		create(r, "sshd.config", "/etc/ssh/sshd_config", nil, false)
		create(r, "sshd.config", "/etc/ssh/custom", map[string]*llx.Primitive{"path": llx.StringPrimitive("/etc/ssh/custom")}, false)

		lookups := r.Assets[0].IdsLookup
		assert.Equal(t, "/etc/ssh/sshd_config", lookups["sshd.config"+sep])
		assert.Equal(t, "/etc/ssh/custom", lookups["sshd.config"+sep+"path=s15:/etc/ssh/custom"])
		// A later call with arguments does not change what the call without
		// arguments produced.
		assert.Equal(t, "/etc/ssh/sshd_config", lookups["sshd.config"+sep])
	})

	t.Run("a resource that is recorded already still gets its entry", func(t *testing.T) {
		r := newRecording()
		create(r, "file", "/etc/hosts", map[string]*llx.Primitive{"path": llx.StringPrimitive("/etc/hosts")}, false)
		// The same file again, through a resource whose default is this path.
		create(r, "file", "/etc/hosts", nil, true)

		lookups := r.Assets[0].IdsLookup
		assert.Equal(t, "/etc/hosts", lookups["file"+sep+"path=s10:/etc/hosts"])
		assert.Equal(t, "/etc/hosts", lookups["file"+sep])
		assert.Len(t, r.Assets[0].resources, 1)
	})

	t.Run("a create that only notes the call adds no resource", func(t *testing.T) {
		r := newRecording()
		create(r, "os", "", nil, true)

		assert.Empty(t, r.Assets[0].resources)
		id, ok := r.Assets[0].IdsLookup["os"+sep]
		assert.True(t, ok, "a resource without an id has an entry too")
		assert.Empty(t, id)
	})

	t.Run("the lookup by requested id is unchanged", func(t *testing.T) {
		r := newRecording()
		create(r, "python", "python", nil, false)

		lookups := r.Assets[0].IdsLookup
		assert.Equal(t, "python", lookups["python\x1e"], "a request with no id still resolves to the resource")
		assert.Equal(t, "python", lookups["python"+sep])

		_, ok := r.GetResource(llx.AssetRecordingLookup{ConnectionId: 1}, "python", "")
		require.True(t, ok)
	})

	t.Run("the entries are exported with the resources", func(t *testing.T) {
		r := newRecording()
		create(r, "sshd.config", "/etc/ssh/sshd_config", nil, false)

		resources, ok := r.GetAssetData("asset")
		require.True(t, ok)
		entry, ok := resources["mql/internal-lookup-id\x1esshd.config"+sep]
		require.True(t, ok)
		assert.Equal(t, "sshd.config"+sep, entry.Id)
		assert.Equal(t, "/etc/ssh/sshd_config", entry.Fields["value"].RawData().Value)
	})
}
