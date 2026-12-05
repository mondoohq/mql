// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

// References that normalize to the same name are separate resources, each
// reporting the reference it was asked for.
func TestContainerImageIsKeyedByReference(t *testing.T) {
	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	refs := []string{
		"alpine",
		"docker.io/library/alpine:latest",
		"index.docker.io/library/alpine",
	}
	for _, ref := range refs {
		_, res, err := initContainerImage(runtime, map[string]*llx.RawData{
			"reference": llx.StringData(ref),
		})
		require.NoError(t, err)
		img := res.(*mqlContainerImage)
		assert.Equal(t, ref, img.Reference.Data)
		assert.Equal(t, "index.docker.io/library/alpine:latest", img.Name.Data)
	}
}

func TestResolveContainerID(t *testing.T) {
	idOf := func(s string) string { return s }
	// Synthetic: ids shaped like engine ids; the rule matters, not the values.
	ids := []string{
		"sha256:d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927",
		"sha256:db0c453ec2f712af2dd84861feb7ac1d3a082f21ca08a8dde52d5d1e1bf69e91",
		"sha256:1c3ba173e3fb1617630b113a9388a568220cb505b52e5b356d637105925ea999",
		// the same image again, as an engine lists it once per tag
		"sha256:1c3ba173e3fb1617630b113a9388a568220cb505b52e5b356d637105925ea999",
	}

	cases := []struct {
		name     string
		id       string
		want     string
		err      string
		notFound bool
	}{
		{name: "full id", id: ids[0], want: ids[0]},
		{name: "full id without algorithm", id: "d2482869a6b838d3b4c9cad0c8085c06277909482771eb525d298fc3a7d07927", want: ids[0]},
		{name: "short id", id: "d2482869a6b8", want: ids[0]},
		{name: "short id with algorithm", id: "sha256:d2482869a6b8", want: ids[0]},
		{name: "duplicates count once", id: "1c3b", want: ids[2]},
		{name: "ambiguous prefix", id: "d", err: `docker.image id "d" is ambiguous, 2 ids start with it`},
		{name: "ambiguous prefix with algorithm", id: "sha256:d", err: `docker.image id "sha256:d" is ambiguous, 2 ids start with it`},
		{name: "no match", id: "ffff", err: `docker.image with id "ffff" not found`, notFound: true},
		{name: "empty", id: "", err: "cannot look for a docker.image with an empty id"},
		{name: "algorithm only", id: "sha256:", err: "cannot look for a docker.image with an empty id"},
	}
	for _, kase := range cases {
		t.Run(kase.name, func(t *testing.T) {
			got, err := resolveContainerID("docker.image", kase.id, ids, idOf)
			if kase.err != "" {
				require.EqualError(t, err, kase.err)
				assert.Equal(t, kase.notFound, errors.Is(err, llx.ErrNotFound), "not found kind")
				return
			}
			require.NoError(t, err)
			assert.Equal(t, kase.want, got)
		})
	}
}

// An exact id wins over a longer id it is the start of. Engine ids all have
// the same length, so this only shows up for ids of mixed length.
func TestResolveContainerIDExactWins(t *testing.T) {
	// Synthetic: ids of mixed length; no engine showed this.
	ids := []string{"abcdef", "abc", "abcxyz"}
	got, err := resolveContainerID("podman.pod", "abc", ids, func(s string) string { return s })
	require.NoError(t, err)
	assert.Equal(t, "abc", got)
}
