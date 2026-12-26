// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

func newNetworkFilesResource(t *testing.T, fs afero.Fs, pf *inventory.Platform) *mqlNetwork {
	t.Helper()
	rt := memFSRuntimeOn(t, fs, pf)
	res, err := CreateResource(rt, "network", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlNetwork)
}

func readNetdbFixture(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile("netdb/testdata/" + name)
	require.NoError(t, err)
	return data
}

func TestNetworkHosts(t *testing.T) {
	mem := afero.NewMemMapFs()
	// Measured: Docker's /etc/hosts in alpine:3.20, 2026-12-23. Synthetic:
	// the zoned link-local line and the duplicate address, which no target
	// showed.
	writeMemFSFile(t, mem, "/etc/hosts", append(readNetdbFixture(t, "docker.hosts"),
		[]byte("fe80::1%eth0 router\n127.0.0.1 other\n")...))
	n := newNetworkFilesResource(t, mem, debianPlatform)

	hosts := n.GetHosts()
	require.NoError(t, hosts.Error)
	list := hosts.Data.GetList()
	require.NoError(t, list.Error)

	require.Len(t, list.Data, 4)
	got := []string{}
	for _, x := range list.Data {
		h := x.(*mqlNetworkHost)
		got = append(got, h.Address.Data.String()+" "+h.Name.Data)
	}
	// the two 127.0.0.1 lines stay two entries
	assert.Equal(t, []string{"127.0.0.1 localhost", "172.17.0.2 95eaf3a39879", "fe80::1 router", "127.0.0.1 other"}, got)

	f := hosts.Data.GetFile()
	require.NoError(t, f.Error)
	assert.Equal(t, "/etc/hosts", f.Data.Path.Data)
}

func TestNetworkServicesAndProtocols(t *testing.T) {
	// Measured: debian:12 ships neither file; the lists are empty, not an
	// error.
	t.Run("absent", func(t *testing.T) {
		n := newNetworkFilesResource(t, afero.NewMemMapFs(), debianPlatform)
		services := n.GetServices()
		require.NoError(t, services.Error)
		list := services.Data.GetList()
		require.NoError(t, list.Error)
		assert.Empty(t, list.Data)

		protocols := n.GetProtocols()
		require.NoError(t, protocols.Error)
		plist := protocols.Data.GetList()
		require.NoError(t, plist.Error)
		assert.Empty(t, plist.Data)
	})

	// Measured: netbase 6.4 /etc/services and /etc/protocols; getent lists
	// 318 services and 57 protocols from them.
	t.Run("netbase", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/services", readNetdbFixture(t, "netbase6.4.services"))
		writeMemFSFile(t, mem, "/etc/protocols", readNetdbFixture(t, "netbase6.4.protocols"))
		n := newNetworkFilesResource(t, mem, debianPlatform)

		list := n.GetServices().Data.GetList()
		require.NoError(t, list.Error)
		require.Len(t, list.Data, 318)
		// domain is registered for tcp and udp: two entries, not one
		domain := []string{}
		for _, x := range list.Data {
			s := x.(*mqlNetworkService)
			if s.Name.Data == "domain" {
				domain = append(domain, s.Protocol.Data)
				assert.Equal(t, int64(53), s.Port.Data)
			}
		}
		assert.Equal(t, []string{"tcp", "udp"}, domain)

		plist := n.GetProtocols().Data.GetList()
		require.NoError(t, plist.Error)
		require.Len(t, plist.Data, 57)
	})

	// Synthetic: an unreadable file is an error, never an empty list.
	t.Run("unreadable", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/services", []byte("ssh 22/tcp\n"))
		n := newNetworkFilesResource(t, &denyFs{Fs: mem, deny: "/etc/services"}, debianPlatform)
		list := n.GetServices().Data.GetList()
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(list.Error))
	})
}

func TestNetworkResolver(t *testing.T) {
	// Measured: Docker's /etc/resolv.conf in alpine:3.20, 2026-12-23.
	t.Run("docker", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/resolv.conf", readNetdbFixture(t, "docker.resolv.conf"))
		n := newNetworkFilesResource(t, mem, debianPlatform)
		r := n.GetResolver()
		require.NoError(t, r.Error)
		assert.Equal(t, []any{"203.0.113.53", "10.255.255.53"}, r.Data.Nameservers.Data)
		assert.Equal(t, map[string]any{"timeout": "2", "attempts": "3"}, r.Data.Options.Data)
		assert.Empty(t, r.Data.SearchDomains.Data)
	})

	// Synthetic: no resolv.conf is a null resolver.
	t.Run("absent", func(t *testing.T) {
		n := newNetworkFilesResource(t, afero.NewMemMapFs(), debianPlatform)
		r := n.GetResolver()
		require.NoError(t, r.Error)
		assert.True(t, r.IsNull())
	})

	// Synthetic: an unreadable resolv.conf is an error.
	t.Run("unreadable", func(t *testing.T) {
		mem := afero.NewMemMapFs()
		writeMemFSFile(t, mem, "/etc/resolv.conf", []byte("nameserver 1.1.1.1\n"))
		n := newNetworkFilesResource(t, &denyFs{Fs: mem, deny: "/etc/resolv.conf"}, debianPlatform)
		assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(n.GetResolver().Error))
	})
}

// Synthetic: Windows keeps these files elsewhere; the fields are null, not
// empty, even when a file exists at the Unix path.
func TestNetworkFilesNullOnWindows(t *testing.T) {
	mem := afero.NewMemMapFs()
	writeMemFSFile(t, mem, "/etc/hosts", []byte("127.0.0.1 localhost\n"))
	n := newNetworkFilesResource(t, mem, &inventory.Platform{Name: "windows", Family: []string{"windows", "os"}})
	for name, v := range map[string]interface{ IsNull() bool }{
		"hosts":     ptrIsNull(n.GetHosts()),
		"services":  ptrIsNull(n.GetServices()),
		"protocols": ptrIsNull(n.GetProtocols()),
		"resolver":  ptrIsNull(n.GetResolver()),
	} {
		assert.True(t, v.IsNull(), name)
	}
}

type nullable[T any] struct{ v *plugin.TValue[T] }

func (n nullable[T]) IsNull() bool { return n.v.Error == nil && n.v.IsNull() }

func ptrIsNull[T any](v *plugin.TValue[T]) nullable[T] { return nullable[T]{v} }
