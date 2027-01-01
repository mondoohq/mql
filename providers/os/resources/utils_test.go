// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"os"
	"sync/atomic"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

// countingFs counts the files a resource looks at.
type countingFs struct {
	afero.Fs
	calls atomic.Int64
}

func (c *countingFs) Stat(name string) (os.FileInfo, error) {
	c.calls.Add(1)
	return c.Fs.Stat(name)
}

func (c *countingFs) Open(name string) (afero.File, error) {
	c.calls.Add(1)
	return c.Fs.Open(name)
}

// Synthetic: a host with and without the product. Each query on a resource
// calls NewResource, and only the first may search the host.
func TestDiscoveredResourceSearchesOnce(t *testing.T) {
	for name, file := range map[string]string{
		"mysql.conf":   "/etc/mysql/my.cnf",
		"mariadb.conf": "/etc/mysql/mariadb.cnf",
		"tomcat":       "/usr/share/tomcat9/lib/catalina.jar",
	} {
		for _, installed := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/installed=%v", name, installed), func(t *testing.T) {
				mockFS := &countingFs{Fs: afero.NewMemMapFs()}
				if installed {
					writeMemFSFile(t, mockFS.Fs, file, []byte("[mysqld]\nport=3307\n"))
				}
				rt := memFSRuntimeOn(t, mockFS, &inventory.Platform{Name: "debian", Family: []string{"debian", "linux", "unix", "os"}})

				first, err := NewResource(rt, name, map[string]*llx.RawData{})
				require.NoError(t, err)
				searched := mockFS.calls.Load()
				require.NotZero(t, searched)

				second, err := NewResource(rt, name, map[string]*llx.RawData{})
				require.NoError(t, err)
				assert.Same(t, first, second)
				assert.Equal(t, searched, mockFS.calls.Load(), "the second query searched again")
			})
		}
	}
}
