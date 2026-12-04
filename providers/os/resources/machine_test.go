// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"syscall"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/utils/syncx"
)

const testDmiRoot = "/sys/class/dmi/id/"

// rootOnlyDmiFs refuses to open the named DMI attributes with EACCES, the way
// sysfs refuses a reader that is not root on the serials and the uuid.
type rootOnlyDmiFs struct {
	afero.Fs
	deny map[string]bool
}

func (f *rootOnlyDmiFs) Open(name string) (afero.File, error) {
	if f.deny[name] {
		return nil, &os.PathError{Op: "open", Path: name, Err: syscall.EACCES}
	}
	return f.Fs.Open(name)
}

// dmiTestConn is a Linux connection over a given filesystem. Each test uses
// its own id, because the SMBIOS manager and its data are cached per
// connection id.
type dmiTestConn struct {
	sudoTestConn
	id uint32
}

func (c *dmiTestConn) ID() uint32 { return c.id }
func (c *dmiTestConn) Asset() *inventory.Asset {
	return &inventory.Asset{Platform: &inventory.Platform{Name: "sles", Family: []string{"suse", "linux", "unix"}}}
}

// Synthetic: the DMI attributes a non-root scan sees on any Linux host, with
// made-up values; serials and uuid are root-only.
func newDmiMachineRuntime(t *testing.T, id uint32, deny []string, missing []string) *plugin.Runtime {
	t.Helper()
	mem := afero.NewMemMapFs()
	for name, content := range map[string]string{
		"sys_vendor":      "QEMU\n",
		"product_name":    "Standard PC (Q35 + ICH9, 2009)\n",
		"product_serial":  "product-secret\n",
		"product_uuid":    "1a2b3c4d-0000-0000-0000-000000000000\n",
		"board_name":      "board-name\n",
		"board_serial":    "board-secret\n",
		"chassis_serial":  "chassis-secret\n",
		"chassis_vendor":  "QEMU\n",
		"bios_vendor":     "SeaBIOS\n",
		"product_version": "pc-q35-8.1\n",
	} {
		require.NoError(t, afero.WriteFile(mem, testDmiRoot+name, []byte(content), 0o444))
	}
	for _, name := range missing {
		require.NoError(t, mem.Remove(testDmiRoot+name))
	}
	fs := &rootOnlyDmiFs{Fs: mem, deny: map[string]bool{}}
	for _, name := range deny {
		fs.deny[testDmiRoot+name] = true
	}
	return &plugin.Runtime{
		Connection: &dmiTestConn{sudoTestConn: sudoTestConn{fs: fs}, id: id},
		Resources:  &syncx.Map[plugin.Resource]{},
	}
}

var rootOnlyDmi = []string{"product_serial", "product_uuid", "board_serial", "chassis_serial"}

func newMachineSubresources(t *testing.T, runtime *plugin.Runtime) (*mqlMachineSystem, *mqlMachineBaseboard, *mqlMachineChassis) {
	t.Helper()
	sys, err := NewResource(runtime, "machine.system", map[string]*llx.RawData{})
	require.NoError(t, err)
	board, err := NewResource(runtime, "machine.baseboard", map[string]*llx.RawData{})
	require.NoError(t, err)
	chassis, err := NewResource(runtime, "machine.chassis", map[string]*llx.RawData{})
	require.NoError(t, err)
	return sys.(*mqlMachineSystem), board.(*mqlMachineBaseboard), chassis.(*mqlMachineChassis)
}

func TestMachineDmiRefusal(t *testing.T) {
	t.Run("structured errors: a refused attribute is Forbidden and names the file", func(t *testing.T) {
		withStructuredErrors(t, true)
		sys, board, chassis := newMachineSubresources(t, newDmiMachineRuntime(t, 1227701, rootOnlyDmi, nil))

		for path, v := range map[string]*plugin.TValue[string]{
			"product_serial": sys.GetSerial(),
			"product_uuid":   sys.GetUuid(),
			"board_serial":   board.GetSerial(),
			"chassis_serial": chassis.GetSerial(),
		} {
			require.Error(t, v.Error, path)
			assert.Equal(t, llx.ErrorKind_ERROR_KIND_FORBIDDEN, llx.KindOf(v.Error), path)
			assert.Contains(t, v.Error.Error(), testDmiRoot+path)
		}

		// the world-readable attributes keep their values
		product := sys.GetProduct()
		require.NoError(t, product.Error)
		assert.Equal(t, "Standard PC (Q35 + ICH9, 2009)", product.Data)
		boardProduct := board.GetProduct()
		require.NoError(t, boardProduct.Error)
		assert.Equal(t, "board-name", boardProduct.Data)
		chassisVendor := chassis.GetManufacturer()
		require.NoError(t, chassisVendor.Error)
		assert.Equal(t, "QEMU", chassisVendor.Data)
	})

	t.Run("v13 behavior: a refused attribute stays empty", func(t *testing.T) {
		withStructuredErrors(t, false)
		sys, board, chassis := newMachineSubresources(t, newDmiMachineRuntime(t, 1227702, rootOnlyDmi, nil))

		for name, v := range map[string]*plugin.TValue[string]{
			"product_serial": sys.GetSerial(),
			"product_uuid":   sys.GetUuid(),
			"board_serial":   board.GetSerial(),
			"chassis_serial": chassis.GetSerial(),
		} {
			require.NoError(t, v.Error, name)
			assert.Equal(t, "", v.Data, name)
		}
		assert.Equal(t, "Standard PC (Q35 + ICH9, 2009)", sys.GetProduct().Data)
	})

	t.Run("readable attributes are read", func(t *testing.T) {
		withStructuredErrors(t, true)
		sys, board, chassis := newMachineSubresources(t, newDmiMachineRuntime(t, 1227703, nil, nil))

		serial := sys.GetSerial()
		require.NoError(t, serial.Error)
		assert.Equal(t, "product-secret", serial.Data)
		uuid := sys.GetUuid()
		require.NoError(t, uuid.Error)
		assert.Equal(t, "1a2b3c4d-0000-0000-0000-000000000000", uuid.Data)
		assert.Equal(t, "board-secret", board.GetSerial().Data)
		assert.Equal(t, "chassis-secret", chassis.GetSerial().Data)
	})

	t.Run("an attribute the firmware does not export stays empty", func(t *testing.T) {
		withStructuredErrors(t, true)
		sys, _, _ := newMachineSubresources(t, newDmiMachineRuntime(t, 1227704, nil, []string{"product_serial"}))

		serial := sys.GetSerial()
		require.NoError(t, serial.Error)
		assert.Equal(t, "", serial.Data)
	})
}
