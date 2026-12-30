// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net"
	"strings"
	"testing"

	"github.com/go-routeros/routeros/v3/proto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/mikrotik/connection"
	"go.mondoo.com/mql/utils/syncx"
)

func TestBridgeArgsAutoMtu(t *testing.T) {
	// Measured: RouterOS 7.23.2 CHR bridge br-lab, which reports mtu=auto and
	// actual-mtu=1500 (testdata/live/interface-bridge.json)
	args := bridgeArgs(liveRows(t, "interface-bridge.json")[0])

	assert.Nil(t, args["mtu"].Value)
	assert.Equal(t, int64(1500), args["actualMtu"].Value)
}

// fakeDevice answers RouterOS API print commands from a set of menus. A menu
// in neither map does not exist on the device; one in traps fails with that
// message.
type fakeDevice struct {
	menus map[string][]map[string]string
	traps map[string]string
}

func (d fakeDevice) answer(w proto.Writer, command string) error {
	send := func(words ...string) error {
		w.BeginSentence()
		for _, word := range words {
			w.WriteWord(word)
		}
		return w.EndSentence()
	}
	menu := strings.TrimSuffix(command, "/print")
	rows, known := d.menus[menu]
	trap := d.traps[menu]
	if trap == "" && !known && command != "/login" {
		trap = "no such command prefix"
	}
	if trap != "" {
		if err := send("!trap", "=message="+trap); err != nil {
			return err
		}
	}
	for _, row := range rows {
		words := []string{"!re"}
		for k, v := range row {
			words = append(words, "="+k+"="+v)
		}
		if err := send(words...); err != nil {
			return err
		}
	}
	return send("!done")
}

// mikrotikOn connects to a fake device over the RouterOS API protocol.
func mikrotikOn(t *testing.T, device fakeDevice) *mqlMikrotik {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { listener.Close() })
	go func() {
		client, err := listener.Accept()
		if err != nil {
			return
		}
		defer client.Close()
		r, w := proto.NewReader(client), proto.NewWriter(client)
		for {
			sentence, err := r.ReadSentence()
			if err != nil || device.answer(w, sentence.Word) != nil {
				return
			}
		}
	}()

	host, port, err := net.SplitHostPort(listener.Addr().String())
	require.NoError(t, err)
	conn, err := connection.NewMikrotikConnection(1, &inventory.Asset{}, &inventory.Config{
		Host:    host,
		// the fake device speaks the RouterOS API without TLS
		Options: map[string]string{"port": port, connection.OptionPlaintext: "true"},
	})
	require.NoError(t, err)
	t.Cleanup(conn.Close)

	runtime := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}
	res, err := CreateResource(runtime, "mikrotik", map[string]*llx.RawData{})
	require.NoError(t, err)
	return res.(*mqlMikrotik)
}

// interfaceListMenus has the interface list rows of a real device.
//
// Measured: RouterOS CHR 7.25.3 arm64 under qemu, 2026-12-23. WAN holds ether1
// and a disabled ether2, LAN holds br-lan and a bridge deleted after it was
// added, MGMT includes LAN and static and excludes WAN.
func interfaceListMenus(t *testing.T) map[string][]map[string]string {
	t.Helper()
	return map[string][]map[string]string{
		"/interface": {
			{".id": "*2", "name": "ether1", "type": "ether"},
			{".id": "*3", "name": "ether2", "type": "ether"},
			{".id": "*5", "name": "br-lan", "type": "bridge"},
		},
		"/interface/list":        liveRows(t, "interface-list.json"),
		"/interface/list/member": liveRows(t, "interface-list-member.json"),
	}
}

func interfaceListsOf(t *testing.T, device fakeDevice) map[string]*mqlMikrotikInterfaceList {
	t.Helper()
	lists := mikrotikOn(t, device).GetInterfaceLists()
	require.NoError(t, lists.Error)
	res := map[string]*mqlMikrotikInterfaceList{}
	for _, l := range lists.Data {
		list := l.(*mqlMikrotikInterfaceList)
		res[list.Name.Data] = list
	}
	return res
}

func interfaceListNames(t *testing.T, field *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, field.Error)
	assert.False(t, field.IsNull())
	names := []string{}
	for _, l := range field.Data {
		names = append(names, l.(*mqlMikrotikInterfaceList).Name.Data)
	}
	return names
}

func TestInterfaceLists(t *testing.T) {
	lists := interfaceListsOf(t, fakeDevice{menus: interfaceListMenus(t)})
	require.Len(t, lists, 7)

	for _, name := range []string{"all", "none", "dynamic", "static"} {
		assert.True(t, lists[name].Builtin.Data, name)
	}
	assert.Equal(t, "contains all interfaces", lists["all"].Comment.Data)
	assert.False(t, lists["WAN"].Builtin.Data)
	assert.False(t, lists["WAN"].Builtin.IsNull())
	assert.False(t, lists["WAN"].Dynamic.IsNull())
	assert.Equal(t, "uplink", lists["WAN"].Comment.Data)

	assert.Equal(t, []string{"LAN", "static"}, interfaceListNames(t, lists["MGMT"].GetIncludedLists()))
	assert.Equal(t, []string{"WAN"}, interfaceListNames(t, lists["MGMT"].GetExcludedLists()))
	assert.Empty(t, interfaceListNames(t, lists["WAN"].GetIncludedLists()))
}

func TestInterfaceListMembers(t *testing.T) {
	lists := interfaceListsOf(t, fakeDevice{menus: interfaceListMenus(t)})

	wan := lists["WAN"].GetMembers()
	require.NoError(t, wan.Error)
	require.Len(t, wan.Data, 2)

	ether1 := wan.Data[0].(*mqlMikrotikInterfaceListMember)
	assert.Equal(t, "ether1", ether1.GetInterface().Data.Name.Data)
	assert.Equal(t, "uplink", ether1.Comment.Data)
	assert.False(t, ether1.Disabled.Data)
	assert.False(t, ether1.Dynamic.IsNull())

	ether2 := wan.Data[1].(*mqlMikrotikInterfaceListMember)
	assert.Equal(t, "ether2", ether2.GetInterface().Data.Name.Data)
	assert.True(t, ether2.Disabled.Data)

	// the entry of a deleted bridge stays, its interface is null
	lan := lists["LAN"].GetMembers()
	require.Len(t, lan.Data, 2)
	assert.Equal(t, "br-lan", lan.Data[0].(*mqlMikrotikInterfaceListMember).GetInterface().Data.Name.Data)
	gone := lan.Data[1].(*mqlMikrotikInterfaceListMember).GetInterface()
	require.NoError(t, gone.Error)
	assert.True(t, gone.IsNull())

	// included lists do not add entries of their own
	mgmt := lists["MGMT"].GetMembers()
	require.NoError(t, mgmt.Error)
	assert.False(t, mgmt.IsNull())
	assert.Empty(t, mgmt.Data)
}

// Synthetic: a release that does not report these attributes; no target showed
// this.
func TestInterfaceListsUnreportedAttributes(t *testing.T) {
	lists := interfaceListsOf(t, fakeDevice{menus: map[string][]map[string]string{
		"/interface/list":        {{".id": "*2000010", "name": "WAN"}},
		"/interface/list/member": {{".id": "*1", "list": "WAN", "interface": "ether1"}},
	}})
	wan := lists["WAN"]
	assert.True(t, wan.Builtin.IsNull())
	assert.True(t, wan.GetIncludedLists().IsNull())
	assert.True(t, wan.GetExcludedLists().IsNull())

	members := wan.GetMembers()
	require.Len(t, members.Data, 1)
	assert.True(t, members.Data[0].(*mqlMikrotikInterfaceListMember).Disabled.IsNull())
}

func TestInterfaceListsUnresolvedReference(t *testing.T) {
	lists := interfaceListsOf(t, fakeDevice{menus: map[string][]map[string]string{
		"/interface/list": {
			{".id": "*2000011", "name": "LAN", "include": "", "exclude": ""},
			// Measured: RouterOS CHR 7.25.3 arm64 under qemu, 2026-12-23, after
			// deleting the first of the two included lists.
			{".id": "*2000014", "name": "USES", "include": "*2000013,LAN", "exclude": ""},
			// Synthetic: a name missing from the menu; no target showed this.
			{".id": "*2000015", "name": "BROKEN", "include": "LAN,gone", "exclude": ""},
		},
	}})
	assert.Equal(t, []string{"LAN"}, interfaceListNames(t, lists["USES"].GetIncludedLists()))

	broken := lists["BROKEN"].GetIncludedLists()
	assert.ErrorIs(t, broken.Error, llx.ErrNotFound)
	assert.ErrorContains(t, broken.Error, "gone")
}

// Synthetic: RouterOS releases before interface lists have neither menu. The
// message is the one 7.25.3 returns for a menu that does not exist.
func TestInterfaceListsMenuMissing(t *testing.T) {
	assert.Empty(t, interfaceListsOf(t, fakeDevice{}))
}

// A refused read is an error, never an empty list. Measured: the message a
// user whose group lacks the read policy gets for both list menus on RouterOS
// CHR 7.25.3 arm64 under qemu, 2026-12-23.
func TestInterfaceListsRefused(t *testing.T) {
	const denied = "not enough permissions (9)"

	lists := mikrotikOn(t, fakeDevice{traps: map[string]string{"/interface/list": denied}}).GetInterfaceLists()
	assert.ErrorContains(t, lists.Error, denied)

	menus := interfaceListMenus(t)
	delete(menus, "/interface/list/member")
	members := interfaceListsOf(t, fakeDevice{
		menus: menus,
		traps: map[string]string{"/interface/list/member": denied},
	})["WAN"].GetMembers()
	assert.ErrorContains(t, members.Error, denied)

	menus = interfaceListMenus(t)
	delete(menus, "/interface")
	wan := interfaceListsOf(t, fakeDevice{
		menus: menus,
		traps: map[string]string{"/interface": denied},
	})["WAN"].GetMembers()
	require.NoError(t, wan.Error)
	iface := wan.Data[0].(*mqlMikrotikInterfaceListMember).GetInterface()
	assert.ErrorContains(t, iface.Error, denied)
}
