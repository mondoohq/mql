// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/utils/syncx"
)

func TestParseBlockEntries(t *testing.T) {
	data := `{"blockdevices": [
			 {
					"name": "loop0",
					"fstype": "squashfs",
					"fsver": "4.0",
					"label": null,
					"uuid": null,
					"fsavail": "0",
					"fsuse%": "100%",
					"mountpoints": [
							"/var/lib/snapd/snap/core/10577"
					]
			 },{
					"name": "sda",
					"fstype": "btrfs",
					"fsver": null,
					"label": "storage01",
					"uuid": "6060df9a-7e53-439c-9189-ba9657161fd4",
					"fsavail": "764.8G",
					"fsuse%": "80%",
					"mountpoints": [
							"/data"
					]
			 },{
					"name": "sdb",
					"fstype": "btrfs",
					"fsver": null,
					"label": "storage01",
					"uuid": "6060df9a-7e53-439c-9189-ba9657161fd4",
					"fsavail": null,
					"fsuse%": null,
					"mountpoints": [
							null
					]
			 },{
					"name": "sdc",
					"fstype": null,
					"fsver": null,
					"label": null,
					"uuid": null,
					"fsavail": null,
					"fsuse%": null,
					"mountpoints": [
							null
					],
					"children": [
						 {
								"name": "sdc1",
								"fstype": "vfat",
								"fsver": "FAT32",
								"label": null,
								"uuid": "0EC7-F4C1",
								"fsavail": "193.5M",
								"fsuse%": "62%",
								"mountpoints": [
										"/boot"
								]
						 },{
								"name": "sdc2",
								"fstype": "ext4",
								"fsver": "1.0",
								"label": null,
								"uuid": "6c44ec5a-4727-47d4-b485-81cff72b207e",
								"fsavail": "80.2G",
								"fsuse%": "77%",
								"mountpoints": [
										"/"
								]
						 }
					]
			 },{
					"name": "sdd",
					"fstype": "btrfs",
					"fsver": null,
					"label": "storage01",
					"uuid": "6060df9a-7e53-439c-9189-ba9657161fd4",
					"fsavail": null,
					"fsuse%": null,
					"mountpoints": [
							null
					]
			 }
		]
 }`
	devices, err := parseBlockEntries([]byte(data))
	assert.Nil(t, err)
	assert.Equal(t, 5, len(devices.Blockdevices))
	assert.Equal(t, []blockdevice{{
		Name:        "loop0",
		Fstype:      "squashfs",
		Label:       "",
		Uuid:        "",
		Mountpoints: []any{"/var/lib/snapd/snap/core/10577"},
	}, {
		Name:        "sda",
		Fstype:      "btrfs",
		Label:       "storage01",
		Uuid:        "6060df9a-7e53-439c-9189-ba9657161fd4",
		Mountpoints: []any{"/data"},
	}, {
		Name:        "sdb",
		Fstype:      "btrfs",
		Label:       "storage01",
		Uuid:        "6060df9a-7e53-439c-9189-ba9657161fd4",
		Mountpoints: nil,
	}, {
		Name:        "sdc",
		Fstype:      "",
		Label:       "",
		Uuid:        "",
		Mountpoints: nil,
		Children: []blockdevice{{
			Name:        "sdc1",
			Fstype:      "vfat",
			Label:       "",
			Uuid:        "0EC7-F4C1",
			Mountpoints: []any{"/boot"},
		}, {
			Name:        "sdc2",
			Fstype:      "ext4",
			Label:       "",
			Uuid:        "6c44ec5a-4727-47d4-b485-81cff72b207e",
			Mountpoints: []any{"/"},
		}},
	}, {
		Name:        "sdd",
		Fstype:      "btrfs",
		Label:       "storage01",
		Uuid:        "6060df9a-7e53-439c-9189-ba9657161fd4",
		Mountpoints: nil,
	}}, devices.Blockdevices)

	data = `{
		"blockdevices": [
			 {"name": "xvda", "fstype": null, "label": null, "uuid": null, "mountpoint": null,
					"children": [
						 {"name": "xvda1", "fstype": "xfs", "label": "/", "uuid": "e6c06bf4-70a3-4524-84fa-35484afc0d19", "mountpoint": "/"}
					]
			 }
		]
 }`
	devices, err = parseBlockEntries([]byte(data))
	assert.Nil(t, err)
	assert.Equal(t, len(devices.Blockdevices), 1)
	assert.Equal(t, devices.Blockdevices, []blockdevice{{
		Name:       "xvda",
		Mountpoint: "",
		Children: []blockdevice{{
			Name:        "xvda1",
			Fstype:      "xfs",
			Label:       "/",
			Uuid:        "e6c06bf4-70a3-4524-84fa-35484afc0d19",
			Mountpoint:  "/",
			Mountpoints: []any{"/"},
			// An lsblk without MOUNTPOINTS: the mount table is read for
			// the rest of this device's mounts.
			singleMountpoint: true,
		}},
	}})
}

func TestParseBlockEntriesEmpty(t *testing.T) {
	devices, err := parseBlockEntries([]byte(`{"blockdevices": []}`))
	assert.Nil(t, err)
	assert.Empty(t, devices.Blockdevices)
	assert.Empty(t, buildBlockTopology(devices.Blockdevices).filesystemNodes())
}

func TestFilesystemDevices(t *testing.T) {
	tests := []struct {
		name string
		data string
		// expected device names, in the order they are emitted
		expected []string
	}{
		{
			// The root filesystem sits directly on an unpartitioned disk, so
			// lsblk reports a single device with no children at all. Alpine
			// 3.23.5 on EC2, util-linux lsblk 2.41.4.
			name:     "filesystem on the whole disk",
			data:     `{"blockdevices":[{"name":"nvme0n1","fstype":null,"fsavail":"17.1G","mountpoints":["/"]}]}`,
			expected: []string{"nvme0n1"},
		},
		{
			// The disk only carries a partition table, so it is skipped in
			// favor of the partition that holds the filesystem.
			name: "filesystem on a partition",
			data: `{"blockdevices":[
				{"name":"nvme0n1","fstype":null,"mountpoints":[null],"children":[
					{"name":"nvme0n1p1","fstype":"ext4","uuid":"6c44ec5a-4727-47d4-b485-81cff72b207e","mountpoints":["/"]}
				]}
			]}`,
			expected: []string{"nvme0n1p1"},
		},
		{
			// disk -> partition -> crypt -> lvm. Every stacking member reports
			// an fstype of its own, and the leaf volumes hold the filesystems.
			name: "stacked luks and lvm volumes",
			data: `{"blockdevices":[
				{"name":"sda","fstype":null,"mountpoints":[null],"children":[
					{"name":"sda1","fstype":"vfat","mountpoints":["/boot"]},
					{"name":"sda2","fstype":"crypto_LUKS","mountpoints":[null],"children":[
						{"name":"cryptroot","fstype":"LVM2_member","mountpoints":[null],"children":[
							{"name":"vg-root","fstype":"ext4","mountpoints":["/"]},
							{"name":"vg-swap","fstype":"swap","mountpoints":["[SWAP]"]}
						]}
					]}
				]}
			]}`,
			expected: []string{"sda1", "sda2", "cryptroot", "vg-root", "vg-swap"},
		},
		{
			name:     "no block devices",
			data:     `{"blockdevices":[]}`,
			expected: []string{},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			devices, err := parseBlockEntries([]byte(test.data))
			assert.Nil(t, err)

			names := []string{}
			for _, n := range buildBlockTopology(devices.Blockdevices).filesystemNodes() {
				names = append(names, n.dev.Name)
			}
			assert.Equal(t, test.expected, names)
		})
	}
}

func TestFilesystemDevicesWholeDiskMountpoint(t *testing.T) {
	data := `{"blockdevices":[{"name":"nvme0n1","fstype":null,"fsavail":"17.1G","mountpoints":["/"]}]}`

	devices, err := parseBlockEntries([]byte(data))
	assert.Nil(t, err)

	entries := buildBlockTopology(devices.Blockdevices).filesystemNodes()
	assert.Equal(t, 1, len(entries))
	assert.Equal(t, "nvme0n1", entries[0].dev.Name)
	assert.Equal(t, []any{"/"}, entries[0].dev.Mountpoints)
}

func TestFilesystemDevicesMixedTopLevel(t *testing.T) {
	// Unpartitioned data disks alongside a partitioned system disk: the data
	// disks are emitted, the partition table holder is not.
	data := `{"blockdevices":[
		{"name":"loop0","fstype":"squashfs","mountpoints":["/var/lib/snapd/snap/core/10577"]},
		{"name":"sda","fstype":"btrfs","label":"storage01","mountpoints":["/data"]},
		{"name":"sdb","fstype":"btrfs","label":"storage01","mountpoints":[null]},
		{"name":"sdc","fstype":null,"mountpoints":[null],"children":[
			{"name":"sdc1","fstype":"vfat","mountpoints":["/boot"]},
			{"name":"sdc2","fstype":"ext4","mountpoints":["/"]}
		]}
	]}`

	devices, err := parseBlockEntries([]byte(data))
	assert.Nil(t, err)

	names := []string{}
	for _, n := range buildBlockTopology(devices.Blockdevices).filesystemNodes() {
		names = append(names, n.dev.Name)
	}
	assert.Equal(t, []string{"loop0", "sda", "sdb", "sdc1", "sdc2"}, names)
}

func TestNormalizeMountpointsNested(t *testing.T) {
	// The single-mountpoint form has to be reconciled at every level of the
	// tree, not just for the direct children of a disk.
	data := `{"blockdevices":[
		{"name":"sda","fstype":null,"mountpoint":null,"children":[
			{"name":"sda1","fstype":"LVM2_member","mountpoint":null,"children":[
				{"name":"vg-root","fstype":"xfs","mountpoint":"/"}
			]}
		]}
	]}`

	devices, err := parseBlockEntries([]byte(data))
	assert.Nil(t, err)
	assert.Empty(t, devices.Blockdevices[0].Mountpoints)
	assert.Empty(t, devices.Blockdevices[0].Children[0].Mountpoints)
	assert.Equal(t, []any{"/"}, devices.Blockdevices[0].Children[0].Children[0].Mountpoints)
}

// Measured: Debian 12 (util-linux 2.38.1), privileged container, 2026-12-04.
// A Btrfs filesystem on loop0 mounted at /mnt/top, its subvolumes @a and @b
// at /mnt/a and /mnt/b, and /mnt/a/d bound to /mnt/bind. Every Btrfs mount
// carries the filesystem's anonymous device number 0:67, not loop0's 7:0.
// lsblk 2.38.1 reported "mountpoints": ["/mnt/bind", "/mnt/b", "/mnt/a",
// "/mnt/top"] for the same layout.
const btrfsSubvolMountinfo = `22 1 0:21 / / rw,relatime - overlay overlay rw,lowerdir=/l,upperdir=/u,workdir=/w
95 152 0:67 / /mnt/top rw,relatime - btrfs /dev/loop0 rw,ssd,discard=async,noacl,space_cache=v2,subvolid=5,subvol=/
96 152 0:67 /@a /mnt/a rw,relatime - btrfs /dev/loop0 rw,ssd,discard=async,noacl,space_cache=v2,subvolid=256,subvol=/@a
98 152 0:67 /@b /mnt/b rw,relatime - btrfs /dev/loop0 rw,ssd,discard=async,noacl,space_cache=v2,subvolid=257,subvol=/@b
85 152 0:67 /@a/d /mnt/bind rw,relatime - btrfs /dev/loop0 rw,ssd,discard=async,noacl,space_cache=v2,subvolid=256,subvol=/@a
`

func TestFillMountpointsFromMountinfo(t *testing.T) {
	tests := []struct {
		name      string
		lsblk     string
		mountinfo string
		want      map[string][]any
	}{
		{
			// Synthetic: the issue's layout, a Btrfs device with subvolumes
			// mounted, in the JSON of an lsblk without MOUNTPOINTS (the
			// shape util-linux 2.33.1 prints, measured below), with the
			// Btrfs mount table measured on Debian 12.
			name: "btrfs subvolumes and a bind mount, old JSON",
			lsblk: `{"blockdevices": [
				{"name":"loop0", "fstype":"btrfs", "label":null, "uuid":"9f6e", "mountpoint":"/mnt/top", "type":"loop", "kname":"loop0", "maj:min":"7:0"},
				{"name":"loop1", "fstype":null, "label":null, "uuid":null, "mountpoint":null, "type":"loop", "kname":"loop1", "maj:min":"7:1"}
			]}`,
			mountinfo: btrfsSubvolMountinfo,
			want: map[string][]any{
				"loop0": {"/mnt/bind", "/mnt/b", "/mnt/a", "/mnt/top"},
				"loop1": nil,
			},
		},
		{
			// Measured: Debian 10 (util-linux 2.33.1), privileged container,
			// 2026-12-04. ext4 on loop0 at /mnt/top with /mnt/top/d bound to
			// /mnt/bind; lsblk names only /mnt/top.
			name: "ext4 bind mount matched by device number, old JSON",
			lsblk: `{
			   "blockdevices": [
			      {"name":"loop0", "fstype":null, "label":null, "uuid":null, "fsavail":"261.5M", "fsuse%":"0%", "mountpoint":"/mnt/top", "type":"loop", "kname":"loop0", "maj:min":"7:0"}
			   ]
			}`,
			mountinfo: `85 152 7:0 / /mnt/top rw,relatime - ext4 /dev/loop0 rw
95 152 7:0 /d /mnt/bind rw,relatime - ext4 /dev/loop0 rw
`,
			want: map[string][]any{"loop0": {"/mnt/bind", "/mnt/top"}},
		},
		{
			// Synthetic: an LVM volume nested under its disk, mounted twice
			// by its /dev/mapper path, with an escaped space in one mount
			// point; and an active swap partition, which has no mount.
			name: "nested device mapper volume and swap, pairs",
			lsblk: `NAME="sda" KNAME="sda" PKNAME="" TYPE="disk" FSTYPE="" LABEL="" UUID="" MOUNTPOINT="" MAJ:MIN="8:0"
NAME="sda1" KNAME="sda1" PKNAME="sda" TYPE="part" FSTYPE="swap" LABEL="" UUID="11" MOUNTPOINT="[SWAP]" MAJ:MIN="8:1"
NAME="sda2" KNAME="sda2" PKNAME="sda" TYPE="part" FSTYPE="LVM2_member" LABEL="" UUID="22" MOUNTPOINT="" MAJ:MIN="8:2"
NAME="vg-data" KNAME="dm-0" PKNAME="sda2" TYPE="lvm" FSTYPE="btrfs" LABEL="" UUID="33" MOUNTPOINT="/data" MAJ:MIN="253:0"
`,
			mountinfo: `40 1 0:40 / /data rw - btrfs /dev/mapper/vg-data rw,subvol=/
41 1 0:40 /@x /srv/my\040share rw - btrfs /dev/mapper/vg-data rw,subvol=/@x
`,
			want: map[string][]any{
				"sda":     nil,
				"sda1":    {"[SWAP]"},
				"sda2":    nil,
				"vg-data": {"/srv/my share", "/data"},
			},
		},
		{
			// Synthetic: an lsblk with MOUNTPOINTS is left as it reported,
			// even where the mount table names more mounts.
			name: "MOUNTPOINTS column present",
			lsblk: `{"blockdevices": [
				{"name":"loop0", "fstype":"btrfs", "mountpoints":["/mnt/top"], "type":"loop", "kname":"loop0", "maj:min":"7:0"}
			]}`,
			mountinfo: btrfsSubvolMountinfo,
			want:      map[string][]any{"loop0": {"/mnt/top"}},
		},
		{
			// Synthetic: the mount table could not be read, so the device
			// keeps the one mount point lsblk named.
			name: "mount table unreadable",
			lsblk: `{"blockdevices": [
				{"name":"loop0", "fstype":"btrfs", "mountpoint":"/mnt/top", "type":"loop", "kname":"loop0", "maj:min":"7:0"}
			]}`,
			mountinfo: "",
			want:      map[string][]any{"loop0": {"/mnt/top"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			devices, err := parseBlockEntries([]byte(tc.lsblk))
			require.NoError(t, err)
			if hasSingleMountpoint(devices.Blockdevices) {
				fillMountpointsFromMountinfo(devices.Blockdevices, parseMountinfo(tc.mountinfo))
			}

			got := map[string][]any{}
			var walk func([]blockdevice)
			walk = func(ds []blockdevice) {
				for _, d := range ds {
					got[d.Name] = d.Mountpoints
					walk(d.Children)
				}
			}
			walk(devices.Blockdevices)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParseMountinfo(t *testing.T) {
	// Measured: Debian 12, privileged container, 2026-12-04, plus a synthetic
	// line with an escaped space and one truncated before its source.
	mounts := parseMountinfo(btrfsSubvolMountinfo +
		"50 1 8:3 / /mnt/with\\040space rw - ext4 /dev/sda3 rw\n" +
		"51 1 8:4 / /broken rw - ext4\n")
	require.Len(t, mounts, 6)
	assert.Equal(t, mountinfoMount{majMin: "0:21", mountPoint: "/", source: "overlay"}, mounts[0])
	assert.Equal(t, mountinfoMount{majMin: "0:67", mountPoint: "/mnt/bind", source: "/dev/loop0"}, mounts[4])
	assert.Equal(t, mountinfoMount{majMin: "8:3", mountPoint: "/mnt/with space", source: "/dev/sda3"}, mounts[5])
}

// Measured: CentOS 6.10, util-linux-ng 2.17.2, 2026-12-31: an ext4 LVM volume
// on a LUKS loop device, beside the plain system disk.
func TestLsblkRhel6(t *testing.T) {
	legacy, err := os.ReadFile("testdata/lsblk_rhel6_legacy.txt")
	require.NoError(t, err)
	conn, err := mock.New(0, &inventory.Asset{Platform: &inventory.Platform{Name: "centos", Family: []string{"redhat", "linux"}}},
		mock.WithData(&mock.TomlData{Commands: map[string]*mock.Command{
			lsblkCommand:       {ExitStatus: 1, Stderr: "lsblk: unrecognized option '--json'\nlsblk: unknown column: PKNAME,TYPE,FSTYPE,LABEL,UUID,MOUNTPOINT,MAJ:MIN\n"},
			lsblkLegacyCommand: {Stdout: string(legacy)},
		}}))
	require.NoError(t, err)
	rt := &plugin.Runtime{Connection: conn, Resources: &syncx.Map[plugin.Resource]{}}

	raw, err := CreateResource(rt, "lsblk", nil)
	require.NoError(t, err)
	list := raw.(*mqlLsblk).GetList()
	require.NoError(t, list.Error)

	encrypted := map[string]bool{}
	for _, e := range list.Data {
		entry := e.(*mqlLsblkEntry)
		enc := entry.GetEncrypted()
		require.NoError(t, enc.Error)
		encrypted[entry.Name.Data] = enc.Data
	}
	assert.Equal(t, map[string]bool{"loop3": false, "auditcrypt": true, "avg-data": true, "sr0": false, "vda1": false, "vdb": false}, encrypted)

	// Measured: the luks command fails on --paths before it gets to PKNAME.
	assert.True(t, lsblkTooOld("lsblk: unrecognized option '--json'\nlsblk: unrecognized option '--paths'\n"))
	// Measured: CentOS 7.9. Only --json is unknown there.
	assert.False(t, lsblkTooOld("lsblk: unrecognized option '--json'\n"))

	// Synthetic: an unused loop device that has a parent line only; no target
	// showed this.
	parsed, err := parseBlockEntries(append(legacy, []byte("KNAME=\"loop9\" PKNAME=\"vda\"\n")...))
	require.NoError(t, err)
	assert.NotContains(t, buildBlockTopology(parsed.Blockdevices).byKname, "loop9")
}
