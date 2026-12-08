// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMdadmScan(t *testing.T) {
	input := `ARRAY /dev/md0 metadata=1.2 name=host:0 UUID=12345678:abcdef01:23456789:abcdef01
ARRAY /dev/md127 metadata=1.2 name=host:127 UUID=87654321:abcdef01:23456789:abcdef01
`
	names := parseMdadmScan(input)
	require.Len(t, names, 2)
	assert.Equal(t, "/dev/md0", names[0])
	assert.Equal(t, "/dev/md127", names[1])
}

func TestParseMdadmScanEmpty(t *testing.T) {
	names := parseMdadmScan("")
	assert.Empty(t, names)
}

func TestParseMdadmDetail(t *testing.T) {
	input := `/dev/md0:
           Version : 1.2
     Creation Time : Mon Jan  1 00:00:00 2024
        Raid Level : raid1
        Array Size : 1048576 (1024.00 MiB 1073.74 MB)
     Used Dev Size : 1048576 (1024.00 MiB 1073.74 MB)
      Raid Devices : 2
     Total Devices : 2
       Persistence : Superblock is persistent

             State : clean
    Active Devices : 2
   Working Devices : 2
    Failed Devices : 0
     Spare Devices : 0

              UUID : 12345678:abcdef01:23456789:abcdef01

    Number   Major   Minor   RaidDevice   State
       0       8        1        0      active sync   /dev/sda1
       1       8       17        1      active sync   /dev/sdb1
`
	arr := parseMdadmDetail(input)
	assert.Equal(t, "raid1", arr.level)
	assert.Equal(t, "clean", arr.state)
	assert.Equal(t, int64(2), arr.activeDevices)
	assert.Equal(t, int64(2), arr.workingDevices)
	assert.Equal(t, int64(0), arr.failedDevices)
	assert.Equal(t, int64(0), arr.spareDevices)
	assert.Equal(t, int64(1048576), arr.size)
	assert.Equal(t, "12345678:abcdef01:23456789:abcdef01", arr.uuid)
	assert.Equal(t, float64(-1), arr.resyncProgress)

	require.Len(t, arr.devices, 2)
	assert.Equal(t, "/dev/sda1", arr.devices[0].name)
	assert.Equal(t, int64(0), arr.devices[0].role)
	assert.Equal(t, "active sync", arr.devices[0].state)
	assert.Equal(t, "/dev/sdb1", arr.devices[1].name)
	assert.Equal(t, int64(1), arr.devices[1].role)
	assert.Equal(t, "active sync", arr.devices[1].state)
}

func TestParseMdadmDetailDegraded(t *testing.T) {
	input := `/dev/md0:
        Raid Level : raid5
        Array Size : 2097152 (2.00 GiB 2.15 GB)
             State : degraded
    Active Devices : 2
   Working Devices : 2
    Failed Devices : 1
     Spare Devices : 0
              UUID : aaaaaaaa:bbbbbbbb:cccccccc:dddddddd
    Rebuild Status : 45% complete

    Number   Major   Minor   RaidDevice   State
       0       8        1        0      active sync   /dev/sda1
       -       0        0        1      removed
       2       8       33        2      active sync   /dev/sdc1
`
	arr := parseMdadmDetail(input)
	assert.Equal(t, "raid5", arr.level)
	assert.Equal(t, "degraded", arr.state)
	assert.Equal(t, int64(1), arr.failedDevices)
	assert.Equal(t, float64(45), arr.resyncProgress)

	require.Len(t, arr.devices, 2)
	assert.Equal(t, "/dev/sda1", arr.devices[0].name)
	assert.Equal(t, "/dev/sdc1", arr.devices[1].name)
}

func TestParseMdadmDetailSpare(t *testing.T) {
	input := `/dev/md0:
        Raid Level : raid1
        Array Size : 1048576 (1024.00 MiB 1073.74 MB)
             State : clean
    Active Devices : 2
   Working Devices : 3
    Failed Devices : 0
     Spare Devices : 1
              UUID : 11111111:22222222:33333333:44444444

    Number   Major   Minor   RaidDevice   State
       0       8        1        0      active sync   /dev/sda1
       1       8       17        1      active sync   /dev/sdb1
       2       8       33       -1      spare   /dev/sdc1
`
	arr := parseMdadmDetail(input)
	assert.Equal(t, int64(1), arr.spareDevices)
	require.Len(t, arr.devices, 3)
	assert.Equal(t, "/dev/sdc1", arr.devices[2].name)
	assert.Equal(t, int64(-1), arr.devices[2].role)
	assert.Equal(t, "spare", arr.devices[2].state)
}

func TestParseRebuildPercent(t *testing.T) {
	assert.Equal(t, float64(45), parseRebuildPercent("45% complete"))
	assert.Equal(t, float64(99.9), parseRebuildPercent("99.9% complete"))
	assert.Equal(t, float64(-1), parseRebuildPercent(""))
	assert.Equal(t, float64(-1), parseRebuildPercent("unknown"))
}

// Measured: mdadm --detail /dev/md0 on SLES 16.1, 2026-12-05: a RAID1 with
// a spare, idle, then with sync_speed_max lowered and "check" and "repair"
// written to /sys/block/md0/md/sync_action. mdadm names the progress line
// after the operation; mql read -1 for all but "Rebuild Status". The
// percentages are synthetic: the host printed 0% a few seconds in.
const mdadmDetailSles161 = `/dev/md0:
           Version : 1.2
     Creation Time : Sat Dec  5 16:47:54 2026
        Raid Level : raid1
        Array Size : 2093056 (2044.00 MiB 2143.29 MB)
     Used Dev Size : 2093056 (2044.00 MiB 2143.29 MB)
      Raid Devices : 2
     Total Devices : 3
       Persistence : Superblock is persistent

       Update Time : Sat Dec  5 17:28:00 2026
             State : %s 
    Active Devices : 2
   Working Devices : 3
    Failed Devices : 0
     Spare Devices : 1

Consistency Policy : resync

%s
              Name : ip-172-17-2-165:0  (local to host ip-172-17-2-165)
              UUID : bafa114f:19a9926e:30f8f348:614da4ec
            Events : 40

    Number   Major   Minor   RaidDevice State
       0     259        5        0      active sync   /dev/nvme1n1p2
       2       7        1        1      active sync   /dev/loop1

       3     259       10        -      spare   /dev/nvme2n1p2
`

func TestParseMdadmDetailSyncStatus(t *testing.T) {
	idle := parseMdadmDetail(fmt.Sprintf(mdadmDetailSles161, "clean", ""))
	assert.Equal(t, float64(-1), idle.resyncProgress)
	assert.Equal(t, "clean", idle.state)

	for state, line := range map[string]string{
		"clean, checking":  "      Check Status : 29% complete\n",
		"clean, resyncing": "     Resync Status : 29% complete\n",
		// Synthetic: no target was reshaped or rebuilt.
		"clean, reshaping":            "    Reshape Status : 29% complete\n",
		"clean, degraded, recovering": "    Rebuild Status : 29% complete\n",
	} {
		arr := parseMdadmDetail(fmt.Sprintf(mdadmDetailSles161, state, line))
		assert.Equal(t, state, arr.state)
		assert.Equal(t, float64(29), arr.resyncProgress, state)
	}
}

// The spare's RaidDevice column is "-" on SLES 16.1 (measured above); it was
// left out of devices.
func TestParseMdadmDetailSpareDash(t *testing.T) {
	arr := parseMdadmDetail(fmt.Sprintf(mdadmDetailSles161, "clean", ""))
	require.Len(t, arr.devices, 3)
	assert.Equal(t, parsedMdadmDevice{name: "/dev/nvme1n1p2", role: 0, state: "active sync"}, arr.devices[0])
	assert.Equal(t, parsedMdadmDevice{name: "/dev/loop1", role: 1, state: "active sync"}, arr.devices[1])
	assert.Equal(t, parsedMdadmDevice{name: "/dev/nvme2n1p2", role: -1, state: "spare"}, arr.devices[2])
}

// Measured: /proc/mdstat on SLES 16.1, 2026-12-05, with md0 (raid1) and
// md127 (raid0) assembled.
const mdstatSles161 = `Personalities : [raid1] [raid0] 
md127 : active raid0 loop3[1] loop2[0]
      520192 blocks super 1.2 512k chunks
      
md0 : active raid1 nvme2n1p2[3](S) loop1[2] nvme1n1p2[0]
      2093056 blocks super 1.2 [2/2] [UU]
      
unused devices: <none>
`

func TestParseMdstatArrays(t *testing.T) {
	assert.Equal(t, []string{"md127", "md0"}, parseMdstatArrays(mdstatSles161))
	// Synthetic: the kernel module loaded with no array; no target showed it.
	assert.Empty(t, parseMdstatArrays("Personalities : \nunused devices: <none>\n"))
}

// With /usr/sbin/mdadm renamed on SLES 16.1, mdadm.arrays was [] although
// the kernel had two arrays assembled.
func TestMdadmMissing(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/proc/mdstat", []byte(mdstatSles161), 0o444))
	err := mdadmMissing(fs)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "mdadm is not installed")
	assert.Contains(t, err.Error(), "md127, md0")

	// Synthetic: no md driver loaded, or a container, is no arrays.
	assert.NoError(t, mdadmMissing(afero.NewMemMapFs()))
	assert.NoError(t, mdadmMissing(nil))
}
