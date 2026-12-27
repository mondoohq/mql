// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package windows

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers/os/registry"
)

// fakeCBS is an in-memory CBSReader. A package with no entry in mum has no
// manifest on disk.
type fakeCBS struct {
	names   []string
	values  map[string]CBSPackageValues
	mum     map[string]string
	listErr error
}

func newFakeCBS() *fakeCBS {
	return &fakeCBS{values: map[string]CBSPackageValues{}, mum: map[string]string{}}
}

func (f *fakeCBS) add(name string, state int64, mum string) {
	f.names = append(f.names, name)
	f.values[name] = CBSPackageValues{CurrentState: state}
	if mum != "" {
		f.mum[name] = mum
	}
}

func (f *fakeCBS) PackageNames() ([]string, error) { return f.names, f.listErr }

func (f *fakeCBS) PackageValues(name string) (CBSPackageValues, error) {
	v, ok := f.values[name]
	if !ok {
		return CBSPackageValues{}, errors.New("no values")
	}
	return v, nil
}

func (f *fakeCBS) OpenMUM(name string) (io.ReadCloser, error) {
	m, ok := f.mum[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(m)), nil
}

func mumFor(identifier, releaseType string) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="utf-8"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v3" manifestVersion="1.0">
  <assemblyIdentity name="x" version="1.0.0.0" />
  <package identifier=%q releaseType=%q restart="never">
    <update name="inner"><package integrate="hidden" identifier="KB1"/></update>
  </package>
</assembly>`, identifier, releaseType)
}

func kbs(updates []CBSUpdate) []string {
	res := []string{}
	for _, u := range updates {
		res = append(res, u.KB)
	}
	sort.Strings(res)
	return res
}

func TestInstalledCBSUpdates_StateFilter(t *testing.T) {
	f := newFakeCBS()
	f.add("Package_for_A~1", 112, mumFor("KB1000001", "Update"))
	f.add("Package_for_B~1", 64, mumFor("KB1000002", "Update"))
	f.add("Package_for_C~1", 32, mumFor("KB1000003", "Update"))
	f.add("Package_for_D~1", 0, mumFor("KB1000004", "Update"))

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	assert.Equal(t, []string{"KB1000001"}, kbs(got))
}

func TestInstalledCBSUpdates_PackagePrefixFilter(t *testing.T) {
	f := newFakeCBS()
	// Shared-/Wrapper-/component packages carry identifiers too, but are
	// payload of an update, not an update.
	f.add("Shared-ABC~31bf3856ad364e35~amd64~~10.0.1", 112, mumFor("KB2000001", "Update"))
	f.add("Wrapper-ABC~31bf3856ad364e35~amd64~~10.0.1", 112, mumFor("KB2000002", "Update"))
	f.add("Microsoft-Windows-Foo-Package~31bf3856ad364e35~amd64~~10.0.1", 112, mumFor("KB2000003", "Update"))
	f.add("Package_for_KB2000004~31bf3856ad364e35~amd64~~10.0.1", 112, mumFor("KB2000004", "Update"))

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	assert.Equal(t, []string{"KB2000004"}, kbs(got))
}

func TestInstalledCBSUpdates_KBComesFromManifestNotName(t *testing.T) {
	f := newFakeCBS()
	// the name says KB9999999, the manifest is authoritative
	f.add("Package_for_KB9999999~1", 112, mumFor("KB3000001", "Security Update"))
	// non-KB identifiers are not updates
	f.add("Package_for_Other~1", 112, mumFor("Microsoft-Windows-Something", "Feature Pack"))
	f.add("Package_for_Other2~1", 112, mumFor("", "Update"))
	f.add("Package_for_Lower~1", 112, mumFor("kb3000002", "Update"))
	f.add("Package_for_Partial~1", 112, mumFor("KB3000003-x", "Update"))

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	assert.Equal(t, []string{"KB3000001", "KB3000002"}, kbs(got))
}

func TestInstalledCBSUpdates_BrokenManifestsAreSkipped(t *testing.T) {
	f := newFakeCBS()
	f.add("Package_for_Good~1", 112, mumFor("KB4000001", "Update"))
	f.add("Package_for_Missing~1", 112, "")
	f.add("Package_for_Truncated~1", 112, `<?xml version="1.0"?><assembly><package identifier="KB4000002" releaseType="Update"`)
	f.add("Package_for_NotXML~1", 112, "this is not xml at all")
	f.add("Package_for_NoPackage~1", 112, `<assembly><foo/></assembly>`)
	// values unreadable
	f.names = append(f.names, "Package_for_NoValues~1")

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	assert.Equal(t, []string{"KB4000001"}, kbs(got))
}

func TestInstalledCBSUpdates_ListError(t *testing.T) {
	f := newFakeCBS()
	f.listErr = errors.New("hive not loaded")
	_, err := InstalledCBSUpdates(f)
	assert.Error(t, err)
}

func TestInstalledCBSUpdates_DedupesByKB(t *testing.T) {
	f := newFakeCBS()
	for i := 6; i <= 12; i++ {
		f.add(fmt.Sprintf("Package_%d_for_KB5120708~31bf3856ad364e35~amd64~~10.0.9344.1", i), 112, mumFor("KB5120708", "Update"))
	}
	// a superseded sibling must not add anything
	f.add("Package_17_for_KB5120708~31bf3856ad364e35~amd64~~10.0.9344.1", 64, mumFor("KB5120708", "Update"))

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "KB5120708", got[0].KB)
	assert.Equal(t, "Update", got[0].ReleaseType)
}

func TestInstalledCBSUpdates_DedupKeepsAvailableInstallTime(t *testing.T) {
	f := newFakeCBS()
	f.add("Package_1_for_KB5000000~1", 112, mumFor("KB5000000", "Update"))
	f.add("Package_2_for_KB5000000~1", 112, mumFor("KB5000000", "Update"))
	f.values["Package_2_for_KB5000000~1"] = CBSPackageValues{CurrentState: 112, InstallTimeHigh: 0x01DA3C00, InstallTimeLow: 1}

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.NotNil(t, got[0].InstalledOn)
}

// Windows 11 25H2 keeps no manifest of the installed cumulative update in
// servicing\Packages. The rows are the Package_for_* keys of each host, the
// expected KBs what Get-HotFix reported there.
func TestInstalledCBSUpdates_CumulativeUpdateWithoutManifest(t *testing.T) {
	type row struct {
		name     string
		state    int64
		mumKB    string // "" = no manifest on disk
		location string // left out where the manifest gives the KB and the path is a build share
	}
	tests := []struct {
		name        string
		rows        []row
		high, low   uint32 // install time of the cumulative update
		cumulative  string
		installedOn string
		want        []string
	}{
		{
			// Measured: Windows 11 Enterprise 25H2, vendor image, build 26200.10251, 2026-12-16
			name: "26200.10251",
			rows: []row{
				{"Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9366.1", 112, "KB5137282", ""},
				{"Package_for_KB5054156~31bf3856ad364e35~amd64~~26100.6717.1.4", 112, "KB5054156", ""},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10251.1.1", 112, "", `\\?\D:\wd\ctemp\Slipstream.Work.xxd22cvw.zxh\Windows\Temp\A958F3C7-D94D-4E05-B137-9A9C3C03C97F\metadata\Windows11.0-KB5143579-x64\`},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10", 64, "KB5043080", `\\?\D:\wd\ctemp\Slipstream.Work.xxd22cvw.zxh\Windows\Temp\A958F3C7-D94D-4E05-B137-9A9C3C03C97F\metadata\Windows11.0-KB5043080-x64\`},
				{"Package_for_ServicingStack_10248~31bf3856ad364e35~amd64~~26100.10248.1.15", 112, "KB5135565", `\\?\D:\wd\ctemp\Slipstream.Work.xxd22cvw.zxh\Windows\Temp\A958F3C7-D94D-4E05-B137-9A9C3C03C97F\SSU-26100.10248-x64.cab`},
			},
			high: 31295546, low: 2787160938,
			cumulative: "KB5143579", installedOn: "2026-12-10",
			want: []string{"KB5054156", "KB5135565", "KB5137282", "KB5143579"},
		},
		{
			// Measured: Windows 11 Enterprise 25H2, vendor image, build 26200.9974, 2026-12-16
			name: "26200.9974",
			rows: []row{
				{"Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9363.1", 112, "KB5127690", ""},
				{"Package_for_KB5054156~31bf3856ad364e35~amd64~~26100.6717.1.4", 112, "KB5054156", ""},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10", 64, "KB5043080", `\\?\D:\wd\ctemp\Slipstream.Work.i1ayuire.pcv\Windows\Temp\F301C60A-08BC-4C52-8C7A-66A0F12FFA99\metadata\Windows11.0-KB5043080-x64\`},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9974.1.23", 112, "", `\\?\D:\wd\ctemp\Slipstream.Work.i1ayuire.pcv\Windows\Temp\F301C60A-08BC-4C52-8C7A-66A0F12FFA99\metadata\Windows11.0-KB5132061-x64\`},
				{"Package_for_ServicingStack_9971~31bf3856ad364e35~amd64~~26100.9971.1.11", 112, "KB5132688", `\\?\D:\wd\ctemp\Slipstream.Work.i1ayuire.pcv\Windows\Temp\F301C60A-08BC-4C52-8C7A-66A0F12FFA99\SSU-26100.9971-x64.cab`},
			},
			high: 31289415, low: 3009663449,
			cumulative: "KB5132061", installedOn: "2026-11-09",
			want: []string{"KB5054156", "KB5127690", "KB5132061", "KB5132688"},
		},
		{
			// Measured: the 26200.9974 host after Windows Update installed the next cumulative update, build 26200.10251, 2026-12-16
			name: "26200.10251 through Windows Update",
			rows: []row{
				{"Package_for_DotNetRollup_481~31bf3856ad364e35~amd64~~10.0.9363.1", 112, "KB5127690", ""},
				{"Package_for_KB5054156~31bf3856ad364e35~amd64~~26100.6717.1.4", 112, "KB5054156", ""},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.10251.1.1", 112, "", `\\?\C:\Windows\SoftwareDistribution\Download\cd697a25b5558c83\metadata\Windows11.0-KB5143579-x64\`},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.1742.1.10", 64, "KB5043080", `\\?\D:\wd\ctemp\Slipstream.Work.i1ayuire.pcv\Windows\Temp\F301C60A-08BC-4C52-8C7A-66A0F12FFA99\metadata\Windows11.0-KB5043080-x64\`},
				{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.9974.1.23", 80, "", `\\?\D:\wd\ctemp\Slipstream.Work.i1ayuire.pcv\Windows\Temp\F301C60A-08BC-4C52-8C7A-66A0F12FFA99\metadata\Windows11.0-KB5132061-x64\`},
				{"Package_for_ServicingStack_10248~31bf3856ad364e35~amd64~~26100.10248.1.15", 112, "KB5135565", `\\?\C:\Windows\SoftwareDistribution\Download\cd697a25b5558c83\SSU-26100.10248-x64.cab`},
				{"Package_for_ServicingStack_9971~31bf3856ad364e35~amd64~~26100.9971.1.11", 112, "KB5132688", `\\?\D:\wd\ctemp\Slipstream.Work.i1ayuire.pcv\Windows\Temp\F301C60A-08BC-4C52-8C7A-66A0F12FFA99\SSU-26100.9971-x64.cab`},
			},
			high: 31296831, low: 4142486327,
			cumulative: "KB5143579", installedOn: "2026-12-16",
			want: []string{"KB5054156", "KB5127690", "KB5132688", "KB5135565", "KB5143579"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCBS()
			for _, r := range tc.rows {
				mum := ""
				if r.mumKB != "" {
					mum = mumFor(r.mumKB, "Update")
				}
				f.add(r.name, r.state, mum)
				v := f.values[r.name]
				v.InstallLocation = r.location
				if r.mumKB == "" {
					v.InstallTimeHigh, v.InstallTimeLow = tc.high, tc.low
				}
				f.values[r.name] = v
			}

			got, err := InstalledCBSUpdates(f)
			require.NoError(t, err)
			require.Equal(t, tc.want, kbs(got))
			for _, u := range got {
				if u.KB != tc.cumulative {
					continue
				}
				assert.Empty(t, u.ReleaseType, "the registry does not record the release type")
				require.NotNil(t, u.InstalledOn)
				assert.Equal(t, tc.installedOn, u.InstalledOn.Format(time.DateOnly))
			}
		})
	}
}

// Synthetic: locations that do not end in the directory or file of one update;
// no target showed these without a manifest.
func TestKBFromInstallLocation(t *testing.T) {
	for location, want := range map[string]string{
		`C:\Windows\Temp\x\metadata\windows11.0-kb5143579-arm64`: "KB5143579",
		`C:\x\Windows10.0-KB5000001-x64.cab`:                     "KB5000001",
		`C:\x\Windows11.0-KB5143579-x64\SSU-26100.10248-x64.cab`: "",
		`C:\x\KB5143579\`: "",
		`\`:               "",
		"":                "",
	} {
		assert.Equal(t, want, kbFromInstallLocation(location), location)
	}
}

// The manifests below were copied from a hotpatched Windows Server 2025 host.
// None of the three update packages has its KB in the key name.
func TestInstalledCBSUpdates_RealManifests(t *testing.T) {
	dir := filepath.Join("testdata", "cbs")
	cases := []struct {
		name        string
		kb          string
		releaseType string
	}{
		{"Package_for_HotpatchFix_33222~31bf3856ad364e35~amd64~~26100.33222.1.16", "KB5120228", "Security Update"},
		{"Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.33158.1.29", "KB5099536", "Security Update"},
		{"Package_for_ServicingStack_33288~31bf3856ad364e35~amd64~~26100.33288.1.4", "KB5120232", "Security Update"},
		{"Package_6_for_KB5120708~31bf3856ad364e35~amd64~~10.0.9344.1", "KB5120708", "Update"},
	}
	for _, tc := range cases {
		t.Run(tc.kb, func(t *testing.T) {
			data, err := os.ReadFile(filepath.Join(dir, tc.name+".mum"))
			require.NoError(t, err)
			f := newFakeCBS()
			f.add(tc.name, 112, string(data))

			got, err := InstalledCBSUpdates(f)
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, tc.kb, got[0].KB)
			assert.Equal(t, tc.releaseType, got[0].ReleaseType)
			assert.Equal(t, tc.name, got[0].PackageName)
		})
	}
}

func TestInstalledCBSUpdates_HandlesBOM(t *testing.T) {
	withBOM := "\xEF\xBB\xBF" + mumFor("KB6000001", "Update")
	f := newFakeCBS()
	f.add("Package_for_Bom~1", 112, withBOM)
	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	assert.Equal(t, []string{"KB6000001"}, kbs(got))

	// the fixture copied from a real host starts with a BOM as well
	data, err := os.ReadFile(filepath.Join("testdata", "cbs", "Package_for_HotpatchFix_33222~31bf3856ad364e35~amd64~~26100.33222.1.16.mum"))
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(data), "\xEF\xBB\xBF"))
}

func TestFileTimeToTime(t *testing.T) {
	// 2024-01-01T00:00:00Z is 13348540800 s after 1601-01-01.
	var ticks uint64 = 133485408000000000
	got := FileTimeToTime(uint32(ticks>>32), uint32(ticks))
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), *got)
	assert.Equal(t, time.UTC, got.Location())

	// sub-second part: 1234567 ticks = 123456700 ns
	withFraction := ticks + 1234567
	got = FileTimeToTime(uint32(withFraction>>32), uint32(withFraction))
	require.NotNil(t, got)
	assert.Equal(t, time.Date(2024, 1, 1, 0, 0, 0, 123456700, time.UTC), *got)

	assert.Nil(t, FileTimeToTime(0, 0), "an unset FILETIME is null, not 1601")
	assert.Nil(t, FileTimeToTime(0, 1), "a pre-1970 FILETIME is null")
}

// TestInstalledCBSUpdates_Parity feeds the CBS rows of a real hotpatched
// Windows Server 2025 host (testdata/cbs/packages.json: key name, state,
// manifest identifier and release type, install time) and expects exactly what
// Get-HotFix returned there.
func TestInstalledCBSUpdates_Parity(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "cbs", "packages.json"))
	require.NoError(t, err)
	var rows []struct {
		Name           string
		CurrentState   int64
		Identifier     string
		ReleaseType    string
		InstallTimeUtc *time.Time
	}
	require.NoError(t, json.Unmarshal(data, &rows))
	require.NotEmpty(t, rows)

	f := newFakeCBS()
	for _, r := range rows {
		f.add(r.Name, r.CurrentState, mumFor(r.Identifier, r.ReleaseType))
		if r.InstallTimeUtc != nil {
			ticks := uint64(r.InstallTimeUtc.Unix()+filetimeEpochDiff)*10_000_000 + uint64(r.InstallTimeUtc.Nanosecond()/100)
			v := f.values[r.Name]
			v.InstallTimeHigh, v.InstallTimeLow = uint32(ticks>>32), uint32(ticks)
			f.values[r.Name] = v
		}
	}

	got, err := InstalledCBSUpdates(f)
	require.NoError(t, err)
	assert.Equal(t, []string{"KB5099536", "KB5101372", "KB5120228", "KB5120232", "KB5120708"}, kbs(got))

	byKB := map[string]CBSUpdate{}
	for _, u := range got {
		byKB[u.KB] = u
	}
	assert.Equal(t, "Security Update", byKB["KB5120228"].ReleaseType)
	require.NotNil(t, byKB["KB5120228"].InstalledOn)
	assert.Equal(t, time.Date(2026, 8, 10, 15, 49, 51, 376640800, time.UTC), *byKB["KB5120228"].InstalledOn)
}

func TestCBSChildKeyPath(t *testing.T) {
	// GetNativeRegistryKeyChildren returns the parent's path on each child;
	// reading values from that path reads the Packages key itself.
	k := registry.RegistryKeyChild{
		Path: `HKEY_LOCAL_MACHINE\TmpReg_SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages`,
		Name: "Package_for_HotpatchFix_33222~31bf3856ad364e35~amd64~~26100.33222.1.16",
	}
	assert.Equal(t,
		`HKEY_LOCAL_MACHINE\TmpReg_SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages\Package_for_HotpatchFix_33222~31bf3856ad364e35~amd64~~26100.33222.1.16`,
		cbsChildKeyPath(k))
}

// Measured: Windows Server 2025 Datacenter Azure Edition, build 26100.33922,
// hotpatching on, 2026-12-13. The output of HotpatchUpdatesCommand on that
// host; Get-WindowsPackage reported the package as "Fix for KB5143588",
// installed 12/10/2026 5:26:34 AM.
const measuredHotpatchUpdates = `[
    {
        "PackageName":  "Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0",
        "Identifier":  "KB5143588",
        "ReleaseType":  "Security Update",
        "InstallTimeHigh":  31295591,
        "InstallTimeLow":  93732572
    }
]`

func TestParseHotpatchUpdates(t *testing.T) {
	got, err := ParseHotpatchUpdates(strings.NewReader(measuredHotpatchUpdates))
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "KB5143588", got[0].KB)
	assert.Equal(t, "Security Update", got[0].ReleaseType)
	assert.Equal(t, "Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0", got[0].PackageName)
	require.NotNil(t, got[0].InstalledOn)
	assert.Equal(t, time.Date(2026, 12, 10, 5, 26, 34, 0, time.UTC), got[0].InstalledOn.Truncate(time.Second))

	// Synthetic: a host without hotpatches prints an empty list.
	got, err = ParseHotpatchUpdates(strings.NewReader("[]\r\n"))
	require.NoError(t, err)
	assert.Empty(t, got)

	// Synthetic: no output at all is a failed command, not an empty list.
	_, err = ParseHotpatchUpdates(strings.NewReader(""))
	require.Error(t, err)

	// Synthetic: PowerShell 5.1 can print a lone object instead of a list; a
	// manifest without a KB is skipped, a KB is upper-cased and kept once, and
	// a package with no install time has none.
	got, err = ParseHotpatchUpdates(strings.NewReader(`{"PackageName":"Package_for_HotpatchFix_1~x~amd64~~26100.1.1.0","Identifier":"kb5000001","ReleaseType":"Security Update","InstallTimeHigh":0,"InstallTimeLow":0}`))
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "KB5000001", got[0].KB)
	assert.Nil(t, got[0].InstalledOn)

	got, err = ParseHotpatchUpdates(strings.NewReader(`[
		{"PackageName":"Package_for_HotpatchFix_2~x~amd64~~26100.2.1.0","Identifier":"KB5000002","ReleaseType":"Security Update"},
		{"PackageName":"Package_for_HotpatchFix_3~x~amd64~~26100.3.1.0","Identifier":"","ReleaseType":""},
		{"PackageName":"Package_for_HotpatchFix_2~x~amd64~~26100.2.2.0","Identifier":"KB5000002","ReleaseType":"Security Update"}]`))
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "Package_for_HotpatchFix_2~x~amd64~~26100.2.1.0", got[0].PackageName)
}

// Synthetic: the cumulative update and the hotpatch can carry the same KB, and
// InstalledCBSUpdates keeps the first package of a KB. The hotpatch list must
// keep the hotpatch package and leave the other updates out.
func TestInstalledHotpatchUpdates(t *testing.T) {
	f := newFakeCBS()
	f.add("Package_for_RollupFix~31bf3856ad364e35~amd64~~26100.33900.1.0", CBSStateInstalled, mumFor("KB5143588", "Security Update"))
	f.add("Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0", CBSStateInstalled, mumFor("KB5143588", "Security Update"))
	f.add("Package_for_HotpatchFix_33800~31bf3856ad364e35~amd64~~26100.33800.1.0", 5, mumFor("KB5130000", "Security Update"))
	f.add("Package_for_KB5137282~31bf3856ad364e35~amd64~~26100.1.1.0", CBSStateInstalled, mumFor("KB5137282", "Update"))

	got, err := InstalledHotpatchUpdates(f)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "KB5143588", got[0].KB)
	assert.Equal(t, "Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0", got[0].PackageName)

	f.listErr = errors.New("cannot list")
	_, err = InstalledHotpatchUpdates(f)
	require.Error(t, err)
}
