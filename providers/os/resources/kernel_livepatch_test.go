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
)

func TestParseCanonicalLivepatchStatusApplied(t *testing.T) {
	// canonical-livepatch v11.0.2 on Ubuntu 24.04, kernel 6.8.0-1047-aws with
	// livepatch 121.4 applied (machine id and digest redacted).
	data, err := os.ReadFile("testdata/livepatch/canonical-applied.json")
	require.NoError(t, err)

	report, err := parseCanonicalLivepatchStatus(data)
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, "121.4", report.version)
	assert.Equal(t, "applied", report.state)
	assert.Len(t, report.cves, 38)
	assert.Equal(t, "CVE-2025-68263", report.cves[0])
	assert.Contains(t, report.cves, "CVE-2026-31431")
}

func TestParseCanonicalLivepatchStatusNothingToApply(t *testing.T) {
	// The same client on kernel 7.0.0-1013-aws, for which no livepatch exists.
	data := []byte(`{
  "Client-Version": "v11.0.2",
  "Status": [
    {
      "Kernel": "7.0.0-1013.13~24.04.1-aws",
      "Running": true,
      "Livepatch": {"CheckState": "checked", "State": "nothing-to-apply", "Version": ""},
      "Supported": "supported",
      "UpgradeRequiredDate": "2027-10-05"
    }
  ],
  "Fixed-CVEs": {"Timestamp": "", "Kernel-Package-Fixes": [], "Installed-Kernels": [], "Patched-CVEs": [], "Digest": ""}
}`)
	report, err := parseCanonicalLivepatchStatus(data)
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, "nothing-to-apply", report.state)
	assert.Equal(t, "", report.version)
	assert.Empty(t, report.cves)
	assert.NotNil(t, report.cves, "no fixes is an empty list, not null")
}

func TestParseCanonicalLivepatchStatusOnlyRunningKernel(t *testing.T) {
	data := []byte(`{"Status": [
  {"Kernel": "6.8.0-1060.63-aws", "Running": false, "Livepatch": {"State": "applied", "Version": "9.9", "Fixes": [{"Name": "cve-2000-0001", "Patched": true}]}},
  {"Kernel": "6.8.0-1047.50-aws", "Running": true, "Livepatch": {"State": "applied", "Version": "121.4", "Fixes": [
    {"Name": "cve-2026-31431", "Patched": true},
    {"Name": "cve-2026-99999", "Patched": false}
  ]}}
]}`)
	report, err := parseCanonicalLivepatchStatus(data)
	require.NoError(t, err)
	require.NotNil(t, report)
	assert.Equal(t, "121.4", report.version)
	assert.Equal(t, []string{"CVE-2026-31431"}, report.cves, "unpatched fixes and other kernels are not reported")

	report, err = parseCanonicalLivepatchStatus([]byte(`{"Status": [{"Kernel": "x", "Running": false}]}`))
	require.NoError(t, err)
	assert.Nil(t, report, "no entry for the running kernel")

	_, err = parseCanonicalLivepatchStatus([]byte("Machine is not enabled."))
	assert.Error(t, err)
}

func livepatchFs(t *testing.T, files map[string]string, dirs ...string) *afero.Afero {
	t.Helper()
	afs := &afero.Afero{Fs: afero.NewMemMapFs()}
	for _, d := range dirs {
		require.NoError(t, afs.MkdirAll(d, 0o755))
	}
	for p, content := range files {
		require.NoError(t, afs.WriteFile(p, []byte(content), 0o644))
	}
	return afs
}

func TestReadKernelLivepatches(t *testing.T) {
	// The layout on Ubuntu 24.04 with Canonical livepatch 121.4 applied.
	const p = "/sys/kernel/livepatch/lkp_Ubuntu_6_8_0_1047_50_aws_121"
	afs := livepatchFs(t, map[string]string{
		p + "/enabled":    "1\n",
		p + "/transition": "0\n",
		p + "/force":      "",
		"/sys/kernel/livepatch/livepatch_sample/enabled":    "0\n",
		"/sys/kernel/livepatch/livepatch_sample/transition": "1\n",
	}, p+"/vmlinux", p+"/af_alg", p+"/cifs", "/sys/kernel/livepatch/livepatch_sample")

	patches, ok, err := readKernelLivepatches(afs)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, []kernelLivepatch{
		{name: "livepatch_sample", enabled: false, transition: true, objects: []string{}},
		{name: "lkp_Ubuntu_6_8_0_1047_50_aws_121", enabled: true, transition: false, objects: []string{"af_alg", "cifs", "vmlinux"}},
	}, patches)
}

func TestReadKernelLivepatchesAbsent(t *testing.T) {
	t.Run("kernel without live patching", func(t *testing.T) {
		patches, ok, err := readKernelLivepatches(livepatchFs(t, nil, "/sys/kernel"))
		require.NoError(t, err)
		assert.True(t, ok)
		assert.Empty(t, patches)
		assert.NotNil(t, patches)
	})
	t.Run("no running kernel to read, as in an image scan", func(t *testing.T) {
		patches, ok, err := readKernelLivepatches(livepatchFs(t, nil))
		require.NoError(t, err)
		assert.False(t, ok)
		assert.Nil(t, patches)
	})
	t.Run("unexpected enabled value", func(t *testing.T) {
		_, _, err := readKernelLivepatches(livepatchFs(t, map[string]string{
			"/sys/kernel/livepatch/p/enabled":    "maybe\n",
			"/sys/kernel/livepatch/p/transition": "0\n",
		}))
		assert.Error(t, err)
	})
}

func TestLivepatchProvider(t *testing.T) {
	canonical := []kernelLivepatch{{name: "lkp_Ubuntu_6_8_0_1047_50_aws_121", enabled: true}}
	other := []kernelLivepatch{{name: "kpatch_cve_2026_1234", enabled: true}}

	ksplice := []kernelLivepatch{{name: "ksplice_3wzc8k2f", enabled: true}}

	assert.Equal(t, "canonical-livepatch", livepatchProvider(canonical, false, false))
	assert.Equal(t, "canonical-livepatch", livepatchProvider(nil, true, false), "client installed, nothing applied")
	assert.Equal(t, "ksplice", livepatchProvider(ksplice, false, false))
	assert.Equal(t, "ksplice", livepatchProvider(nil, false, true), "client installed, nothing applied")
	assert.Equal(t, "ksplice", livepatchProvider(other, false, true), "the installed client names the provider")
	assert.Equal(t, "klp", livepatchProvider(other, false, false))
	assert.Equal(t, "", livepatchProvider([]kernelLivepatch{}, false, false))
}

func TestReadKspliceUpdates(t *testing.T) {
	afs := livepatchFs(t, map[string]string{
		"/sys/kernel/ksplice/3wzc8k2f/stage": "applied\n",
		"/sys/kernel/ksplice/9x1ab7qd/stage": "preparing\n",
		"/sys/kernel/ksplice/b2r5t0mn/stage": "reversed\n",
		"/sys/kernel/ksplice/uevent":         "",
	}, "/sys/kernel/ksplice/nostage1")

	updates, err := readKspliceUpdates(afs)
	require.NoError(t, err)
	assert.Equal(t, []kernelLivepatch{
		{name: "ksplice_3wzc8k2f", enabled: true, objects: []string{}},
		{name: "ksplice_9x1ab7qd", transition: true, objects: []string{}},
		{name: "ksplice_b2r5t0mn", objects: []string{}},
		{name: "ksplice_nostage1", objects: []string{}},
	}, updates)

	t.Run("kernel that never loaded a Ksplice update", func(t *testing.T) {
		updates, err := readKspliceUpdates(livepatchFs(t, nil, "/sys/kernel"))
		require.NoError(t, err)
		assert.Empty(t, updates)
	})
}

// Synthetic: the standalone layout of the public Ksplice source.
func TestReadKspliceUpdatesStandalone(t *testing.T) {
	updates, err := readKspliceUpdates(livepatchFs(t, map[string]string{
		"/sys/module/ksplice_3wzc8k2f/ksplice/stage": "applied\n",
		// loaded with the shared core: its module has no ksplice directory
		"/sys/module/ksplice_9x1ab7qd/refcnt": "0\n",
		"/sys/kernel/ksplice/9x1ab7qd/stage":  "preparing\n",
		// a module that is not an update
		"/sys/module/ksplice_helper/refcnt": "0\n",
		"/sys/module/ext4/refcnt":           "1\n",
	}))
	require.NoError(t, err)
	assert.Equal(t, []kernelLivepatch{
		{name: "ksplice_3wzc8k2f", enabled: true, objects: []string{}},
		{name: "ksplice_9x1ab7qd", transition: true, objects: []string{}},
	}, updates)
}

// Synthetic: the stage file has mode 0600 in the public Ksplice source, so a
// scan that is not root is refused.
func TestKspliceStageUnreadable(t *testing.T) {
	const stage = "/sys/kernel/ksplice/3wzc8k2f/stage"
	livepatch := func(t *testing.T, files map[string]string) *mqlKernelLivepatch {
		files[stage] = "applied\n"
		rt := memFSRuntime(t, &permissionDeniedFs{Fs: livepatchFs(t, files).Fs, path: stage})
		k, err := CreateResource(rt, "kernel", map[string]*llx.RawData{})
		require.NoError(t, err)
		lp := k.(*mqlKernel).GetLivepatch()
		require.NoError(t, lp.Error)
		return lp.Data
	}

	t.Run("the state is unknown, the rest is reported", func(t *testing.T) {
		lp := livepatch(t, map[string]string{})
		assert.ErrorIs(t, lp.GetActive().Error, llx.ErrForbidden)
		assert.Equal(t, "ksplice", lp.GetProvider().Data)
		require.NoError(t, lp.GetEffectiveVersion().Error)

		require.Len(t, lp.GetPatches().Data, 1)
		p := lp.GetPatches().Data[0].(*mqlKernelLivepatchPatch)
		assert.Equal(t, "ksplice_3wzc8k2f", p.GetName().Data)
		assert.ErrorIs(t, p.GetEnabled().Error, llx.ErrForbidden)
		assert.ErrorIs(t, p.GetTransition().Error, llx.ErrForbidden)
	})
	t.Run("another applied update settles active", func(t *testing.T) {
		lp := livepatch(t, map[string]string{"/sys/kernel/ksplice/9x1ab7qd/stage": "applied\n"})
		require.NoError(t, lp.GetActive().Error)
		assert.True(t, lp.GetActive().Data)
	})
}

func TestKspliceClient(t *testing.T) {
	assert.Equal(t, "", kspliceClient(livepatchFs(t, nil)))
	assert.Equal(t, "/usr/bin/uptrack-uname -r",
		kspliceClient(livepatchFs(t, map[string]string{"/usr/bin/uptrack-uname": "", "/usr/sbin/ksplice": ""})),
		"the Uptrack client is asked first")
	assert.Equal(t, "/usr/sbin/ksplice kernel uname -r",
		kspliceClient(livepatchFs(t, map[string]string{"/usr/sbin/ksplice": ""})))
}

func TestParseKspliceEffectiveVersion(t *testing.T) {
	assert.Equal(t, "5.15.0-209.161.7.2.el8uek.x86_64", parseKspliceEffectiveVersion("5.15.0-209.161.7.2.el8uek.x86_64\n"))
	assert.Equal(t, "5.15.0-209.161.7.2.el8uek.x86_64",
		parseKspliceEffectiveVersion("Your kernel is not fully up to date.\n5.15.0-209.161.7.2.el8uek.x86_64\n"))
	assert.Equal(t, "", parseKspliceEffectiveVersion("\n"))
}
