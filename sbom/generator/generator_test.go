// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package generator

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/sbom"
)

func TestPurlType(t *testing.T) {
	assert.Equal(t, "terraform", purlType("pkg:terraform/hashicorp/aws@5.31.0", "terraform"))
	assert.Equal(t, "opentofu", purlType("pkg:opentofu/hashicorp/aws@5.31.0", "terraform"))
	assert.Equal(t, "terraform-module", purlType("pkg:terraform-module/acme/vpc@1.0.0?target_system=aws", "terraform"))
	assert.Equal(t, "generic", purlType("pkg:generic/github.com/acme/mods@v1", "terraform"))
	// A package with no purl keeps the ecosystem's own label.
	assert.Equal(t, "terraform", purlType("", "terraform"))
	assert.Equal(t, "terraform", purlType("not-a-purl", "terraform"))
}

// TestRunningBinariesInSbom covers the executables of running processes that
// no installed package owns reaching the SBOM.
//
// The node, php8.3-cli and environment-manager rows, digests included, are
// the values a scan of an Ubuntu 24.04 host returned. The second
// environment-manager row, a different file of the same name at another
// path, is synthetic.
//
// The fixture carries the verbatim datapoint label. The query filters with
// where(), so the label is "runningBinaries.where.list"; a mismatch with the
// BomFields tag leaves the binaries out of the SBOM without any error.
func TestRunningBinariesInSbom(t *testing.T) {
	report, err := LoadReport("../testdata/linux-running-binaries.json")
	require.NoError(t, err)

	boms := GenerateBom(report)
	require.Len(t, boms, 1)
	bom := boms[0]
	assert.Equal(t, sbom.Status_STATUS_SUCCEEDED, bom.Status)

	// a binary is reported by name, version, path and digest; the purl is
	// derived downstream
	node := findProtoPkg(bom.Packages, "node")
	require.NotNil(t, node, "the running binary did not reach the SBOM")
	assert.Equal(t, &sbom.Package{
		Name:    "node",
		Version: "22.22.0",
		Type:    "binary",
		BomRef:  "binary:/opt/node22/bin/node",
		EvidenceList: []*sbom.Evidence{{
			Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
			Value: "/opt/node22/bin/node",
		}},
		Hashes: []*sbom.Hash{{Alg: "SHA-256", Value: "1f3d442a8d6faa2a9e11fd39f7c1344a590f61d2394dec1f4034a7930592f933"}},
	}, node)

	// a binary without a version is listed, and two files of one name stay
	// two components, told apart by path and digest
	var unversioned []string
	for _, pkg := range bom.Packages {
		if pkg.Name == "environment-manager" {
			assert.Empty(t, pkg.Version)
			require.Len(t, pkg.Hashes, 1)
			unversioned = append(unversioned, pkg.BomRef+" "+pkg.Hashes[0].Value)
		}
	}
	assert.Equal(t, []string{
		"binary:/opt/env-runner/environment-manager dac1cfd088ae9c97b58b87e8a09d3f60432c9fa294581f1bc32ad0589db89241",
		"binary:/srv/other/environment-manager 0f5c5b0e9a3d4c7b8e2f1a6d9c3b7e4a1f8d2c6b9e3a7d4c1b8f2e6a9d3c7b4e",
	}, unversioned)

	// the package inventory is untouched
	assert.NotNil(t, findProtoPkg(bom.Packages, "php8.3-cli"))
}

func TestRunningBinaryPackagesSupplier(t *testing.T) {
	// the vendor a binary names is its supplier, which both formats render
	pkgs := runningBinaryPackages([]BomPackage{{
		Name:    "cnspec",
		Version: "14.4.0",
		Vendor:  "Mondoo, Inc.",
		Path:    `C:\Program Files\Mondoo\cnspec.exe`,
	}})
	require.Len(t, pkgs, 1)
	assert.Equal(t, "Mondoo, Inc.", pkgs[0].Supplier)
	assert.Equal(t, "Mondoo, Inc.", pkgs[0].Vendor)
}

func TestRunningBinaryPackagesEvidenceAndSignature(t *testing.T) {
	// one row of runningBinaries.where.list, labeled as the query's fields
	// are: signer.subject.organization is a list
	var bins []BomPackage
	require.NoError(t, json.Unmarshal([]byte(`[
  {
    "name": "cnspec",
    "version": "14.4.0",
    "vendor": "Mondoo, Inc.",
    "path": "C:\\Program Files\\Mondoo\\cnspec.exe",
    "sha256": "1f3d442a8d6faa2a9e11fd39f7c1344a590f61d2394dec1f4034a7930592f933",
    "versionSource": "peVersionInfo",
    "signatureStatus": "valid",
    "signer.subject.organization": ["Mondoo, Inc."],
    "signer.subject.commonName": "Mondoo, Inc."
  },
  {
    "name": "environment-manager",
    "version": "",
    "path": "/opt/env-runner/environment-manager",
    "versionSource": "",
    "signatureStatus": null,
    "signer.subject.organization": null,
    "signer.subject.commonName": null
  }
]`), &bins))

	pkgs := runningBinaryPackages(bins)
	require.Len(t, pkgs, 2)

	assert.Equal(t, []*sbom.IdentityEvidence{{
		Field:          "version",
		ConcludedValue: "14.4.0",
		Technique:      "binary-analysis",
		Confidence:     0.9,
		Value:          "peVersionInfo",
	}}, pkgs[0].IdentityEvidence)
	assert.Equal(t, &sbom.CodeSignature{
		Status:             "valid",
		SignerOrganization: "Mondoo, Inc.",
		SignerCommonName:   "Mondoo, Inc.",
	}, pkgs[0].Signature)

	// no version and no signature check (Linux): neither is stated
	assert.Nil(t, pkgs[1].IdentityEvidence)
	assert.Nil(t, pkgs[1].Signature)
}

func TestPlatformLabels(t *testing.T) {
	t.Run("ltss extension from the platform metadata", func(t *testing.T) {
		// Measured: SLES 15 SP4 (EC2 suse-sles-15-sp4-sapcal-v20260703) with
		// an SLES-LTSS extension in /etc/products.d, 2026-10-31.
		got := platformLabels(
			map[string]string{"distro-id": "sles", "variant-id": "sles-sapcal"},
			map[string]string{
				"distro-id":        "sles",
				"suse/baseproduct": "sles",
				"suse/modules":     "Linux Enterprise Server LTSS 15 SP4,Basesystem",
			},
		)
		assert.Equal(t, map[string]string{
			"distro-id":        "sles",
			"variant-id":       "sles-sapcal",
			"suse/baseproduct": "sles",
			"suse/modules":     "Linux Enterprise Server LTSS 15 SP4,Basesystem",
		}, got)
	})

	t.Run("no metadata keeps the labels", func(t *testing.T) {
		// Synthetic: a report from a cnspec that does not query platformMetadata.
		labels := map[string]string{"distro-id": "alpine"}
		assert.Equal(t, labels, platformLabels(labels, nil))
	})

	t.Run("metadata only", func(t *testing.T) {
		// Synthetic: an asset with no labels of its own.
		assert.Equal(t, map[string]string{"ubuntu/pro": "enabled"}, platformLabels(nil, map[string]string{"ubuntu/pro": "enabled"}))
	})
}

// TestKernelsAndLivepatchesInSbom covers the installed kernels reaching the
// SBOM, with the live patches on the running one.
//
// Measured: Ubuntu 24.04 Pro on Azure, kernel 6.8.0-1046-azure with Canonical
// Livepatch 119.1 applied, 2026-12-13. The values are what `mql run ssh`
// returned for the two queries; `canonical-livepatch status` on the host
// reported the same patch version, state and three CVEs.
func TestKernelsAndLivepatchesInSbom(t *testing.T) {
	report, err := LoadReport("testdata/kernel-livepatch.json")
	require.NoError(t, err)
	boms := GenerateBom(report)
	require.Len(t, boms, 1)
	bom := boms[0]
	assert.Equal(t, sbom.Status_STATUS_SUCCEEDED, bom.Status)
	assert.Equal(t, "6.8.0-1046.52", bom.Asset.Labels[LABEL_KERNEL_RUNNING])

	kernels := bom.Asset.GetKernels()
	require.Len(t, kernels, 2)
	byName := map[string]*sbom.Kernel{}
	for _, k := range kernels {
		byName[k.GetName()] = k
	}

	running := byName["6.8.0-1046-azure"]
	require.NotNil(t, running)
	assert.True(t, running.GetRunning())
	assert.Equal(t, "6.8.0-1046.52", running.GetVersion())
	require.Len(t, running.GetLivepatch().GetPatches(), 1)
	assert.Equal(t, "lkp_Ubuntu_6_8_0_1046_52_azure_119", running.GetLivepatch().GetPatches()[0].GetName())
	assert.True(t, running.GetLivepatch().GetPatches()[0].GetEnabled())
	assert.False(t, running.GetLivepatch().GetPatches()[0].GetTransition())
	// what the Canonical Livepatch client reports: the CVEs the patches fix
	assert.Equal(t, "canonical-livepatch", running.GetLivepatch().GetProvider())
	assert.Equal(t, "119.1", running.GetLivepatch().GetVersion())
	assert.Equal(t, "applied", running.GetLivepatch().GetState())
	assert.Equal(t, []string{"CVE-2026-23111", "CVE-2026-23268", "CVE-2026-23269"}, running.GetLivepatch().GetCves())

	// a live patch changes only the kernel in memory
	installed := byName["6.8.0-1052-azure"]
	require.NotNil(t, installed)
	assert.False(t, installed.GetRunning())
	assert.Nil(t, installed.GetLivepatch())
}

// TestKpatchLivepatchInSbom covers Red Hat Enterprise Linux, where kpatch
// loads live patches through the same kernel interface and no client reports
// CVEs: the provider is klp, and the CVEs a patch fixes are named by the
// advisories of the kpatch-patch package that installed it, which the SBOM
// lists with the other packages.
//
// Measured: RHEL 9.9 on Azure, kernel 5.14.0-741.27.1.el9_9 with
// kpatch-patch-5_14_0-741_27_1 1-1.el9_9 loaded, 2026-12-13. The livepatch
// values are what `mql run ssh` returned for the combined query; the second,
// not running kernel is the one the image booted first.
func TestKpatchLivepatchInSbom(t *testing.T) {
	report, err := LoadReport("testdata/kernel-livepatch-rhel.json")
	require.NoError(t, err)
	boms := GenerateBom(report)
	require.Len(t, boms, 1)
	bom := boms[0]
	assert.Equal(t, sbom.Status_STATUS_SUCCEEDED, bom.Status)

	kernels := bom.Asset.GetKernels()
	require.Len(t, kernels, 2)
	var running *sbom.Kernel
	for _, k := range kernels {
		if k.GetRunning() {
			running = k
		} else {
			assert.Nil(t, k.GetLivepatch(), k.GetVersion())
		}
	}
	require.NotNil(t, running)
	assert.Equal(t, "5.14.0-741.27.1.el9_9", running.GetVersion())
	require.Len(t, running.GetLivepatch().GetPatches(), 1)
	assert.Equal(t, "kpatch_5_14_0_741_27_1_1_1", running.GetLivepatch().GetPatches()[0].GetName())
	assert.True(t, running.GetLivepatch().GetPatches()[0].GetEnabled())
	assert.Equal(t, "klp", running.GetLivepatch().GetProvider())
	// no client reports a version, a state or CVEs for kpatch
	assert.Empty(t, running.GetLivepatch().GetVersion())
	assert.Empty(t, running.GetLivepatch().GetState())
	assert.Empty(t, running.GetLivepatch().GetCves())

	names := []string{}
	for _, p := range bom.Packages {
		names = append(names, p.GetName())
	}
	assert.Contains(t, names, "kpatch-patch-5_14_0-741_27_1")
}

// TestWindowsHotpatchInSbom covers Windows, which has no kernel live patch:
// a hotpatch is a Windows update that raises the OS build like any other. The
// build and the enrollment label reach the SBOM with the platform, the
// hotpatch state and the installed hotpatch packages with the asset, and no
// kernel is listed.
//
// Measured: Windows Server 2025 Datacenter Azure Edition with hotpatching on,
// 2026-12-13. The query values are what `mql run ssh` returned; on the host,
// Get-WindowsPackage listed Package_for_HotpatchFix_33922 (26100.33922.1.0) as
// "Fix for KB5143588", installed 12/10/2026 5:26:34 AM UTC, the same number
// as the build.
func TestWindowsHotpatchInSbom(t *testing.T) {
	report, err := LoadReport("testdata/windows-hotpatch.json")
	require.NoError(t, err)
	boms := GenerateBom(report)
	require.Len(t, boms, 1)
	bom := boms[0]
	assert.Equal(t, "windows", bom.Asset.Platform.Name)
	assert.Equal(t, "33922", bom.Asset.Platform.Build)
	assert.Equal(t, "true", bom.Asset.Platform.Labels["windows.mondoo.com/hotpatch"])
	assert.Empty(t, bom.Asset.GetKernels())
	assert.Equal(t, sbom.Status_STATUS_SUCCEEDED, bom.Status)

	hp := bom.Asset.GetWindowsHotpatch()
	require.NotNil(t, hp)
	require.NotNil(t, hp.Eligible)
	assert.True(t, hp.GetEligible())
	require.NotNil(t, hp.Enrolled)
	assert.True(t, hp.GetEnrolled())
	assert.Equal(t, "lt_release_svc_hotpatch_im", hp.GetServicingBranch())
	assert.Empty(t, hp.GetEnrollmentPackage())
	assert.Equal(t, int64(8192), hp.GetHotPatchTableSize())
	assert.Nil(t, hp.RebootlessUpdatesPolicy, "null on a server")
	assert.True(t, hp.GetVbsConfigured())
	assert.True(t, hp.GetVbsRunning())

	require.Len(t, hp.GetUpdates(), 1)
	u := hp.GetUpdates()[0]
	assert.Equal(t, "KB5143588", u.GetKb())
	assert.Equal(t, "Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0", u.GetPackageName())
	// the build the hotpatch brings the host to is the platform's version and build
	assert.Equal(t, bom.Asset.Platform.Version+"."+bom.Asset.Platform.Build, u.GetBuild())
	assert.Equal(t, "2026-12-10T05:26:34Z", u.GetInstalledAt())
}

// Synthetic: the two hotpatch queries fail on their own. A failed query is a
// failed field, not a host without hotpatches.
func TestWindowsHotpatchQueryErrors(t *testing.T) {
	var rb BomFields
	require.Error(t, json.Unmarshal([]byte(`{"windows.hotpatch":{"error":"cannot find resource for identifier 'windows.hotpatch'"}}`), &rb))
	require.Error(t, json.Unmarshal([]byte(`{"windows.hotpatch.updates":{"error":"cannot find field 'updates' in windows.hotpatch"}}`), &rb))

	// the state without its updates, as from a provider before the updates
	// field, still reaches the SBOM
	hp := NewWindowsHotpatch(&WindowsHotpatchState{ServicingBranch: "lt_release_svc_prod1"}, nil)
	require.NotNil(t, hp)
	assert.Equal(t, "lt_release_svc_prod1", hp.GetServicingBranch())
	assert.Nil(t, hp.Eligible)
	assert.Empty(t, hp.GetUpdates())

	assert.Nil(t, NewWindowsHotpatch(nil, nil), "nothing on a host where neither query ran")
}

// Synthetic: package names and times hotpatchBuild and utcTimestamp must
// handle besides the measured one.
func TestHotpatchBuildAndTimestamp(t *testing.T) {
	assert.Equal(t, "26100.33922", hotpatchBuild("Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0"))
	assert.Equal(t, "20348.3091", hotpatchBuild("Package_for_HotpatchFix_3091~31bf3856ad364e35~amd64~~20348.3091.1.4"))
	assert.Empty(t, hotpatchBuild("Package_for_HotpatchFix_1"))
	assert.Empty(t, hotpatchBuild("Package_for_HotpatchFix_1~x~amd64~~26100"))
	assert.Empty(t, hotpatchBuild("Package_for_HotpatchFix_1~x~amd64~~a.b.1.0"))
	assert.Empty(t, hotpatchBuild(""))

	assert.Equal(t, "2026-12-10T05:26:34Z", utcTimestamp("2026-12-10T06:26:34.7724508+01:00"))
	assert.Equal(t, "", utcTimestamp(""))
	assert.Equal(t, "12/10/2026", utcTimestamp("12/10/2026"), "kept as it is when it does not parse")
}

// An os provider older than 14.6.1 has no kernel.livepatch, so the livepatch
// query fails. The kernels come from their own query and must survive.
//
// Synthetic: the error text stands for any failure of that one query.
func TestKernelsSurviveFailedLivepatchQuery(t *testing.T) {
	report, err := LoadReport("testdata/kernel-livepatch-unsupported.json")
	require.NoError(t, err)
	boms := GenerateBom(report)
	require.Len(t, boms, 1)
	bom := boms[0]
	assert.Equal(t, sbom.Status_STATUS_PARTIALLY_SUCCEEDED, bom.Status)

	kernels := bom.Asset.GetKernels()
	require.Len(t, kernels, 2)
	for _, k := range kernels {
		assert.Nil(t, k.GetLivepatch(), k.GetName())
	}
}

// Synthetic: a live patch state without a running kernel, because the kernel
// query failed, has nothing to belong to and is dropped.
func TestWithLivepatchNeedsRunningKernel(t *testing.T) {
	state := &KernelLivepatchState{
		Provider: "canonical-livepatch",
		CVEs:     []string{"CVE-2026-31431"},
		Patches:  []KernelLivepatchPatch{{Name: "lkp_Ubuntu_6_8_0_1047_50_aws_121", Enabled: true}},
	}

	assert.Nil(t, WithLivepatch(nil, state))

	notRunning := []*sbom.Kernel{{Name: "6.8.0-1065-aws", Version: "6.8.0-1065.68"}}
	got := WithLivepatch(notRunning, state)
	require.Len(t, got, 1)
	assert.Nil(t, got[0].GetLivepatch())
}

// Synthetic: an Oracle Linux host patched with Ksplice. uname keeps the booted
// release, which stays the kernel's version; the release the kernel is patched
// up to travels in the live patch state.
func TestKspliceEffectiveVersionInSbom(t *testing.T) {
	var state KernelLivepatchState
	require.NoError(t, json.Unmarshal([]byte(`{
  "provider": "ksplice", "version": null, "state": null, "cves": null,
  "effectiveVersion": "5.15.0-209.161.7.2.el8uek.x86_64",
  "patches": [{"name": "ksplice_3wzc8k2f", "enabled": true, "transition": false}]
}`), &state))

	kernels := []*sbom.Kernel{
		{Name: "5.15.0-200.131.27.el8uek.x86_64", Version: "5.15.0-200.131.27.el8uek", Running: true},
		{Name: "5.15.0-209.161.7.2.el8uek.x86_64", Version: "5.15.0-209.161.7.2.el8uek"},
	}
	got := WithLivepatch(kernels, &state)
	require.Len(t, got, 2)
	lp := got[0].GetLivepatch()
	require.NotNil(t, lp)
	assert.Equal(t, "ksplice", lp.GetProvider())
	assert.Equal(t, "5.15.0-209.161.7.2.el8uek.x86_64", lp.GetEffectiveVersion())
	assert.Equal(t, "5.15.0-200.131.27.el8uek", got[0].GetVersion(), "the kernel keeps the booted version")
	require.Len(t, lp.GetPatches(), 1)
	assert.True(t, lp.GetPatches()[0].GetEnabled())
	assert.Nil(t, got[1].GetLivepatch(), "only the running kernel carries live patches")

	// A client with no update applied still reports a release: that is state
	// worth keeping, not an unreadable kernel.
	only := WithLivepatch([]*sbom.Kernel{{Name: "k", Running: true}},
		&KernelLivepatchState{EffectiveVersion: "5.15.0-200.131.27.el8uek.x86_64"})
	require.NotNil(t, only[0].GetLivepatch())
}

// Synthetic: a scan that is not root may not read the state of a Ksplice
// update, so the block carries error text where the booleans belong.
func TestKernelLivepatchStateKeepsRestWhenPatchUnreadable(t *testing.T) {
	const denied = `"Error: open /sys/kernel/ksplice/3wzc8k2f/stage: permission denied"`
	var s KernelLivepatchState
	require.NoError(t, json.Unmarshal([]byte(`{
  "provider": "ksplice", "effectiveVersion": "5.15.0-209.161.7.2.el8uek.x86_64",
  "patches": [
    {"name": "ksplice_3wzc8k2f", "enabled": `+denied+`, "transition": `+denied+`},
    {"name": "livepatch_sample", "enabled": true, "transition": false}
  ]
}`), &s))
	assert.Equal(t, "ksplice", s.Provider)
	assert.Equal(t, "5.15.0-209.161.7.2.el8uek.x86_64", s.EffectiveVersion)
	assert.Equal(t, []KernelLivepatchPatch{{Name: "livepatch_sample", Enabled: true}}, s.Patches,
		"a patch of unknown state is not reported as disabled")
}

// Synthetic: a failed query reports an error object where the state belongs.
// It is a failed field, not a kernel with no live patches.
func TestKernelLivepatchStateRefusesAnError(t *testing.T) {
	var s KernelLivepatchState
	require.Error(t, json.Unmarshal([]byte(`{"error":"cannot find resource for identifier 'kernel.livepatch'"}`), &s))
	require.NoError(t, json.Unmarshal([]byte(`{"provider":null,"version":null,"state":null,"cves":null,"patches":null}`), &s))
	assert.Empty(t, s.Patches)
}

// Synthetic: every field of the state is null when the running kernel's state
// cannot be read, as in an image scan. The kernel then carries no live patch
// message at all.
func TestWithLivepatchUnreadableState(t *testing.T) {
	running := []*sbom.Kernel{{Name: "6.8.0-1047-aws", Version: "6.8.0-1047.50", Running: true}}
	got := WithLivepatch(running, &KernelLivepatchState{})
	require.Len(t, got, 1)
	assert.Nil(t, got[0].GetLivepatch())
}

// opam.packages and vcpkg.packages reach the SBOM like the other language
// package lists: typed by ecosystem, with the purl and the file the package
// was read from.
//
// Synthetic: a hand-written report. The package rows are the ones the opam
// and vcpkg extractors produce for their own test fixtures.
func TestOpamAndVcpkgPackagesInSbom(t *testing.T) {
	report, err := LoadReport("testdata/opam-vcpkg-packages.json")
	require.NoError(t, err)

	boms := GenerateBom(report)
	require.Len(t, boms, 1)

	byPurl := map[string]*sbom.Package{}
	for _, pkg := range boms[0].Packages {
		byPurl[pkg.Purl] = pkg
	}

	dune := byPurl["pkg:opam/dune@3.6.1"]
	require.NotNil(t, dune)
	assert.Equal(t, "dune", dune.Name)
	assert.Equal(t, "3.6.1", dune.Version)
	assert.Equal(t, "opam", dune.Type)
	require.Len(t, dune.EvidenceList, 1)
	assert.Equal(t, "/app/example.opam.locked", dune.EvidenceList[0].Value)

	// a package without a pinned version keeps its versionless purl
	plain := byPurl["pkg:opam/plain"]
	require.NotNil(t, plain)
	assert.Equal(t, "opam", plain.Type)
	assert.Empty(t, plain.Version)

	fmtPkg := byPurl["pkg:vcpkg/fmt@10.2.1"]
	require.NotNil(t, fmtPkg)
	assert.Equal(t, "fmt", fmtPkg.Name)
	assert.Equal(t, "vcpkg", fmtPkg.Type)
}
