// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package generator

import (
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/errors"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/cli/reporter"
	"go.mondoo.com/mql/mrn"
	"go.mondoo.com/mql/sbom"
	"go.mondoo.com/mql/utils/sortx"
)

var LABEL_KERNEL_RUNNING = "mondoo.com/os/kernel-running"

// languagePackages maps the packages one language ecosystem reported into SBOM
// packages.
//
// Most ecosystems' mappings are identical apart from the package type, so they
// share one constructor rather than a copy each. That is not only tidiness: a
// field added to the mapping has to reach every ecosystem, and a row of
// hand-maintained copies is exactly the shape where it reaches all but one, and
// the last is found later by a user whose SBOM is missing it.
func languagePackages(pkgs []BomPackage, pkgType string) []*sbom.Package {
	out := make([]*sbom.Package, 0, len(pkgs))
	for _, pkg := range pkgs {
		out = append(out, languagePackage(pkg, pkgType))
	}
	return out
}

// purlType reads the type out of a purl ("pkg:<type>/..."), falling back to
// fallback when the purl is absent or malformed. It exists for ecosystems whose
// one resource reports more than one kind of artifact.
func purlType(purl, fallback string) string {
	rest, ok := strings.CutPrefix(purl, "pkg:")
	if !ok {
		return fallback
	}
	t, _, ok := strings.Cut(rest, "/")
	if !ok || t == "" {
		return fallback
	}
	return t
}

// languagePackage maps one reported package, for the ecosystems whose loop
// carries something of its own and cannot use languagePackages.
func languagePackage(pkg BomPackage, pkgType string) *sbom.Package {
	bomPkg := &sbom.Package{
		Name:    pkg.Name,
		Version: pkg.Version,
		Purl:    pkg.Purl,
		Cpes:    pkg.CPEs,
		Type:    pkgType,
		// The legacy scalar stays written alongside the list. Nothing populates
		// it from the list, so a consumer that has not migrated would otherwise
		// see nothing where a license was reported.
		License:  pkg.License, //nolint:staticcheck // kept for consumers that have not moved to Licenses
		Licenses: sbom.DeclaredLicenses(pkg.License),
		// Scope and Direct are passed through as the manifest stated them. An
		// empty scope and a nil direct both mean "not stated" and stay that way.
		Scope:  pkg.Scope,
		Direct: pkg.Direct,
	}

	for _, filepath := range pkg.FilePaths {
		bomPkg.EvidenceList = append(bomPkg.EvidenceList, &sbom.Evidence{
			Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
			Value: filepath,
		})
	}

	return bomPkg
}

// GenerateBom generates a BOM from a cnquery json report collection
func GenerateBom(r *reporter.Report) []*sbom.Sbom {
	if r == nil {
		return nil
	}

	generator := &sbom.Generator{
		Vendor:  "Mondoo, Inc.",
		Name:    "mql",
		Version: mql.Version,
		Url:     "https://mondoo.com",
	}
	now := time.Now().UTC().Format(time.RFC3339)

	boms := []*sbom.Sbom{}
	for mrn := range r.Assets {
		asset := r.Assets[mrn]
		bom := &sbom.Sbom{
			Generator: generator,
			Timestamp: now,
			Status:    sbom.Status_STATUS_SUCCEEDED,
		}

		bom.Asset = &sbom.Asset{
			Name:        asset.GetName(),
			PlatformIds: nil,
			Platform:    &sbom.Platform{},
			Labels:      asset.GetLabels(),
			ExternalIds: []*sbom.ExternalID{},
			TraceId:     asset.GetTraceId(),
		}

		bom.Packages = []*sbom.Package{}

		// extract os packages and python packages
		dataPoints := r.Data[mrn]
		if dataPoints == nil {
			bom.Status = sbom.Status_STATUS_FAILED
			bom.ErrorMessage = "no data points found"
			boms = append(boms, bom)
			continue
		}
		// ensure deterministic order of enumeration
		keys := sortx.Keys(dataPoints.Values)
		// fieldErrors collects one message per data point that could not be
		// consumed (e.g. a provider crashed mid-scan and left that field's
		// content an error rather than the expected shape). The BOM still
		// builds from whatever other data points did decode, so this is a
		// partial result, not a failed one -- matching cnspec's aibom
		// generator (internal/aibom/generator/generator.go), which treats
		// the same per-data-point decode failure as PARTIALLY_SUCCEEDED
		// rather than FAILED.
		//
		// decodedCount tracks how many data points decoded successfully, so
		// "everything failed" can be told apart from "everything decoded but
		// legitimately produced zero packages" (e.g. an asset with no
		// installed software). Using len(bom.Packages) == 0 for that instead
		// would be wrong on both sides: it would call a BOM with zero
		// packages "failed" even though every data point decoded fine, and
		// it would call a BOM with some packages "partially succeeded" even
		// if every data point failed to decode but happened to still leave
		// packages from a still-standing field (see PrinterDrivers below,
		// which can append before an error on a later key). Basing it on
		// decode success -- not package count -- is correct either way.
		var fieldErrors []string
		var decodedCount int
		var runningBinaries []BomPackage
		// packageSources collects the separate package-source query's
		// entries; they are merged once every data point is read, since the
		// queries come in no fixed order.
		packageSources := map[string]BomPackage{}
		// kernels and livepatches come from two queries in no fixed order;
		// the state is attached to the running kernel once both are read.
		var kernels []*sbom.Kernel
		var livepatch *KernelLivepatchState
		// the Windows hotpatch state and its updates are two queries too
		var hotpatch *WindowsHotpatchState
		var hotpatchUpdates []WindowsHotpatchUpdate
		for _, k := range keys {
			dataValue := dataPoints.Values[k]
			jsondata, err := reporter.JsonValue(dataValue.Content)
			if err != nil {
				fieldErrors = append(fieldErrors, k+": "+errors.Wrap(err, "failed to parse json data").Error())
				continue
			}
			rb := BomFields{}
			err = json.Unmarshal(jsondata, &rb)
			if err != nil {
				fieldErrors = append(fieldErrors, k+": "+errors.Wrap(err, "failed to parse bom fields json data").Error())
				continue
			}
			decodedCount++
			if rb.Asset != nil {
				bom.Asset.Name = rb.Asset.Name
				bom.Asset.Platform.Name = rb.Asset.Platform
				bom.Asset.Platform.Version = rb.Asset.Version
				bom.Asset.Platform.Build = rb.Asset.Build
				bom.Asset.Platform.Family = rb.Asset.Family
				bom.Asset.Platform.Arch = rb.Asset.Arch
				bom.Asset.Platform.Cpes = rb.Asset.CPEs
				bom.Asset.Platform.Labels = platformLabels(rb.Asset.Labels, rb.Asset.PlatformMetadata)
				bom.Asset.PlatformIds = enrichPlatformIds(rb.Asset.IDs)
				bom.Asset.Platform.Title = rb.Asset.PlatformTitle
			}

			if bom.Asset == nil {
				bom.Asset = &sbom.Asset{}
			}
			if bom.Asset.Labels == nil {
				bom.Asset.Labels = map[string]string{}
			}

			// store version of running kernel
			for _, kernel := range rb.KernelInstalled {
				if kernel.Running {
					bom.Asset.Labels[LABEL_KERNEL_RUNNING] = kernel.Version
				}
				kernels = append(kernels, &sbom.Kernel{
					Name:    kernel.Name,
					Version: kernel.Version,
					Running: kernel.Running,
				})
			}
			if rb.KernelLivepatch != nil {
				livepatch = rb.KernelLivepatch
			}
			if rb.WindowsHotpatch != nil {
				hotpatch = rb.WindowsHotpatch
			}
			hotpatchUpdates = append(hotpatchUpdates, rb.WindowsHotpatchUpdates...)

			// Windows print drivers. Their purl is built by the resource
			// (providers/os/resources/windows/printerdriver.go) and is empty
			// when the spooler reports no manufacturer or no name -- a driver
			// name alone does not identify a driver, since "PCL 6 Driver" names
			// a page description language that every printer vendor ships one
			// for. Such a driver is still listed, it just carries no purl.
			for _, drv := range rb.PrinterDrivers {
				bom.Packages = append(bom.Packages, &sbom.Package{
					Name:    drv.Name,
					Version: drv.Version,
					Purl:    drv.Purl,
					Cpes:    drv.CPEs,
					Type:    "windows-driver",
				})
			}

			for _, src := range rb.PackageSources {
				packageSources[packageSourceKey(src.Format, src.Name, src.Version, src.Arch)] = src
			}

			if rb.Packages != nil {
				for _, pkg := range rb.Packages {
					bomPkg := &sbom.Package{
						Name:         pkg.Name,
						Version:      pkg.Version,
						Architecture: pkg.Arch,
						Origin:       pkg.Origin,
						Purl:         pkg.Purl,
						Cpes:         pkg.CPEs,
						Type:         pkg.Format,
						License:      pkg.License, //nolint:staticcheck // kept for consumers that have not moved to Licenses
						Licenses:     sbom.DeclaredLicenses(pkg.License),
						OsProvided:   pkg.OSProvided,
					}
					if pkg.Source != nil && pkg.Source.Channel != "" {
						bomPkg.Source = &sbom.PackageSource{
							Channel: pkg.Source.Channel,
							Name:    pkg.Source.Name,
							Url:     pkg.Source.URL,
						}
					}

					for _, filepath := range pkg.FilePaths {
						bomPkg.EvidenceList = append(bomPkg.EvidenceList, &sbom.Evidence{
							Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
							Value: filepath,
						})
					}

					bom.Packages = append(bom.Packages, bomPkg)
				}
			}

			for _, pkg := range rb.PythonPackages {
				bomPkg := &sbom.Package{
					Name:     pkg.Name,
					Version:  pkg.Version,
					Purl:     pkg.Purl,
					Cpes:     pkg.CPEs,
					Type:     "pypi",
					License:  pkg.License, //nolint:staticcheck // kept for consumers that have not moved to Licenses
					Licenses: sbom.DeclaredLicenses(pkg.License),
				}

				// deprecated path, all files are now in the FilePaths field
				// TODO: update once the python resource returns multiple results
				if pkg.FilePath != "" {
					bomPkg.EvidenceList = append(bomPkg.EvidenceList, &sbom.Evidence{
						Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
						Value: pkg.FilePath,
					})
				}

				for _, filepath := range pkg.FilePaths {
					bomPkg.EvidenceList = append(bomPkg.EvidenceList, &sbom.Evidence{
						Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
						Value: filepath,
					})
				}

				bom.Packages = append(bom.Packages, bomPkg)
			}

			bom.Packages = append(bom.Packages, languagePackages(rb.NpmPackages, "npm")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.GoPackages, "go-module")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.JavaPackages, "maven")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.RustPackages, "cargo")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.DotnetPackages, "nuget")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.PhpPackages, "composer")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.GithubActionsPackages, "github-action")...)

			for _, pkg := range rb.SwiftPackages {
				pkgType := "swift"
				if strings.HasPrefix(pkg.Purl, "pkg:cocoapods/") {
					pkgType = "cocoapods"
				}
				bom.Packages = append(bom.Packages, languagePackage(pkg, pkgType))
			}

			// A Terraform workspace reports providers and modules together,
			// and a module's coordinate depends on where it is fetched from.
			// Hardcoding "terraform" here would label every module as a
			// provider, so the type comes from the purl the extractor built.
			for _, pkg := range rb.TerraformPackages {
				bom.Packages = append(bom.Packages, languagePackage(pkg, purlType(pkg.Purl, "terraform")))
			}

			bom.Packages = append(bom.Packages, languagePackages(rb.JenkinsPackages, "jenkins-plugin")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.WordpressPackages, "wordpress-plugin")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.RubyPackages, "gem")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.DartPackages, "pub")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.HaskellPackages, "hackage")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.ElixirPackages, "hex")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.ErlangPackages, "hex")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.PrologPackages, "swi-prolog")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.JuliaPackages, "julia")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.CondaPackages, "conda")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.RPackages, "cran")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.LuaPackages, "luarocks")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.OpamPackages, "opam")...)

			bom.Packages = append(bom.Packages, languagePackages(rb.VcpkgPackages, "vcpkg")...)

			for _, pkg := range rb.FirmwareDevices {
				bomPkg := &sbom.Package{
					Name:    pkg.Name,
					Version: pkg.Version,
					Purl:    pkg.Purl,
					Type:    "firmware",
				}

				bom.Packages = append(bom.Packages, bomPkg)
			}

			runningBinaries = append(runningBinaries, rb.RunningBinaries...)
		}

		bom.Packages = append(bom.Packages, runningBinaryPackages(runningBinaries)...)

		// Stamp a stable bom_ref on every component (purl-when-present, else a
		// synthesized fallback) so renders are reproducible and dependency-graph
		// edges have a stable endpoint to reference. Only fills empties, so a ref
		// already carried from a lockfile is preserved.
		for _, pkg := range bom.Packages {
			if pkg.BomRef == "" {
				pkg.BomRef = sbom.BomRefFor(pkg)
			}
		}
		applyPackageSources(bom.Packages, packageSources)
		bom.Asset.Kernels = WithLivepatch(kernels, livepatch)
		bom.Asset.WindowsHotpatch = NewWindowsHotpatch(hotpatch, hotpatchUpdates)

		if len(fieldErrors) > 0 {
			if decodedCount == 0 {
				// Every data point failed to decode: nothing usable was
				// produced for this asset, so a BOM with zero packages here
				// is a genuine failure, not a partial success.
				bom.Status = sbom.Status_STATUS_FAILED
			} else {
				bom.Status = sbom.Status_STATUS_PARTIALLY_SUCCEEDED
			}
			bom.ErrorMessage = strings.Join(fieldErrors, "; ")
		}

		boms = append(boms, bom)
	}
	return boms
}

// runningBinaryPackages maps the executables of running processes that no
// installed package owns into SBOM packages.
//
// A binary is reported by what the file is: its name, the version read from
// it, the vendor it names as its supplier, its path and its SHA-256 digest. It carries no purl or CPE: the purl is
// derived from these downstream, where the digest identifies the exact file
// even when no version was found.
//
// Two different files of one name, both without a version, are the same
// component by name, so a binary's bom_ref is its path, which keeps both in
// the rendered document; the renderers keep only the first package of a
// bom_ref.
func runningBinaryPackages(bins []BomPackage) []*sbom.Package {
	out := make([]*sbom.Package, 0, len(bins))
	for _, bin := range bins {
		pkg := &sbom.Package{
			Name:    bin.Name,
			Version: bin.Version,
			Vendor:  bin.Vendor,
			// the vendor the file names supplied it; Supplier is what the
			// CycloneDX and SPDX renderers write
			Supplier: bin.Vendor,
			Type:     "binary",
		}
		if bin.Path != "" {
			pkg.BomRef = "binary:" + bin.Path
			pkg.EvidenceList = []*sbom.Evidence{{
				Type:  sbom.EvidenceType_EVIDENCE_TYPE_FILE,
				Value: bin.Path,
			}}
		}
		if bin.Sha256 != "" {
			pkg.Hashes = []*sbom.Hash{{Alg: "SHA-256", Value: bin.Sha256}}
		}
		pkg.IdentityEvidence = binaryIdentityEvidence(bin)
		if bin.SignatureStatus != "" {
			pkg.Signature = &sbom.CodeSignature{
				Status:             bin.SignatureStatus,
				SignerOrganization: strings.Join(bin.SignerOrganization, ", "),
				SignerCommonName:   bin.SignerCommonName,
			}
		}
		out = append(out, pkg)
	}
	return out
}

// binaryVersionEvidence maps the evidence a binary's version was read from to
// the CycloneDX identity technique that read it and how far the evidence is
// to be trusted. Metadata the toolchain or the platform writes into the file
// is the strongest; a version string found by pattern in the binary the
// weakest.
var binaryVersionEvidence = map[string]struct {
	technique  string
	confidence float64
}{
	// the build information the Go toolchain embeds
	"goBuildInfo": {"binary-analysis", 1.0},
	// the Windows version resource the vendor compiled into the file
	"peVersionInfo": {"binary-analysis", 0.9},
	// the Info.plist of the macOS application bundle
	"bundleInfo": {"manifest-analysis", 0.9},
	// a file shipped beside the binary, such as a JDK's release file
	"installMetadata": {"manifest-analysis", 0.8},
	// the address-loading instructions of the functions that hold the version
	// of a mongod, found through its ELF symbol table
	"symbolTable": {"binary-analysis", 0.8},
	// a version string matched inside the binary
	"versionString": {"binary-analysis", 0.7},
}

// binaryIdentityEvidence says how a binary's version was concluded, or nil
// when it has none, or none from known evidence.
func binaryIdentityEvidence(bin BomPackage) []*sbom.IdentityEvidence {
	ev, ok := binaryVersionEvidence[bin.VersionSource]
	if bin.Version == "" || !ok {
		return nil
	}
	return []*sbom.IdentityEvidence{{
		Field:          "version",
		ConcludedValue: bin.Version,
		Technique:      ev.technique,
		Confidence:     ev.confidence,
		Value:          bin.VersionSource,
	}}
}

// enrichPlatformIds adds the platform id based on cnquery ids
// - AWS EC2 instance ARN
func enrichPlatformIds(ids []string) []string {
	platformIds := []string{}
	for i := range ids {
		platformIds = append(platformIds, ids[i])

		// handle AWS EC2 instance platform identifier and generate AWS ARN as additional identifier
		// EC2 arns have the following format arn:aws:ec2:<REGION>:<ACCOUNT_ID>:instance/<instance-id>
		// //platformid.api.mondoo.app/runtime/aws/ec2/v1/accounts/12345678910/regions/us-east-1/instances/i-1234567890abcdef0
		if strings.HasPrefix(ids[i], "//platformid.api.mondoo.app/runtime/aws/ec2/v1") {
			ec2mrn, err := mrn.NewMRN(ids[i])
			if err != nil {
				continue
			}

			accountID, _ := ec2mrn.ResourceID("accounts")
			region, _ := ec2mrn.ResourceID("regions")
			instanceID, _ := ec2mrn.ResourceID("instances")

			if accountID != "" && region != "" && instanceID != "" {
				platformIds = append(platformIds, fmt.Sprintf("arn:aws:ec2:%s:%s:instance/%s", region, accountID, instanceID))
			}
		}
	}
	return platformIds
}

// platformLabels merges the asset labels with the platform metadata into the
// labels of the SBOM platform, metadata last, the order the vulnerability
// database merges them in for an EOL lookup. The extended support programs
// (SLES LTSS, Ubuntu Pro, ELS, ESU) are detected into the metadata, so without
// it the lookup falls back to the end of general support.
func platformLabels(labels, metadata map[string]string) map[string]string {
	if len(metadata) == 0 {
		return labels
	}
	merged := make(map[string]string, len(labels)+len(metadata))
	maps.Copy(merged, labels)
	maps.Copy(merged, metadata)
	return merged
}

// packageSourceKey identifies an os package across the package query and the
// package-source query.
func packageSourceKey(format, name, version, arch string) string {
	return format + "\x00" + name + "\x00" + version + "\x00" + arch
}

// applyPackageSources sets where each package came from, from the separate
// package-source query. A package the package query already carried a source
// for keeps it.
func applyPackageSources(pkgs []*sbom.Package, sources map[string]BomPackage) {
	if len(sources) == 0 {
		return
	}
	for _, pkg := range pkgs {
		src, ok := sources[packageSourceKey(pkg.Type, pkg.Name, pkg.Version, pkg.Architecture)]
		if !ok {
			continue
		}
		if pkg.OsProvided == nil {
			pkg.OsProvided = src.OSProvided
		}
		if pkg.Source == nil && src.Source != nil && src.Source.Channel != "" {
			pkg.Source = &sbom.PackageSource{Channel: src.Source.Channel, Name: src.Source.Name, Url: src.Source.URL}
		}
	}
}

// WithLivepatch puts the live patch state on the running kernel and returns
// the kernels. A live patch changes only the kernel in memory, so the other
// installed kernels never carry one. A state without a running kernel to hold
// it, because the kernel query failed, is dropped. state is the result of the
// SBOM pack's kernel.livepatch query, decoded into KernelLivepatchState.
func WithLivepatch(kernels []*sbom.Kernel, state *KernelLivepatchState) []*sbom.Kernel {
	if state == nil {
		return kernels
	}
	for _, k := range kernels {
		if !k.Running {
			continue
		}
		if state.Provider == "" && state.Version == "" && state.State == "" &&
			len(state.CVEs) == 0 && len(state.Patches) == 0 {
			// every field null: the running kernel's state could not be read
			break
		}
		k.Livepatch = &sbom.KernelLivepatch{
			Provider: state.Provider,
			Version:  state.Version,
			State:    state.State,
			Cves:     state.CVEs,
		}
		for _, p := range state.Patches {
			k.Livepatch.Patches = append(k.Livepatch.Patches, &sbom.KernelLivepatchPatch{
				Name:       p.Name,
				Enabled:    p.Enabled,
				Transition: p.Transition,
			})
		}
		break
	}
	return kernels
}

// NewWindowsHotpatch builds the SBOM's hotpatch state from the results of the
// SBOM pack's windows.hotpatch and windows.hotpatch.updates queries, decoded
// into WindowsHotpatchState and WindowsHotpatchUpdate. Either query can fail on
// its own; nil when neither returned anything.
func NewWindowsHotpatch(state *WindowsHotpatchState, updates []WindowsHotpatchUpdate) *sbom.WindowsHotpatch {
	if state == nil && len(updates) == 0 {
		return nil
	}
	res := &sbom.WindowsHotpatch{}
	if state != nil {
		res.Eligible = state.Eligible
		res.Enrolled = state.Enrolled
		res.EnrollmentPackage = state.EnrollmentPackage
		res.ServicingBranch = state.ServicingBranch
		res.HotPatchTableSize = state.HotPatchTableSize
		res.RebootlessUpdatesPolicy = state.RebootlessUpdatesPolicy
		res.VbsConfigured = state.VbsConfigured
		res.VbsRunning = state.VbsRunning
	}
	for _, u := range updates {
		res.Updates = append(res.Updates, &sbom.WindowsHotpatchUpdate{
			Kb:          u.KbID,
			PackageName: u.UpdateID,
			Build:       hotpatchBuild(u.UpdateID),
			InstalledAt: utcTimestamp(u.Date),
		})
	}
	return res
}

// hotpatchBuild returns the OS build a hotpatch package raises the host to,
// the first two parts of the package version:
// Package_for_HotpatchFix_33922~31bf3856ad364e35~amd64~~26100.33922.1.0 is
// 26100.33922. Empty when the name has no version.
func hotpatchBuild(pkg string) string {
	i := strings.LastIndex(pkg, "~")
	if i < 0 {
		return ""
	}
	parts := strings.Split(pkg[i+1:], ".")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return ""
	}
	for _, p := range parts[:2] {
		if _, err := strconv.Atoi(p); err != nil {
			return ""
		}
	}
	return parts[0] + "." + parts[1]
}

// utcTimestamp normalizes an RFC 3339 time to UTC, to the second. A value
// that does not parse is kept as it is; an empty one stays empty.
func utcTimestamp(v string) string {
	if v == "" {
		return ""
	}
	t, err := time.Parse(time.RFC3339Nano, v)
	if err != nil {
		return v
	}
	return t.UTC().Truncate(time.Second).Format(time.RFC3339)
}
