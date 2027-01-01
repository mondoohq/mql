// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package generator

import (
	"encoding/json"
	"errors"
	"os"
	"strings"

	"go.mondoo.com/mql/cli/reporter"
	"sigs.k8s.io/yaml"
)

// Structures to parse the data from cnquery report
type BomAsset struct {
	Name     string            `json:"name,omitempty"`
	Platform string            `json:"platform,omitempty"`
	Version  string            `json:"version,omitempty"`
	Build    string            `json:"build,omitempty"`
	Family   []string          `json:"family,omitempty"`
	Arch     string            `json:"arch,omitempty"`
	CPEs     []string          `json:"cpes.map,omitempty"`
	IDs      []string          `json:"ids,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	// PlatformMetadata holds what the OS detector learned about the platform
	// (SLES LTSS and SAP products, Ubuntu Pro, RHEL and Oracle ELS, Windows
	// ESU). The vulnerability database reads it as platform labels to pick
	// the EOL date that applies to the asset.
	PlatformMetadata map[string]string `json:"platformMetadata,omitempty"`
	PlatformTitle    string            `json:"platformTitle,omitempty"`
}

type BomPackage struct {
	Name    string   `json:"name,omitempty"`
	Version string   `json:"version,omitempty"`
	Origin  string   `json:"origin,omitempty"`
	Arch    string   `json:"arch,omitempty"`
	Format  string   `json:"format,omitempty"`
	Purl    string   `json:"purl,omitempty"`
	CPEs    []string `json:"cpes.map,omitempty"`
	// License as the package's own manifest or metadata declared it, e.g. npm
	// package.json `license` or a Python distribution's METADATA. Empty when
	// the query did not select it, or when the package declared none -- the
	// two are indistinguishable here, which is why an empty value records no
	// license entry rather than an unknown one.
	License string `json:"license,omitempty"`
	// used by python packages
	// deprecated: remove once python.packages uses files
	FilePath string `json:"file.path,omitempty"`
	// used by os packages
	FilePaths []string `json:"files.map,omitempty"`
	// used by running binaries, the executable's path
	Path string `json:"path,omitempty"`
	// used by running binaries, the vendor the binary names, if any
	Vendor string `json:"vendor,omitempty"`
	// used by running binaries, the hex SHA-256 digest of the executable
	Sha256 string `json:"sha256,omitempty"`
	// used by running binaries, the evidence the version was read from
	// (goBuildInfo, peVersionInfo, bundleInfo, versionString, installMetadata,
	// symbolTable)
	VersionSource string `json:"versionSource,omitempty"`
	// used by running binaries, the status of the code signature (macOS and
	// Windows), empty where executables carry none
	SignatureStatus string `json:"signatureStatus,omitempty"`
	// used by running binaries, the organizations and the common name in the
	// subject of the certificate that signed the executable
	SignerOrganization []string `json:"signer.subject.organization,omitempty"`
	SignerCommonName   string   `json:"signer.subject.commonName,omitempty"`
	// OSProvided and Source say where an os package came from (ADR 049).
	// OSProvided is a pointer because null, "nothing on the system answered",
	// is not false.
	OSProvided *bool             `json:"osProvided,omitempty"`
	Source     *BomPackageSource `json:"source,omitempty"`
}

// BomPackageSource is the package.source block of the SBOM query.
type BomPackageSource struct {
	Channel string `json:"channel,omitempty"`
	Name    string `json:"name,omitempty"`
	URL     string `json:"url,omitempty"`
}

type KernelInstalled struct {
	Name    string
	Running bool
	Version string
}

// KernelLivepatchPatch is one row of `kernel.livepatch.patches { name enabled
// transition }`, a live patch loaded into the running kernel.
type KernelLivepatchPatch struct {
	Name       string `json:"name"`
	Enabled    bool   `json:"enabled"`
	Transition bool   `json:"transition"`
}

// KernelLivepatchState is `kernel.livepatch { provider version state cves
// effectiveVersion patches { name enabled transition } }`. Every field is null
// when the running kernel's state cannot be read; version, state and cves are
// null unless the Canonical Livepatch client reports on the running kernel,
// and effectiveVersion unless an Oracle Ksplice client does. A pack that does
// not query effectiveVersion leaves it empty.
type KernelLivepatchState struct {
	Provider         string                 `json:"provider"`
	Version          string                 `json:"version"`
	State            string                 `json:"state"`
	CVEs             []string               `json:"cves"`
	EffectiveVersion string                 `json:"effectiveVersion"`
	Patches          []KernelLivepatchPatch `json:"patches"`
}

// UnmarshalJSON refuses a query error in place of the state, so a failed
// livepatch query counts as a failed field rather than as a kernel with no
// live patches. A patch whose enabled or transition could not be read carries
// the error text in its place. It is left out, since the SBOM cannot say that
// a patch's state is unknown, and the rest of the state is kept.
func (s *KernelLivepatchState) UnmarshalJSON(data []byte) error {
	if err := refuseQueryError(data, "kernel.livepatch"); err != nil {
		return err
	}
	type plain KernelLivepatchState
	raw := struct {
		*plain
		Patches []json.RawMessage `json:"patches"`
	}{plain: (*plain)(s)}
	if err := json.Unmarshal(data, &raw); err != nil {
		return err
	}
	s.Patches = nil
	for _, r := range raw.Patches {
		var state struct {
			Enabled    any `json:"enabled"`
			Transition any `json:"transition"`
		}
		if err := json.Unmarshal(r, &state); err != nil {
			return err
		}
		if isErrorText(state.Enabled) || isErrorText(state.Transition) {
			continue
		}
		var p KernelLivepatchPatch
		if err := json.Unmarshal(r, &p); err != nil {
			return err
		}
		s.Patches = append(s.Patches, p)
	}
	return nil
}

// isErrorText reports whether the value of a field in a block is the text of
// the error that field failed with.
func isErrorText(v any) bool {
	text, ok := v.(string)
	return ok && strings.HasPrefix(text, "Error: ")
}

// refuseQueryError returns an error when a query's value is the error object
// of a failed query rather than the resource it asked for.
func refuseQueryError(data []byte, query string) error {
	var probe struct {
		Error *string `json:"error"`
	}
	if err := json.Unmarshal(data, &probe); err == nil && probe.Error != nil {
		return errors.New(query + ": " + *probe.Error)
	}
	return nil
}

// WindowsHotpatchState is `windows.hotpatch { eligible enrolled
// enrollmentPackage servicingBranch hotPatchTableSize rebootlessUpdatesPolicy
// vbsConfigured vbsRunning }`. A field is null when the provider cannot
// read it.
type WindowsHotpatchState struct {
	Eligible                *bool  `json:"eligible"`
	Enrolled                *bool  `json:"enrolled"`
	EnrollmentPackage       string `json:"enrollmentPackage"`
	ServicingBranch         string `json:"servicingBranch"`
	HotPatchTableSize       *int64 `json:"hotPatchTableSize"`
	RebootlessUpdatesPolicy *bool  `json:"rebootlessUpdatesPolicy"`
	VbsConfigured           *bool  `json:"vbsConfigured"`
	VbsRunning              *bool  `json:"vbsRunning"`
}

// UnmarshalJSON refuses a query error in place of the state, so a failed
// query counts as a failed field.
func (s *WindowsHotpatchState) UnmarshalJSON(data []byte) error {
	if err := refuseQueryError(data, "windows.hotpatch"); err != nil {
		return err
	}
	type plain WindowsHotpatchState
	return json.Unmarshal(data, (*plain)(s))
}

// WindowsHotpatchUpdate is one row of `windows.hotpatch.updates { kbId
// updateId date }`: the KB, the servicing package and its install time.
type WindowsHotpatchUpdate struct {
	KbID     string `json:"kbId"`
	UpdateID string `json:"updateId"`
	Date     string `json:"date"`
}

type BomFields struct {
	Asset    *BomAsset    `json:"asset,omitempty"`
	Packages []BomPackage `json:"packages.list,omitempty"`
	// PackageSources is the SBOM pack's separate query for where os packages
	// came from (ADR 049), `packages.where(...) { name version arch format
	// osProvided source { ... } }`. It is its own query so that a provider
	// without those fields fails only it, not the package list; its entries
	// are merged into Packages by format, name, version and arch.
	PackageSources        []BomPackage      `json:"packages.where.list,omitempty"`
	PythonPackages        []BomPackage      `json:"python.packages,omitempty"`
	NpmPackages           []BomPackage      `json:"npm.packages.list,omitempty"`
	GoPackages            []BomPackage      `json:"go.packages.list,omitempty"`
	JavaPackages          []BomPackage      `json:"java.packages.list,omitempty"`
	RustPackages          []BomPackage      `json:"rust.packages.list,omitempty"`
	DotnetPackages        []BomPackage      `json:"dotnet.packages.list,omitempty"`
	PhpPackages           []BomPackage      `json:"php.packages.list,omitempty"`
	GithubActionsPackages []BomPackage      `json:"githubactions.packages.list,omitempty"`
	SwiftPackages         []BomPackage      `json:"swift.packages.list,omitempty"`
	TerraformPackages     []BomPackage      `json:"terraform.packages.list,omitempty"`
	JenkinsPackages       []BomPackage      `json:"jenkins.packages.list,omitempty"`
	WordpressPackages     []BomPackage      `json:"wordpress.packages.list,omitempty"`
	RubyPackages          []BomPackage      `json:"ruby.packages.list,omitempty"`
	DartPackages          []BomPackage      `json:"dart.packages.list,omitempty"`
	HaskellPackages       []BomPackage      `json:"haskell.packages.list,omitempty"`
	ElixirPackages        []BomPackage      `json:"elixir.packages.list,omitempty"`
	ErlangPackages        []BomPackage      `json:"erlang.packages.list,omitempty"`
	PrologPackages        []BomPackage      `json:"prolog.packages.list,omitempty"`
	JuliaPackages         []BomPackage      `json:"julia.packages.list,omitempty"`
	CondaPackages         []BomPackage      `json:"conda.packages.list,omitempty"`
	RPackages             []BomPackage      `json:"r.packages.list,omitempty"`
	LuaPackages           []BomPackage      `json:"lua.packages.list,omitempty"`
	OpamPackages          []BomPackage      `json:"opam.packages.list,omitempty"`
	VcpkgPackages         []BomPackage      `json:"vcpkg.packages.list,omitempty"`
	FirmwareDevices       []BomPackage      `json:"firmware.devices,omitempty"`
	KernelInstalled       []KernelInstalled `json:"kernel.installed,omitempty"`
	// KernelLivepatch is the SBOM pack's separate livepatch query. It is its
	// own query so that a provider without kernel.livepatch (before os 14.6.1)
	// fails only it, not the kernel list. It belongs to the running kernel.
	KernelLivepatch *KernelLivepatchState `json:"kernel.livepatch,omitempty"`
	// WindowsHotpatch and WindowsHotpatchUpdates are the SBOM pack's two
	// Windows hotpatch queries. The updates are their own query so that a
	// provider without windows.hotpatch.updates (before os 14.68.2) fails
	// only it, and the state survives.
	WindowsHotpatch        *WindowsHotpatchState   `json:"windows.hotpatch,omitempty"`
	WindowsHotpatchUpdates []WindowsHotpatchUpdate `json:"windows.hotpatch.updates,omitempty"`
	// PrinterDrivers are read from the Windows print spooler rather than from
	// installed software: a driver delivered as an INF/CAB package lands in the
	// driver store and creates no Add/Remove Programs entry, so a software
	// inventory cannot see it while the spooler is still loading it.
	//
	// The key is the compiled datapoint label for a list resource, which is
	// "<resource>.list" -- the same shape as packages.list and
	// npm.packages.list.
	PrinterDrivers []BomPackage `json:"windows.printerDrivers.list,omitempty"`
	// RunningBinaries are the executables of running processes that no
	// installed package owns. The query filters the list with where(), which
	// is why the compiled label is "runningBinaries.where.list".
	RunningBinaries []BomPackage `json:"runningBinaries.where.list,omitempty"`
}

func (b *BomFields) ToJSON() ([]byte, error) {
	return json.Marshal(b)
}

func LoadReport(filename string) (*reporter.Report, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return nil, err
	}
	var report *reporter.Report
	err = yaml.Unmarshal(data, &report)
	if err != nil {
		return nil, err
	}
	return report, nil
}
