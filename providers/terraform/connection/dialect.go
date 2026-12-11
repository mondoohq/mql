// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/rs/zerolog/log"
)

// Dialect names the tool a configuration is written for.
//
// Terraform and OpenTofu share the HCL language and the `terraform show -json`
// representation, so they are read by the same resources. What differs is which
// files on disk make up a configuration: OpenTofu additionally reads a
// .tofu-flavored set, and prefers it over the .tf equivalent.
type Dialect string

const (
	DialectTerraform Dialect = "terraform"
	DialectOpenTofu  Dialect = "opentofu"
)

// OptionDialect is the connection option carrying an explicitly chosen dialect.
//
// On the command line it is set from the connector the user invoked: the
// `terraform` connector records Terraform, the `opentofu` connector records
// OpenTofu. An inventory can set it directly. Left unset -- which is what a git
// integration produces, since it names no tool -- the dialect is detected: an
// HCL configuration from its .tofu files and working directory, a plan or state
// file from the registry its providers came from.
const OptionDialect = "iac-tool"

// DialectForConnector maps a connector name onto the dialect it selects, and
// reports whether the name was one this provider serves.
//
// The two tools get a connector each, so invoking one is how a user says which
// tool the configuration belongs to. That has to be a distinct signal from "no
// choice was made": a name this provider does not serve leaves the dialect
// unset rather than quietly meaning Terraform, so an unrecognized caller falls
// back to detection instead of forcing a tool it never named.
//
// This is the one place the spellings are matched. ParseDialect is the same
// match with a default, for the callers that have no "unset" to represent.
func DialectForConnector(name string) (Dialect, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "opentofu", "tofu":
		return DialectOpenTofu, true
	case "terraform", "tf":
		return DialectTerraform, true
	default:
		return "", false
	}
}

// ParseDialect maps a recorded option value onto a dialect, defaulting to
// Terraform for anything unrecognized.
//
// The option is written from a connector name, so it accepts exactly the
// spellings a connector does; an inventory that sets something else gets the
// default rather than an error, because a connection option is not the place to
// fail a scan over a typo.
func ParseDialect(s string) Dialect {
	if dialect, ok := DialectForConnector(s); ok {
		return dialect
	}
	return DialectTerraform
}

// fileClass groups the configuration file kinds. Precedence applies within one
// class: main.tofu replaces main.tf, but never main.tf.json, which belongs to a
// different class.
//
// Variable files have no OpenTofu flavor. OpenTofu loads terraform.tfvars,
// terraform.tfvars.json and *.auto.tfvars[.json] exactly as Terraform does, and
// never auto-loads a file named .tofuvars, so such a file is not part of the
// configuration either tool applies.
type fileClass int

const (
	classConfig     fileClass = iota // .tf           / .tofu
	classConfigJSON                  // .tf.json      / .tofu.json
	classVars                        // .tfvars
	classVarsJSON                    // .tfvars.json
)

// configExtensions maps a file suffix onto its class and dialect.
//
// Order matters. The longest suffix has to be tested first, so that
// prod.tfvars.json is recognized as a JSON variables file rather than falling
// through to a shorter, differently-classed suffix.
var configExtensions = []struct {
	suffix  string
	class   fileClass
	dialect Dialect
}{
	{".tofu.json", classConfigJSON, DialectOpenTofu},
	{".tofu", classConfig, DialectOpenTofu},
	{".tfvars.json", classVarsJSON, DialectTerraform},
	{".tfvars", classVars, DialectTerraform},
	{".tf.json", classConfigJSON, DialectTerraform},
	{".tf", classConfig, DialectTerraform},
}

// configFile is a path recognized as part of a Terraform or OpenTofu
// configuration.
type configFile struct {
	path    string
	class   fileClass
	dialect Dialect

	// dir and stem identify the slot this file occupies. Together with class
	// they are what a .tofu file overrides: same directory, same name, same
	// kind of file.
	dir  string
	stem string
}

// classifyConfigFile recognizes a configuration file by its extension. A file
// whose whole name is the extension (".tf") is not a configuration file, since
// there is no name left to match a .tofu override against.
func classifyConfigFile(path string) (configFile, bool) {
	name := filepath.Base(path)
	for _, ext := range configExtensions {
		if len(name) > len(ext.suffix) && strings.HasSuffix(name, ext.suffix) {
			return configFile{
				path:    path,
				class:   ext.class,
				dialect: ext.dialect,
				dir:     filepath.Dir(path),
				stem:    strings.TrimSuffix(name, ext.suffix),
			}, true
		}
	}
	return configFile{}, false
}

// resolvedConfig is the outcome of applying OpenTofu's precedence rules to a
// set of candidate paths.
type resolvedConfig struct {
	// Configs are the configuration files to parse, sorted.
	Configs []string
	// Vars are the variable definition files to read, sorted.
	Vars []string
	// Dialect is DialectOpenTofu when any .tofu-flavored file is part of the
	// configuration, whether or not it overrode anything.
	Dialect Dialect
	// Overridden lists the .tf files that a .tofu file replaced, sorted. They
	// are reported so a scan can explain why a file on disk was not read.
	Overridden []string
	// Ignored lists the .tofu-flavored files skipped because the dialect was
	// forced to Terraform, sorted. Terraform does not read them, so neither do
	// we, but a scan that found nothing else needs to be able to say that an
	// OpenTofu configuration was sitting there.
	Ignored []string
}

// hasTofuFiles reports whether the directory holds any .tofu-flavored file,
// read or ignored.
func (r resolvedConfig) hasTofuFiles() bool {
	if len(r.Ignored) > 0 {
		return true
	}
	for _, p := range r.Configs {
		if f, ok := classifyConfigFile(p); ok && f.dialect == DialectOpenTofu {
			return true
		}
	}
	return false
}

// slot identifies the position a .tofu file competes for.
type slot struct {
	dir   string
	stem  string
	class fileClass
}

// resolveConfigFiles picks the configuration files a given tool would read.
//
// Under DialectOpenTofu, OpenTofu's precedence applies: it loads foo.tofu
// *instead of* foo.tf when both are present, and likewise foo.tofu.json
// instead of foo.tf.json. The rule is per directory and per file
// name -- a.tofu overrides a.tf and leaves b.tf alone. Reading the .tf file in
// that situation would describe configuration that OpenTofu never applies.
//
// Under DialectTerraform the .tofu-flavored files are skipped entirely rather
// than allowed to override anything, which is what a repository shared between
// the two tools looks like to Terraform.
//
// An empty dialect detects instead of choosing: any .tofu-flavored file present
// means the configuration is OpenTofu's. That is for callers that name no tool,
// such as a git integration.
//
// Paths that are not configuration files are ignored.
func resolveConfigFiles(paths []string, forced Dialect) resolvedConfig {
	chosen := make(map[slot]configFile, len(paths))
	var overridden, ignored []string

	for _, p := range paths {
		f, ok := classifyConfigFile(p)
		if !ok {
			continue
		}
		if forced == DialectTerraform && f.dialect == DialectOpenTofu {
			ignored = append(ignored, f.path)
			continue
		}

		key := slot{dir: f.dir, stem: f.stem, class: f.class}
		prev, exists := chosen[key]
		if !exists {
			chosen[key] = f
			continue
		}

		// Same slot, so one of the two is the OpenTofu override. Two files of
		// the same dialect cannot collide here: the extension is part of the
		// name, so they would occupy different slots.
		if f.dialect == DialectOpenTofu && prev.dialect == DialectTerraform {
			chosen[key] = f
			overridden = append(overridden, prev.path)
		} else if f.dialect == DialectTerraform && prev.dialect == DialectOpenTofu {
			overridden = append(overridden, f.path)
		}
	}

	res := resolvedConfig{Dialect: DialectTerraform}
	for _, f := range chosen {
		if f.dialect == DialectOpenTofu {
			res.Dialect = DialectOpenTofu
		}
		switch f.class {
		case classConfig, classConfigJSON:
			res.Configs = append(res.Configs, f.path)
		case classVars, classVarsJSON:
			res.Vars = append(res.Vars, f.path)
		}
	}

	if forced != "" {
		res.Dialect = forced
	}

	// map iteration is unordered; sort so a scan is reproducible
	sort.Strings(res.Configs)
	sort.Strings(res.Vars)
	sort.Strings(overridden)
	sort.Strings(ignored)
	res.Overridden = overridden
	res.Ignored = ignored

	return res
}

// registryDialect maps a fully qualified provider address onto the tool whose
// default registry it names. Built-in providers (terraform.io/builtin/...),
// private registries and addresses without a host name neither tool.
func registryDialect(address string) Dialect {
	host, _, ok := strings.Cut(strings.ToLower(strings.TrimSpace(address)), "/")
	if !ok {
		return ""
	}
	switch host {
	case OpenTofuRegistryHost:
		return DialectOpenTofu
	case TerraformRegistryHost:
		return DialectTerraform
	default:
		return ""
	}
}

// dialectFromProviderAddresses names the tool that resolved a set of provider
// addresses. `terraform init` and `tofu init` qualify a bare `hashicorp/aws`
// with their own default registry, so the addresses in a plan, a state file or a
// lock file say which tool wrote them. It answers only when every address that
// names a registry names the same one: a mix (a configuration pinning one
// provider to the other registry explicitly) and a set of only built-in or
// private-registry providers both return "".
//
// The terraform_version recorded in plan and state files is not a signal: the
// two tools' version numbers overlap.
func dialectFromProviderAddresses(addresses []string) Dialect {
	var found Dialect
	for _, addr := range addresses {
		d := registryDialect(addr)
		if d == "" {
			continue
		}
		if found != "" && found != d {
			return ""
		}
		found = d
	}
	return found
}

// resolveDocumentDialect picks the dialect of a plan or state file. An
// explicitly chosen dialect (the connector the user invoked, or an inventory's
// iac-tool option) is kept, and a file whose providers say otherwise is logged,
// since the asset is then reported under the other tool's platform. Without a
// choice, the providers decide, and Terraform remains the default when they
// name no registry.
func resolveDocumentDialect(option string, detected Dialect, kind string, path string) Dialect {
	if option == "" {
		if detected != "" {
			return detected
		}
		return DialectTerraform
	}

	chosen := ParseDialect(option)
	if detected != "" && detected != chosen {
		log.Warn().Str("path", path).Str("connector", string(chosen)).Str("detected", string(detected)).
			Msgf("this %s file names providers from %s, so %s likely wrote it; it is reported as %s because the %s connector was used",
				kind, detectedRegistry(detected), detected, chosen, chosen)
	}
	return chosen
}

func detectedRegistry(d Dialect) string {
	if d == DialectOpenTofu {
		return OpenTofuRegistryHost
	}
	return TerraformRegistryHost
}

// lockFileHeader is the first line `terraform init` and `tofu init` write into
// .terraform.lock.hcl, naming the tool that maintains the file.
const (
	lockFileHeaderOpenTofu  = `maintained automatically by "tofu init"`
	lockFileHeaderTerraform = `maintained automatically by "terraform init"`
)

// lockFileWriter reads the tool named in a lock file's header comment. Only the
// first lines are looked at, which is where both tools put it.
func lockFileWriter(src []byte) Dialect {
	head := src
	if len(head) > 512 {
		head = head[:512]
	}
	switch {
	case bytes.Contains(head, []byte(lockFileHeaderOpenTofu)):
		return DialectOpenTofu
	case bytes.Contains(head, []byte(lockFileHeaderTerraform)):
		return DialectTerraform
	default:
		return ""
	}
}

// dialect names the tool that wrote the lock file: the header comment first,
// then the registry every provider entry was resolved from.
func (lf *LockFile) dialect() Dialect {
	if lf == nil {
		return ""
	}
	if lf.WrittenBy != "" {
		return lf.WrittenBy
	}
	addrs := make([]string, 0, len(lf.Providers))
	for _, p := range lf.Providers {
		addrs = append(addrs, p.Source)
	}
	return dialectFromProviderAddresses(addrs)
}

var (
	terraformBlockSchema  = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "terraform"}}}
	encryptionBlockSchema = &hcl.BodySchema{Blocks: []hcl.BlockHeaderSchema{{Type: "encryption"}}}
)

// hasEncryptionBlock reports whether any of the parsed files declares an
// `encryption` block inside `terraform {}`. State and plan encryption is an
// OpenTofu feature; Terraform rejects the block as unsupported.
func hasEncryptionBlock(files map[string]*hcl.File) bool {
	for _, f := range files {
		if f == nil || f.Body == nil {
			continue
		}
		content, _, _ := f.Body.PartialContent(terraformBlockSchema)
		if content == nil {
			continue
		}
		for _, tb := range content.Blocks {
			inner, _, _ := tb.Body.PartialContent(encryptionBlockSchema)
			if inner != nil && len(inner.Blocks) > 0 {
				return true
			}
		}
	}
	return false
}

// providerCacheDialect looks at which registry directories `init` created in
// the root module's provider cache, .terraform/providers/<registry host>. Every
// component is checked with Lstat, so a symlink anywhere on the way is not
// followed. It answers only when exactly one of the two default registries is
// present.
func providerCacheDialect(rootDir string) Dialect {
	dir := rootDir
	for _, part := range []string{dotTerraformDir, "providers"} {
		dir = filepath.Join(dir, part)
		info, err := os.Lstat(dir)
		if err != nil || !info.IsDir() {
			return ""
		}
	}
	isDir := func(name string) bool {
		info, err := os.Lstat(filepath.Join(dir, name))
		return err == nil && info.IsDir()
	}
	tofu, tf := isDir(OpenTofuRegistryHost), isDir(TerraformRegistryHost)
	switch {
	case tofu && !tf:
		return DialectOpenTofu
	case tf && !tofu:
		return DialectTerraform
	default:
		return ""
	}
}

// detectWorkingDirDialect names the tool a configuration that holds no
// .tofu-flavored file belongs to, from what that tool leaves behind in the root
// module directory. The signals, strongest first:
//
//  1. the lock file: the tool its header names, or the registry all of its
//     providers came from;
//  2. an `encryption` block inside `terraform {}`, which only OpenTofu accepts;
//  3. the registry directory in the provider cache under .terraform/providers.
//
// It returns "" when none of them answers, along with the signal that decided
// otherwise, for logging.
func detectWorkingDirDialect(lf *LockFile, files map[string]*hcl.File, rootDir string, readProviderCache bool) (Dialect, string) {
	if d := lf.dialect(); d != "" {
		return d, LockFileName
	}
	if hasEncryptionBlock(files) {
		return DialectOpenTofu, "encryption block"
	}
	if readProviderCache && rootDir != "" {
		if d := providerCacheDialect(rootDir); d != "" {
			return d, dotTerraformDir + "/providers"
		}
	}
	return "", ""
}
