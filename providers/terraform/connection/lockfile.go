// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/rs/zerolog/log"
	"github.com/zclconf/go-cty/cty"
	"go.mondoo.com/mql/llx"
)

// LockFileName is the dependency lock file `terraform init` and `tofu init`
// write into the root module directory.
const LockFileName = ".terraform.lock.hcl"

// maxLockFileSize bounds how much of a lock file is read. A real one holds a
// few dozen hashes per provider; anything near this size is not a lock file.
const maxLockFileSize = 4 << 20

// LockFile is a parsed .terraform.lock.hcl.
type LockFile struct {
	Path      string
	Providers []LockedProvider
	// WrittenBy is the tool the header comment names as maintaining the file,
	// or "" when the header is missing or names neither.
	WrittenBy Dialect
}

// LockedProvider is one `provider "<source>" { ... }` block of a lock file.
type LockedProvider struct {
	// Source is the fully qualified provider address, as written in the label,
	// for example registry.terraform.io/hashicorp/aws.
	Source  string
	Version string
	// Constraints is nil when the block has no constraints attribute.
	Constraints *string
	Hashes      []string
}

var lockFileSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{Type: "provider", LabelNames: []string{"source"}},
	},
}

var lockedProviderSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "version"},
		{Name: "constraints"},
		{Name: "hashes"},
	},
}

// readLockFile reads the lock file in dir. It returns nil, nil when there is
// none. The file must be a regular file: a symlink is not followed, since the
// scanned tree is untrusted and a link can point anywhere on the scanning host.
func readLockFile(dir string) (*LockFile, error) {
	path := filepath.Join(dir, LockFileName)
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !info.Mode().IsRegular() {
		log.Warn().Str("path", path).Msg("terraform lock file is not a regular file, skipping it")
		return nil, nil
	}

	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	src, err := io.ReadAll(io.LimitReader(f, maxLockFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(src) > maxLockFileSize {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, maxLockFileSize)
	}
	return ParseLockFile(src, path)
}

// ParseLockFile parses the contents of a lock file. A provider block whose
// attributes cannot be read is kept with what could be read, so one malformed
// entry does not hide the others; only a file that is not valid HCL fails.
func ParseLockFile(src []byte, path string) (*LockFile, error) {
	file, diags := hclsyntax.ParseConfig(src, path, hcl.InitialPos)
	if diags.HasErrors() {
		return nil, llx.MalformedData(diags)
	}

	content, _, diags := file.Body.PartialContent(lockFileSchema)
	if diags.HasErrors() {
		return nil, llx.MalformedData(diags)
	}

	lf := &LockFile{Path: path, Providers: []LockedProvider{}, WrittenBy: lockFileWriter(src)}
	for _, block := range content.Blocks {
		p := LockedProvider{Source: block.Labels[0]}
		attrs, _, diags := block.Body.PartialContent(lockedProviderSchema)
		if diags.HasErrors() {
			log.Warn().Str("path", path).Str("provider", p.Source).Msg("cannot read terraform lock file entry: " + diags.Error())
			lf.Providers = append(lf.Providers, p)
			continue
		}

		if s, ok := lockStringAttr(attrs.Attributes["version"]); ok {
			p.Version = s
		}
		if s, ok := lockStringAttr(attrs.Attributes["constraints"]); ok {
			p.Constraints = &s
		}
		p.Hashes = lockStringListAttr(attrs.Attributes["hashes"])
		lf.Providers = append(lf.Providers, p)
	}
	return lf, nil
}

// lockStringAttr evaluates a literal string attribute. Lock files hold only
// literals, so no evaluation context is given and anything else is ignored.
func lockStringAttr(attr *hcl.Attribute) (string, bool) {
	if attr == nil {
		return "", false
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.IsKnown() || v.Type() != cty.String {
		return "", false
	}
	return v.AsString(), true
}

func lockStringListAttr(attr *hcl.Attribute) []string {
	res := []string{}
	if attr == nil {
		return res
	}
	v, diags := attr.Expr.Value(nil)
	if diags.HasErrors() || v.IsNull() || !v.IsKnown() || !v.CanIterateElements() {
		return res
	}
	for it := v.ElementIterator(); it.Next(); {
		_, el := it.Element()
		if el.IsKnown() && !el.IsNull() && el.Type() == cty.String {
			res = append(res, el.AsString())
		}
	}
	return res
}

// Default registry hosts. A provider source without a host refers to the
// default registry of the tool that reads the configuration.
const (
	TerraformRegistryHost = "registry.terraform.io"
	OpenTofuRegistryHost  = "registry.opentofu.org"
)

// FindLockedProvider returns the lock entry for a required provider. source is
// the `source` of the requirement, which may omit the host; an empty source is
// the legacy implied `hashicorp/<name>`. Without a host the entry may sit under
// either default registry, since the lock file may have been written by
// either tool; the dialect's own registry wins when both are present. Provider
// addresses compare case-insensitively, as both tools treat them.
func (lf *LockFile) FindLockedProvider(name, source string, dialect Dialect) *LockedProvider {
	if lf == nil {
		return nil
	}
	if source == "" {
		if name == "" {
			return nil
		}
		source = "hashicorp/" + name
	}
	parts := strings.Split(strings.ToLower(source), "/")
	var candidates []string
	switch len(parts) {
	case 2:
		primary, secondary := TerraformRegistryHost, OpenTofuRegistryHost
		if dialect == DialectOpenTofu {
			primary, secondary = secondary, primary
		}
		rest := parts[0] + "/" + parts[1]
		candidates = []string{primary + "/" + rest, secondary + "/" + rest}
	case 3:
		candidates = []string{strings.Join(parts, "/")}
	default:
		return nil
	}

	for _, want := range candidates {
		for i := range lf.Providers {
			if strings.ToLower(lf.Providers[i].Source) == want {
				return &lf.Providers[i]
			}
		}
	}
	return nil
}
