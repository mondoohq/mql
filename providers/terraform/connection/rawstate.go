// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"go.mondoo.com/mql/llx"
)

// rawStateFormatVersion is the only layout of a raw state file this reader
// knows. Terraform 0.12 and later and every OpenTofu release write it.
const rawStateFormatVersion = 4

// rawState is a raw state file (`terraform.tfstate`), the file Terraform and
// OpenTofu write themselves, in format version 4.
type rawState struct {
	Version          json.Number        `json:"version"`
	TerraformVersion string             `json:"terraform_version"`
	Serial           *int64             `json:"serial"`
	Lineage          *string            `json:"lineage"`
	Outputs          map[string]*Output `json:"outputs"`
	Resources        []*rawResource     `json:"resources"`
}

// rawResource is one resource block of a raw state file: all instances of one
// resource in one module instance.
type rawResource struct {
	// Module is the module instance address, empty for the root module.
	Module    string         `json:"module"`
	Mode      string         `json:"mode"`
	Type      string         `json:"type"`
	Name      string         `json:"name"`
	Provider  string         `json:"provider"`
	Instances []*rawInstance `json:"instances"`
}

// rawInstance is one object of a resource: the current object of an instance
// or one of its deposed objects.
type rawInstance struct {
	// IndexKey is the `count` index (a number) or the `for_each` key (a
	// string), absent for a resource that uses neither.
	IndexKey      json.RawMessage `json:"index_key"`
	Status        string          `json:"status"`
	Deposed       string          `json:"deposed"`
	SchemaVersion uint64          `json:"schema_version"`
	Attributes    map[string]any  `json:"attributes"`
	Dependencies  []string        `json:"dependencies"`
	// Identity is the resource identity the provider recorded, absent when it
	// recorded none.
	Identity map[string]any `json:"identity"`
	// IdentitySchemaVersion is written next to every object, 0 also when it
	// has no identity.
	IdentitySchemaVersion uint64 `json:"identity_schema_version"`
}

// parseRawState reads a raw state file into the same State the
// `terraform show -json` form gives, plus the serial and lineage that only the
// raw form records.
func parseRawState(data []byte) (*State, error) {
	var raw rawState
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, classifyDecodeError(err)
	}

	version, err := raw.Version.Int64()
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("raw state file has a `version` that is not a number: %q", raw.Version.String()))
	}
	if version != rawStateFormatVersion {
		return nil, fmt.Errorf("raw state file has format version %d, but only version %d can be read. "+
			"Version %d is written by Terraform 0.12 and later and by OpenTofu. "+
			"Convert the file with `terraform show -json > state.json` and scan that file",
			version, rawStateFormatVersion, rawStateFormatVersion)
	}

	state := &State{
		FormatVersion:    raw.Version.String(),
		TerraformVersion: raw.TerraformVersion,
		Serial:           raw.Serial,
		Lineage:          raw.Lineage,
	}

	for name, o := range raw.Outputs {
		if o == nil {
			delete(raw.Outputs, name)
		}
	}
	raw.Resources = slices.DeleteFunc(raw.Resources, func(r *rawResource) bool { return r == nil })

	// The show form leaves out `values` for a state that holds no output and no
	// resource.
	if len(raw.Outputs) == 0 && len(raw.Resources) == 0 {
		return state, nil
	}

	root, err := buildModuleTree(raw.Resources)
	if err != nil {
		return nil, err
	}
	state.Values = &StateValues{
		Outputs:    raw.Outputs,
		RootModule: root,
	}
	return state, nil
}

// stateObject is one resource of the module tree before it is sorted.
type stateObject struct {
	module   string
	mode     string
	typ      string
	name     string
	key      instanceKey
	deposed  string
	resource *Resource
}

// buildModuleTree arranges the resources of a raw state into modules, in the
// order the show form lists them: within a module, data resources before
// managed ones, then by type, name and instance key, the current object before
// the deposed ones; child modules by address. A module that holds no resource
// but contains one that does is listed with no resources.
func buildModuleTree(resources []*rawResource) (*Module, error) {
	root := &Module{}
	modules := map[string]*Module{"": root}
	parents := map[string]string{}

	var objects []stateObject
	for _, r := range resources {
		ancestors, err := moduleAncestors(r.Module)
		if err != nil {
			return nil, err
		}
		parent := ""
		for _, addr := range ancestors {
			if _, ok := modules[addr]; !ok {
				modules[addr] = &Module{Address: addr}
				parents[addr] = parent
			}
			parent = addr
		}

		providerName := providerFromConfigAddress(r.Provider)
		for _, inst := range r.Instances {
			if inst == nil {
				continue
			}
			// The show form gives the identity schema version only along with
			// an identity; the raw form writes it, as 0, for every object.
			var identitySchemaVersion *uint64
			if inst.Identity != nil {
				identitySchemaVersion = &inst.IdentitySchemaVersion
			}
			key, err := parseInstanceKey(inst.IndexKey)
			if err != nil {
				return nil, fmt.Errorf("resource %s.%s in module %q: %w", r.Type, r.Name, r.Module, err)
			}
			objects = append(objects, stateObject{
				module:  r.Module,
				mode:    r.Mode,
				typ:     r.Type,
				name:    r.Name,
				key:     key,
				deposed: inst.Deposed,
				resource: &Resource{
					Address:               resourceInstanceAddress(r.Module, r.Mode, r.Type, r.Name, key),
					Mode:                  r.Mode,
					Type:                  r.Type,
					Name:                  r.Name,
					ProviderName:          providerName,
					SchemaVersion:         inst.SchemaVersion,
					AttributeValues:       inst.Attributes,
					DependsOn:             inst.Dependencies,
					Tainted:               inst.Status == "tainted",
					DeposedKey:            inst.Deposed,
					IdentityValues:        inst.Identity,
					IdentitySchemaVersion: identitySchemaVersion,
				},
			})
		}
	}

	slices.SortStableFunc(objects, compareStateObjects)
	for _, o := range objects {
		m := modules[o.module]
		m.Resources = append(m.Resources, o.resource)
	}

	for addr, m := range modules {
		if addr == "" {
			continue
		}
		p := modules[parents[addr]]
		p.ChildModules = append(p.ChildModules, m)
	}
	for _, m := range modules {
		slices.SortFunc(m.ChildModules, func(a, b *Module) int { return strings.Compare(a.Address, b.Address) })
	}
	return root, nil
}

func compareStateObjects(a, b stateObject) int {
	if a.module != b.module {
		return strings.Compare(a.module, b.module)
	}
	if a.mode != b.mode {
		if a.mode == "data" {
			return -1
		}
		if b.mode == "data" {
			return 1
		}
		return strings.Compare(a.mode, b.mode)
	}
	if c := strings.Compare(a.typ, b.typ); c != 0 {
		return c
	}
	if c := strings.Compare(a.name, b.name); c != 0 {
		return c
	}
	if c := a.key.compare(b.key); c != 0 {
		return c
	}
	// The current object, which has no deposed key, comes first.
	return strings.Compare(a.deposed, b.deposed)
}

// instanceKey is the key of a resource or module instance: none, a `count`
// index, or a `for_each` key.
type instanceKey struct {
	kind  instanceKeyKind
	index int64
	str   string
}

type instanceKeyKind int

const (
	noKey instanceKeyKind = iota
	intKey
	stringKey
)

// compare orders keys as the show form does: no key first, then numbers by
// value, then strings.
func (k instanceKey) compare(o instanceKey) int {
	if k.kind != o.kind {
		return int(k.kind) - int(o.kind)
	}
	switch k.kind {
	case intKey:
		switch {
		case k.index < o.index:
			return -1
		case k.index > o.index:
			return 1
		}
	case stringKey:
		return strings.Compare(k.str, o.str)
	}
	return 0
}

// String renders the key as it appears in an address: `[0]` or `["key"]`.
func (k instanceKey) String() string {
	switch k.kind {
	case intKey:
		return "[" + strconv.FormatInt(k.index, 10) + "]"
	case stringKey:
		return "[" + quoteAddressKey(k.str) + "]"
	}
	return ""
}

func parseInstanceKey(raw json.RawMessage) (instanceKey, error) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 || bytes.Equal(raw, []byte("null")) {
		return instanceKey{}, nil
	}
	if raw[0] == '"' {
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			return instanceKey{}, llx.MalformedData(err)
		}
		return instanceKey{kind: stringKey, str: s}, nil
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return instanceKey{}, llx.MalformedData(fmt.Errorf("index_key %s is neither a string nor a whole number", raw))
	}
	return instanceKey{kind: intKey, index: n}, nil
}

// quoteAddressKey quotes a `for_each` key the way Terraform and OpenTofu write
// it in an address: a double-quoted string with `\n`, `\r`, `\t`, `\"` and `\\`
// escaped, `${` and `%{` doubled to `$${` and `%%{` so the address cannot be
// read as a template, and any other non-printable rune written as `\uXXXX` or
// `\UXXXXXXXX`.
func quoteAddressKey(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case (r == '$' || r == '%') && strings.HasPrefix(s[i+1:], "{"):
			b.WriteRune(r)
			b.WriteRune(r)
		case !unicode.IsPrint(r):
			if r < 0x10000 {
				fmt.Fprintf(&b, `\u%04x`, r)
			} else {
				fmt.Fprintf(&b, `\U%08x`, r)
			}
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// resourceInstanceAddress is the absolute address of one resource instance,
// for example `module.app["x"].data.aws_ami.base[0]`.
func resourceInstanceAddress(module, mode, typ, name string, key instanceKey) string {
	var b strings.Builder
	if module != "" {
		b.WriteString(module)
		b.WriteByte('.')
	}
	if mode == "data" {
		b.WriteString("data.")
	}
	b.WriteString(typ)
	b.WriteByte('.')
	b.WriteString(name)
	b.WriteString(key.String())
	return b.String()
}

// moduleAncestors splits a module instance address into the address of each
// module on its path, outermost first, ending with the address itself:
// `module.a[0].module.b` gives `module.a[0]` and `module.a[0].module.b`. The
// root module (an empty address) has none.
func moduleAncestors(addr string) ([]string, error) {
	var res []string
	rest := addr
	pos := 0
	for rest != "" {
		if !strings.HasPrefix(rest, "module.") {
			return nil, llx.MalformedData(fmt.Errorf("module address %q is not valid", addr))
		}
		n := len("module.")
		// The name runs to the instance key or to the next step.
		for n < len(rest) && rest[n] != '[' && rest[n] != '.' {
			n++
		}
		if n == len("module.") {
			return nil, llx.MalformedData(fmt.Errorf("module address %q is not valid", addr))
		}
		if n < len(rest) && rest[n] == '[' {
			end, err := instanceKeyEnd(rest[n:])
			if err != nil {
				return nil, llx.MalformedData(fmt.Errorf("module address %q is not valid: %w", addr, err))
			}
			n += end
		}
		pos += n
		res = append(res, addr[:pos])
		rest = rest[n:]
		if rest == "" {
			break
		}
		if rest[0] != '.' {
			return nil, llx.MalformedData(fmt.Errorf("module address %q is not valid", addr))
		}
		rest = rest[1:]
		pos++
	}
	return res, nil
}

// instanceKeyEnd returns the length of the instance key `[...]` at the start of
// s, including both brackets. A quoted key may hold `]` and `.`.
func instanceKeyEnd(s string) (int, error) {
	if len(s) > 1 && s[1] == '"' {
		for i := 2; i < len(s); i++ {
			switch s[i] {
			case '\\':
				i++
			case '"':
				if i+1 < len(s) && s[i+1] == ']' {
					return i + 2, nil
				}
				return 0, errors.New("quoted instance key is not closed by ]")
			}
		}
		return 0, errors.New("quoted instance key is not closed")
	}
	if i := strings.IndexByte(s, ']'); i > 0 {
		return i + 1, nil
	}
	return 0, errors.New("instance key is not closed")
}

// providerFromConfigAddress reads the provider's source address from the
// provider configuration a raw state names, which is how the show form names
// it: `provider["registry.terraform.io/hashicorp/aws"].west` and
// `module.net.provider["registry.terraform.io/hashicorp/aws"]` both give
// `registry.terraform.io/hashicorp/aws`. The alias and the module that holds
// the configuration are dropped. An address in another layout is kept as
// written.
func providerFromConfigAddress(addr string) string {
	const open = `provider["`
	i := strings.Index(addr, open)
	if i < 0 {
		return addr
	}
	rest := addr[i+len(open):]
	j := strings.Index(rest, `"]`)
	if j < 0 {
		return addr
	}
	return rest[:j]
}
