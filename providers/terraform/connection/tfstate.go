// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// This is designed around https://developer.hashicorp.com/terraform/internals/json-format
// NOTE: it is very similar to the plan file format, but not exactly the same.
// A raw state file is read into the same structure (rawstate.go).

type State struct {
	FormatVersion    string       `json:"format_version,omitempty"`
	TerraformVersion string       `json:"terraform_version,omitempty"`
	Values           *StateValues `json:"values,omitempty"`

	// Serial and Lineage are recorded only in a raw state file; the
	// `terraform show -json` form has neither, and they stay nil.
	//
	// Serial counts the writes of one state. Lineage is set when the state is
	// created and kept by every write, so two files with the same lineage are
	// versions of the same state, and the higher serial is the later one.
	Serial  *int64  `json:"-"`
	Lineage *string `json:"-"`
}

// StateValues is the representation of resolved values
type StateValues struct {
	Outputs    map[string]*Output `json:"outputs,omitempty"`
	RootModule *Module            `json:"root_module,omitempty"`
}

type Output struct {
	Sensitive bool            `json:"sensitive"`
	Value     json.RawMessage `json:"value,omitempty"`
	Type      json.RawMessage `json:"type,omitempty"`
}

// Module is the representation of a module in state. It can be the root module
// or a child module
type Module struct {
	// Address is the absolute module address, omitted for the root module
	Address      string      `json:"address,omitempty"`
	Resources    []*Resource `json:"resources,omitempty"`
	ChildModules []*Module   `json:"child_modules,omitempty"`
}

// WalkChildModules recursively walks the child modules and calls the callback
func (m *Module) WalkChildModules(walker func(m *Module)) {
	for _, child := range m.ChildModules {
		walker(child)
		child.WalkChildModules(walker)
	}
}

// Resource is the representation of a resource in the state
type Resource struct {
	// Address is the absolute resource address
	Address string `json:"address,omitempty"`

	// Mode can be "managed" or "data"
	Mode string `json:"mode,omitempty"`

	Type          string `json:"type,omitempty"`
	Name          string `json:"name,omitempty"`
	ProviderName  string `json:"provider_name"`
	SchemaVersion uint64 `json:"schema_version"`

	// AttributeValues is the JSON representation of the attribute values.
	// The structure depends on the resource type schema
	AttributeValues map[string]any `json:"values,omitempty"`

	// SensitiveValues is similar to AttributeValues, but with all sensitive
	// values replaced with true
	SensitiveValues json.RawMessage `json:"sensitive_values,omitempty"`

	// DependsOn contains a list of the resource's dependencies
	DependsOn []string `json:"depends_on,omitempty"`

	// Tainted is true if the resource is tainted in terraform state
	Tainted bool `json:"tainted,omitempty"`

	// Deposed is set if the resource is deposed in terraform state
	DeposedKey string `json:"deposed_key,omitempty"`
}

func NewStateConnection(id uint32, asset *inventory.Asset) (*Connection, error) {
	cc := asset.Connections[0]

	// NOTE: right now we are only supporting to load either state, plan or hcl files but not at the same time

	var assetType terraformAssetType
	var tfState State

	assetType = statefile
	stateFilePath := cc.Options["path"]
	hclSource, workspace, err := readHclSourceOptions(cc)
	if err != nil {
		return nil, err
	}
	log.Debug().Str("path", stateFilePath).Msg("load terraform state file")
	data, err := os.ReadFile(stateFilePath)
	if err != nil {
		return nil, err
	}
	// Reject encrypted and unknown documents up front. Both decode cleanly into
	// an empty State, which would scan as a state file holding zero resources.
	kind, err := validateStateDocument(data)
	if err != nil {
		return nil, err
	}
	if kind == documentNativeState {
		raw, err := parseRawState(data)
		if err != nil {
			return nil, err
		}
		tfState = *raw
	} else {
		err = json.Unmarshal(data, &tfState)
		if err != nil {
			return nil, classifyDecodeError(err)
		}
	}
	tfState.dropNullEntries()

	return &Connection{
		Connection: plugin.NewConnection(id, asset),
		asset:      asset,
		assetType:  assetType,
		hclSource:  hclSource,
		workspace:  workspace,

		state: &tfState,
		// The state JSON has the same shape for both tools (OpenTofu keeps the
		// `terraform_version` key for compatibility, and the version numbers
		// overlap), but each tool records its own registry in the provider
		// addresses. A chosen connector is kept; otherwise they decide.
		dialect: resolveDocumentDialect(cc.Options[OptionDialect],
			dialectFromProviderAddresses(tfState.providerAddresses()), "state", stateFilePath),
	}, nil
}

// classifyDecodeError tags an error decoding a state or plan document. The
// document already parsed as JSON (validate*Document checked that), so a
// decode error means a value has the wrong shape, such as a string where the
// format has a list: the document is malformed.
func classifyDecodeError(err error) error {
	var typeErr *json.UnmarshalTypeError
	var syntaxErr *json.SyntaxError
	if errors.As(err, &typeErr) || errors.As(err, &syntaxErr) {
		return llx.MalformedData(err)
	}
	return err
}

// dropNullEntries removes the null entries a hand-edited or generated state
// can hold (`"outputs": {"x": null}`, `"child_modules": [null]`,
// `"resources": [null]`). They describe nothing, and every reader of the state
// would otherwise have to guard each pointer.
func (s *State) dropNullEntries() {
	if s == nil || s.Values == nil {
		return
	}
	for name, o := range s.Values.Outputs {
		if o == nil {
			delete(s.Values.Outputs, name)
		}
	}
	s.Values.RootModule.dropNullEntries()
}

func (m *Module) dropNullEntries() {
	if m == nil {
		return
	}
	m.Resources = slices.DeleteFunc(m.Resources, func(r *Resource) bool { return r == nil })
	m.ChildModules = slices.DeleteFunc(m.ChildModules, func(c *Module) bool { return c == nil })
	for _, c := range m.ChildModules {
		c.dropNullEntries()
	}
}

// providerAddresses lists the provider of every resource in the state, across
// all modules.
func (s *State) providerAddresses() []string {
	if s == nil || s.Values == nil || s.Values.RootModule == nil {
		return nil
	}
	var res []string
	collect := func(m *Module) {
		for _, r := range m.Resources {
			if r != nil {
				res = append(res, r.ProviderName)
			}
		}
	}
	collect(s.Values.RootModule)
	s.Values.RootModule.WalkChildModules(collect)
	return res
}

// ObjectID is the provider's id of the object a state resource stands for: its
// `id` attribute. It is nil when the resource has no `id` attribute or the
// attribute is not a string.
func (r *Resource) ObjectID() *string {
	return stringAttribute(r.AttributeValues, "id")
}

// ARN is the Amazon Resource Name of the object a resource of the AWS provider
// stands for: its `arn` attribute. It is nil for a resource of another
// provider, and for an AWS resource that has no `arn` attribute (such as
// `aws_iam_role_policy_attachment`) or whose `arn` is not an ARN.
func (r *Resource) ARN() *string {
	if providerType(r.ProviderName) != "aws" {
		return nil
	}
	arn := stringAttribute(r.AttributeValues, "arn")
	if arn == nil || !strings.HasPrefix(*arn, "arn:") {
		return nil
	}
	return arn
}

// providerType is the type of a provider in a source address:
// `registry.terraform.io/hashicorp/aws` gives `aws`.
func providerType(source string) string {
	if i := strings.LastIndexByte(source, '/'); i >= 0 {
		return source[i+1:]
	}
	return source
}

func stringAttribute(values map[string]any, name string) *string {
	s, ok := values[name].(string)
	if !ok || s == "" {
		return nil
	}
	return &s
}
