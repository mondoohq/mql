// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "github.com/hashicorp/hcl/v2"

// TerraformSchema_1 lists the top-level block types of a Terraform or OpenTofu
// configuration file. Native-syntax files don't need it, but JSON-syntax files
// (.tf.json, .tofu.json) do: a JSON body can't tell a block from an argument,
// so a block type missing here is invisible in JSON files.
//
// It is the union of the configFileSchema in Terraform
// (internal/configs/parser_config.go) and in OpenTofu. Terraform adds
// `action`, OpenTofu adds `language`. OpenTofu's `symbols` block is left out
// because it is still behind a language experiment.
var TerraformSchema_1 = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{
			Type: "terraform",
		},
		{
			Type:       "provider",
			LabelNames: []string{"name"},
		},
		{
			Type:       "variable",
			LabelNames: []string{"name"},
		},
		{
			Type: "locals",
		},
		{
			Type:       "output",
			LabelNames: []string{"name"},
		},
		{
			Type:       "module",
			LabelNames: []string{"name"},
		},
		{
			Type:       "resource",
			LabelNames: []string{"type", "name"},
		},
		{
			Type:       "data",
			LabelNames: []string{"type", "name"},
		},
		{
			Type:       "ephemeral",
			LabelNames: []string{"type", "name"},
		},
		{
			Type:       "action",
			LabelNames: []string{"type", "name"},
		},
		{
			Type: "moved",
		},
		{
			Type: "removed",
		},
		{
			Type: "import",
		},
		{
			Type:       "check",
			LabelNames: []string{"name"},
		},
		{
			Type: "language",
		},
	},
}

// TerraformSettingsSchema is the schema of the `terraform {}` block: the union
// of Terraform's terraformBlockSchema (which adds `state_store`) and
// OpenTofu's (which adds `encryption`).
var TerraformSettingsSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "required_version"},
		{Name: "experiments"},
		{Name: "language"},
	},
	Blocks: []hcl.BlockHeaderSchema{
		{
			Type:       "backend",
			LabelNames: []string{"type"},
		},
		{
			Type: "cloud",
		},
		{
			Type: "required_providers",
		},
		{
			Type:       "state_store",
			LabelNames: []string{"type"},
		},
		{
			Type:       "provider_meta",
			LabelNames: []string{"provider"},
		},
		{
			Type: "encryption",
		},
	},
}

// encryptionSchema is the schema of OpenTofu's `terraform { encryption {} }`
// block.
var encryptionSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{
			Type:       "key_provider",
			LabelNames: []string{"type", "name"},
		},
		{
			Type:       "method",
			LabelNames: []string{"type", "name"},
		},
		{
			Type: "state",
		},
		{
			Type: "plan",
		},
		{
			Type: "remote_state_data_sources",
		},
	},
}

// encryptionTargetSchema is the schema of the `state` and `plan` blocks inside
// `encryption`.
var encryptionTargetSchema = &hcl.BodySchema{
	Attributes: []hcl.AttributeSchema{
		{Name: "method"},
		{Name: "enforced"},
	},
	Blocks: []hcl.BlockHeaderSchema{
		{
			Type: "fallback",
		},
	},
}

// remoteStateDataSourcesSchema is the schema of the
// `encryption { remote_state_data_sources {} }` block.
var remoteStateDataSourcesSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{
			Type: "default",
		},
		{
			Type:       "remote_state_data_source",
			LabelNames: []string{"name"},
		},
	},
}

// cloudSchema is the schema of the `terraform { cloud {} }` block.
var cloudSchema = &hcl.BodySchema{
	Blocks: []hcl.BlockHeaderSchema{
		{
			Type: "workspaces",
		},
	},
}

// JSONChildSchema returns the schema that splits the body of a block of the
// given type into nested blocks when the body is written in JSON syntax. An
// empty blockType selects the top level of a file. It returns nil for block
// types whose nested blocks aren't known without a provider schema (resource,
// data, ...), where every JSON property stays an argument.
func JSONChildSchema(blockType string) *hcl.BodySchema {
	switch blockType {
	case "":
		return TerraformSchema_1
	case "terraform":
		return TerraformSettingsSchema
	case "encryption":
		return encryptionSchema
	case "state", "plan":
		return encryptionTargetSchema
	case "remote_state_data_sources":
		return remoteStateDataSourcesSchema
	case "cloud":
		return cloudSchema
	default:
		return nil
	}
}
