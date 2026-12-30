// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/providers/terraform/provider"
)

var Config = plugin.Provider{
	Name: "terraform",
	// Every kind this provider hands out as its own asset is a root (ADR 031).
	Root:    "terraform",
	ID:      "go.mondoo.com/mql/providers/terraform",
	Version: "14.3.0",
	// Every root carries `asset`, which core owns (ADR 042).
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
	},
	Platforms: provider.Platforms,
	ConnectionTypes: []string{
		provider.StateConnectionType,
		provider.PlanConnectionType,
		provider.HclConnectionType,
		provider.HclGitConnectionType,
	},
	// Neither dialect is Auto: the user says which one they mean, because a
	// folder holding both would otherwise be read twice under one name. The
	// dialect rides in Options rather than being detected, since detection
	// would pick one dialect for the folder and both probes would hand back the
	// same asset (ADR 045).
	Targets: []plugin.TargetOptIn{
		{
			Target: "iac", Discovery: "terraform", ConnType: provider.HclConnectionType,
			Match:   []plugin.Matcher{{Glob: "*.tf"}, {Glob: "*.tf.json"}},
			Options: map[string]string{connection.OptionDialect: string(connection.DialectTerraform)},
		},
		{
			Target: "iac", Discovery: "opentofu", ConnType: provider.HclConnectionType,
			Match:   []plugin.Matcher{{Glob: "*.tofu"}, {Glob: "*.tofu.json"}},
			Options: map[string]string{connection.OptionDialect: string(connection.DialectOpenTofu)},
		},
	},
	Connectors: []plugin.Connector{
		{
			Name:    "terraform",
			Aliases: []string{"tf"},
			Use:     "terraform PATH",
			Short:   "Terraform HCL configurations, plan files, and state files",
			Long: `Use the terraform connector to query Terraform HCL, plan, or state files as well as directories of files.

A directory is read the way Terraform itself reads it: the .tf, .tf.json,
.tfvars and .tfvars.json files. Any .tofu-flavored file sitting next to them is
skipped, because Terraform never applies it. Use the opentofu connector for
those.

Available commands:
  plan                       Terraform plan file
  state                      Terraform state file

Root modules (experimental):
  A directory can hold several root modules, the directories Terraform is run
  in. By default a directory is a root module when no module call in the
  scanned directory names it, or when it declares a backend, cloud or
  state_store block. When tests/smoke applies live/staging as a module and
  modules/vpc is not called yet, that takes tests/smoke and modules/vpc as
  root modules and misses live/staging.
  Name the root modules with --root-modules to replace that choice, as
  directories relative to the scanned directory:

    cnspec shell terraform ./infra --root-modules live/prod,live/staging \
      -c "terraform.rootModules { dir blocks { address } }"

State and plan origin (experimental):
  A state or plan does not say which configuration it was applied from, or in
  which workspace. Name the root module with --hcl-source and the workspace
  with --workspace (default "default"). terraform.state.hclSource and
  terraform.plan.hclSource then lead to the configuration asset, and
  terraform.state.hclRootModule and terraform.plan.hclRootModule to the root
  module on it.

  --hcl-source takes the root module's directory. Inside a git checkout the
  configuration is the repository root and the root module is the directory's
  path in the repository; outside one it is the directory itself, root module
  ".". A git URL names the repository, with the root module after //:

    cnspec scan terraform state prod.json --hcl-source ./infra/live/prod --workspace prod
    cnspec scan terraform state prod.json --hcl-source https://github.com/org/repo//live/prod

  When the configuration was scanned at another directory, name that
  directory and the root module in it, in either of two equivalent forms:

    cnspec scan terraform state prod.json --hcl-source ./infra//live/prod
    cnspec scan terraform state prod.json --hcl-source ./infra --root-module live/prod

  An automated caller can name the configuration by the MRN of its asset, and
  the root module in it with --root-module.

Examples:
  cnspec shell terraform <PATH-TO-HCL-DIRECTORY>
  cnspec scan terraform <PATH-TO-HCL-FILE>
  cnspec scan terraform plan <PATH-TO-PLAN-JSON>
  cnspec scan terraform state <PATH-TO-STATE-JSON>
  cnspec scan terraform state <PATH-TO-STATE-JSON> --hcl-source <ROOT-MODULE-DIRECTORY> --workspace <WORKSPACE>
`,
			MinArgs:   1,
			MaxArgs:   2,
			Discovery: []string{},
			Flags:     iacFlags(),
		},
		{
			Name:    "opentofu",
			Aliases: []string{"tofu"},
			Use:     "opentofu PATH",
			Short:   "OpenTofu HCL configurations, plan files, and state files",
			Long: `Use the opentofu connector to query OpenTofu HCL, plan, or state files as well as directories of files.

A directory is read the way OpenTofu itself reads it. Where a .tofu-flavored
file shares a name with its Terraform equivalent, the .tofu file wins and the
.tf file is not read: main.tofu replaces main.tf, and main.tofu.json replaces
main.tf.json. Files with no .tofu counterpart are read as they are, so a
configuration that has not been renamed is queried unchanged. Variable files
are the same for both tools: terraform.tfvars, terraform.tfvars.json and
*.auto.tfvars[.json].

Plan and state files are read the same way by both connectors. The connector
selects the platform the asset is reported under.

Available commands:
  plan                       OpenTofu plan file
  state                      OpenTofu state file

Root modules (experimental):
  A directory can hold several root modules, the directories OpenTofu is run
  in. By default a directory is a root module when no module call in the
  scanned directory names it, or when it declares a backend, cloud or
  state_store block. When tests/smoke applies live/staging as a module and
  modules/vpc is not called yet, that takes tests/smoke and modules/vpc as
  root modules and misses live/staging.
  Name the root modules with --root-modules to replace that choice, as
  directories relative to the scanned directory:

    cnspec shell opentofu ./infra --root-modules live/prod,live/staging \
      -c "terraform.rootModules { dir blocks { address } }"

State and plan origin (experimental):
  A state or plan does not say which configuration it was applied from, or in
  which workspace. Name the root module with --hcl-source and the workspace
  with --workspace (default "default"). terraform.state.hclSource and
  terraform.plan.hclSource then lead to the configuration asset, and
  terraform.state.hclRootModule and terraform.plan.hclRootModule to the root
  module on it.

  --hcl-source takes the root module's directory. Inside a git checkout the
  configuration is the repository root and the root module is the directory's
  path in the repository; outside one it is the directory itself, root module
  ".". A git URL names the repository, with the root module after //:

    cnspec scan opentofu state prod.json --hcl-source ./infra/live/prod --workspace prod
    cnspec scan opentofu state prod.json --hcl-source https://github.com/org/repo//live/prod

  When the configuration was scanned at another directory, name that
  directory and the root module in it, in either of two equivalent forms:

    cnspec scan opentofu state prod.json --hcl-source ./infra//live/prod
    cnspec scan opentofu state prod.json --hcl-source ./infra --root-module live/prod

  An automated caller can name the configuration by the MRN of its asset, and
  the root module in it with --root-module.

Examples:
  cnspec shell opentofu <PATH-TO-HCL-DIRECTORY>
  cnspec scan opentofu <PATH-TO-HCL-FILE>
  cnspec scan opentofu plan <PATH-TO-PLAN-JSON>
  cnspec scan opentofu state <PATH-TO-STATE-JSON>
  cnspec scan opentofu state <PATH-TO-STATE-JSON> --hcl-source <ROOT-MODULE-DIRECTORY> --workspace <WORKSPACE>
`,
			MinArgs:   1,
			MaxArgs:   2,
			Discovery: []string{},
			Flags:     iacFlags(),
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=iac", "category=terraform"},
			Key:          "kind",
			Title:        "Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				"hcl":   nil,
				"plan":  nil,
				"state": nil,
			},
		},
	},
}

// iacFlags are the flags both connectors carry. They read the same kinds of
// file from the same kinds of directory, so a flag that applies to one applies
// to the other; the connector chooses the tool, not the feature set. A fresh
// slice per connector, so the CLI appending its built-in flags to one cannot
// reach the other.
func iacFlags() []plugin.Flag {
	return []plugin.Flag{
		{
			Long:    "ignore-dot-terraform",
			Type:    plugin.FlagType_Bool,
			Default: "false",
			Desc:    "Exclude the .terraform directory (contains cached provider plugins and modules)",
			// "-" reads the flag straight from the command line, which is what
			// every other provider does. A named config entry is bound into
			// viper under that name but read back under the flag's own name, so
			// the value the user typed never arrived: this flag was accepted and
			// then silently ignored, and .terraform was always scanned.
			ConfigEntry: "-",
		},
		{
			Long: connection.OptionRootModules,
			Type: plugin.FlagType_List,
			Desc: "Experimental: root modules of the configuration, as directories relative to the scanned directory, " +
				"comma-separated (live/prod,live/staging). They replace the root modules found in the configuration. " +
				"Refused for plan and state files, which name their one root module with --root-module",
			ConfigEntry: "-",
		},
		{
			Long: connection.OptionHclSource,
			Type: plugin.FlagType_String,
			Desc: "Experimental: root module a state or plan was applied from: its directory, a git URL with the directory after // " +
				"(https://github.com/org/repo//live/prod), or the MRN of the configuration's asset. " +
				"DIR//SUB names the configuration DIR as it was scanned and the root module SUB in it",
			ConfigEntry: "-",
		},
		{
			Long: connection.OptionRootModule,
			Type: plugin.FlagType_String,
			Desc: "Experimental: root module of a state or plan, as one directory relative to the configuration --hcl-source names. " +
				"Same as --hcl-source DIR//SUB",
			ConfigEntry: "-",
		},
		{
			Long:        connection.OptionWorkspace,
			Type:        plugin.FlagType_String,
			Default:     connection.DefaultWorkspace,
			Desc:        "Experimental: workspace a state or plan belongs to",
			ConfigEntry: "-",
		},
	}
}
