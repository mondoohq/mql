// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"errors"
	"slices"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/terraform/connection"
)

// parseHclSourceFlags records --hcl-source, --root-module and --workspace on
// a state or plan connection. They describe where a state or plan comes from,
// so on a configuration scan they are refused rather than ignored.
// --workspace always arrives with its default, so only a different value
// counts as given there.
func parseHclSourceFlags(conf *inventory.Config, flags map[string]*llx.Primitive) error {
	source := stringFlag(flags, connection.OptionHclSource)
	rootModule := stringFlag(flags, connection.OptionRootModule)
	workspace := stringFlag(flags, connection.OptionWorkspace)

	if conf.Type != StateConnectionType && conf.Type != PlanConnectionType {
		if source != "" {
			return errors.New("--hcl-source applies to a state or a plan, use 'state <path>' or 'plan <path>'")
		}
		if rootModule != "" {
			return errors.New("--root-module applies to a state or a plan; a configuration scan names its root modules with --root-modules")
		}
		if workspace != "" && workspace != connection.DefaultWorkspace {
			return errors.New("--workspace applies to a state or a plan, use 'state <path>' or 'plan <path>'")
		}
		return nil
	}

	if workspace == "" {
		workspace = connection.DefaultWorkspace
	}
	if err := connection.ValidateWorkspace(workspace); err != nil {
		return err
	}
	conf.Options[connection.OptionWorkspace] = workspace

	if source == "" {
		if rootModule != "" {
			return errors.New("--root-module names a root module in the configuration that --hcl-source names; give --hcl-source as well")
		}
		return nil
	}
	// Parsed here so a wrong value fails before anything connects, and stored
	// in its parsed form, with the root module folded into it, so a relative
	// directory keeps naming the same place wherever the connection is opened.
	src, err := connection.ParseHclSource(source, rootModule)
	if err != nil {
		return err
	}
	conf.Options[connection.OptionHclSource] = src.Value
	if rootModule != "" && src.Form != connection.HclSourcePath {
		conf.Options[connection.OptionRootModule] = src.RootModuleDir
	}
	return nil
}

func stringFlag(flags map[string]*llx.Primitive, name string) string {
	x, ok := flags[name]
	if !ok || x == nil {
		return ""
	}
	s, _ := x.RawData().Value.(string)
	return s
}

// hclSourceRelationship is the relationship from the state or plan resource of
// a tied asset to its configuration, nil for an asset that is not tied.
func hclSourceRelationship(conn *connection.Connection) *inventory.AssetRelationship {
	if conn == nil || conn.HclSource() == nil {
		return nil
	}
	if state, _ := conn.State(); state != nil {
		return conn.HclSource().Relationship(connection.StateResourceType, connection.StateResourceID)
	}
	if plan, _ := conn.Plan(); plan != nil {
		return conn.HclSource().Relationship(connection.PlanResourceType, connection.PlanResourceID)
	}
	return nil
}

// attachHclSourceRelationship stores the relationship to the configuration on
// the state or plan asset, the source of the relationship. A relationship the
// inventory rules refuse (AssetRelationship.Validate) is not stored.
func attachHclSourceRelationship(asset *inventory.Asset, conn *connection.Connection) {
	rel := hclSourceRelationship(conn)
	if rel == nil {
		return
	}
	if err := rel.Validate(); err != nil {
		log.Debug().Err(err).Msg("relationship to the terraform configuration is not stored")
		return
	}
	if slices.ContainsFunc(asset.Relationships, func(r *inventory.AssetRelationship) bool {
		return r.GetFromResourceType() == rel.FromResourceType && r.GetFromResourceId() == rel.FromResourceId
	}) {
		return
	}
	asset.Relationships = append(asset.Relationships, rel)
}
