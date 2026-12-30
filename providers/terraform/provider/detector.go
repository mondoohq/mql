// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"errors"
	"os"
	"path"
	"path/filepath"
	"strings"

	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/terraform/connection"
	"go.mondoo.com/mql/utils/urlx"
)

func (s *Service) detect(asset *inventory.Asset, conn *connection.Connection) error {
	// The dialect selects between the terraform-* and opentofu-* platforms. The
	// connector chose it, or the connection detected it from the files.
	dialect := connection.DialectTerraform
	if conn != nil {
		dialect = conn.Dialect()
	}
	tool := string(dialect)

	var kind string
	connType := asset.Connections[0].Type
	switch connType {
	case StateConnectionType:
		kind = "state"
	case PlanConnectionType:
		kind = "plan"
	case HclConnectionType:
		fallthrough
	default:
		kind = "hcl"
	}

	name := tool + "-" + kind
	// The asset URL tree is keyed on the terraform category for both tools, so
	// that OpenTofu assets stay grouped with the Terraform ones they are
	// interchangeable with.
	techSegments := []string{"iac", "terraform", kind}

	p := &inventory.Platform{TechnologyUrlSegments: techSegments}
	PlatformByName(name).Apply(p)
	p.Version = writerVersion(conn, kind)
	asset.MergePlatform(p)

	// we always prefer the git url since it is more reliable
	url, ok := asset.Connections[0].Options["ssh-url"]
	if ok {
		domain, org, repo, err := urlx.ParseGitSshUrl(url)
		if err != nil {
			return err
		}
		// NOTE: the platform ID deliberately stays on the terraform runtime for
		// both tools. It identifies the repository, not the tool applying it, so
		// a project that migrates from Terraform to OpenTofu stays the same
		// asset and keeps its history rather than forking into a second one.
		platformID := connection.GitPlatformID(domain, org, repo, "")
		if len(asset.PlatformIds) == 0 {
			asset.PlatformIds = []string{platformID}
		}
		asset.Connections[0].PlatformId = asset.PlatformIds[0]
		if conn != nil && conn.CloneRoot() != "" {
			if gc, found := plugin.ReadGitCheckout(conn.CloneRoot()); found {
				gc.SetLabels(asset)
			}
		}
		// Only name an asset that has no name. A caller who passed --asset-name
		// has already named this asset, and detection running afterwards must
		// not take that back; the platform ID above guards for the same reason.
		if asset.Name == "" {
			asset.Name = p.Title + " " + org + "/" + repo
		}
		return nil
	}

	projectPath, ok := asset.Connections[0].Options["path"]
	if ok {
		// A path inside a git checkout is identified by the repository it
		// belongs to, not by where the checkout happens to sit on disk. The
		// path hash alone made every repository a CI job checks out into the
		// same workspace folder the same asset, each run overwriting the
		// last project's findings.
		platformID, gc, found := connection.PathPlatformID(projectPath)
		name := parseNameFromPath(projectPath)
		if found {
			if gc.HasRepository() {
				name = gc.Name()
			}
			gc.SetLabels(asset)
		}
		if len(asset.PlatformIds) == 0 {
			asset.PlatformIds = []string{platformID}
			// A tied state or plan also carries the stable id of its root
			// module and workspace (experimental), so that the same state
			// read from another path is the same asset. The path id stays
			// first and is unchanged.
			if tied := tiedPlatformID(conn, kind); tied != "" {
				asset.PlatformIds = append(asset.PlatformIds, tied)
			}
		}
		asset.Connections[0].PlatformId = asset.PlatformIds[0]
		if asset.Name == "" {
			asset.Name = p.Title + " " + name
		}
		return nil
	}

	return errors.New("could not determine platform id for Terraform asset")
}

// tiedPlatformID is the stable id of a state or plan scanned with
// --hcl-source, empty for any other asset.
func tiedPlatformID(conn *connection.Connection, kind string) string {
	if conn == nil || conn.HclSource() == nil {
		return ""
	}
	switch kind {
	case "state":
		return conn.HclSource().TiedPlatformID(connection.TiedState, conn.Workspace())
	case "plan":
		return conn.HclSource().TiedPlatformID(connection.TiedPlan, conn.Workspace())
	}
	return ""
}

// writerVersion is the version of Terraform or OpenTofu that wrote a plan or
// state file, as the file records it. HCL has no such version.
func writerVersion(conn *connection.Connection, kind string) string {
	if conn == nil {
		return ""
	}
	switch kind {
	case "plan":
		if plan, _ := conn.Plan(); plan != nil {
			return plan.TerraformVersion
		}
	case "state":
		if state, _ := conn.State(); state != nil {
			return state.TerraformVersion
		}
	}
	return ""
}

func parseNameFromPath(file string) string {
	// if it is a local file (which may not be true)
	name := ""
	fi, err := os.Stat(file)
	if err == nil {
		if fi.IsDir() && fi.Name() != "." {
			name = "directory " + fi.Name()
		} else if fi.IsDir() {
			name = fi.Name()
		} else {
			name = filepath.Base(fi.Name())
			extension := filepath.Ext(name)
			name = strings.TrimSuffix(name, extension)
		}
	} else {
		// it is not a local file, so we try to be a bit smart
		name = path.Base(file)
		extension := path.Ext(name)
		name = strings.TrimSuffix(name, extension)
	}

	// if the path is . we read the current directory
	if name == "." {
		abspath, err := filepath.Abs(name)
		if err == nil {
			name = parseNameFromPath(abspath)
		}
	}

	return name
}
