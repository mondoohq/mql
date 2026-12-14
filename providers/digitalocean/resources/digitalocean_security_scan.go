// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
	"go.mondoo.com/mql/types"
)

func parseScanTime(s string) *time.Time {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return &t
	}
	return nil
}

func (r *mqlDigitaloceanSecurityScan) id() (string, error) {
	return "digitalocean.securityScan/" + r.Id.Data, nil
}

func newMqlSecurityScan(runtime *plugin.Runtime, scan *godo.Scan) (*mqlDigitaloceanSecurityScan, error) {
	if scan == nil {
		return nil, nil
	}
	res, err := CreateResource(runtime, "digitalocean.securityScan", map[string]*llx.RawData{
		"id":        llx.StringData(scan.ID),
		"status":    llx.StringData(scan.Status),
		"createdAt": llx.TimeDataPtr(parseScanTime(scan.CreatedAt)),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlDigitaloceanSecurityScan), nil
}

func (r *mqlDigitalocean) securityScans() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	var all []any
	opt := &godo.ListOptions{PerPage: 200}
	for {
		scans, resp, err := client.Security.ListScans(context.Background(), opt)
		if err != nil {
			// CSPM scan endpoints 404 on accounts that have never run a scan;
			// treat that as an empty list rather than failing (mirrors the
			// container-registry accessors).
			if isDoNotFound(err) {
				return []any{}, nil
			}
			return nil, err
		}
		for _, s := range scans {
			res, err := newMqlSecurityScan(r.MqlRuntime, s)
			if err != nil {
				return nil, err
			}
			if res != nil {
				all = append(all, res)
			}
		}
		if resp == nil || resp.Links == nil || resp.Links.IsLastPage() {
			break
		}
		page, err := resp.Links.CurrentPage()
		if err != nil {
			return nil, err
		}
		opt.Page = page + 1
	}
	return all, nil
}

func (r *mqlDigitalocean) latestSecurityScan() (*mqlDigitaloceanSecurityScan, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	scan, _, err := client.Security.GetLatestScan(context.Background(), nil)
	if err != nil {
		// 404 when no scan has ever run; return a null field rather than error.
		if isDoNotFound(err) {
			r.LatestSecurityScan.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	// An account that has never enabled CSPM gets a placeholder scan with an
	// empty ID and the status CSPM_NOT_ENABLED. There is no scan behind it, and
	// its findings cannot be fetched without an ID, so it is reported as null
	// like an account with no scan.
	if !isRealScan(scan) {
		r.LatestSecurityScan.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlSecurityScan(r.MqlRuntime, scan)
}

// isRealScan reports whether the latest-scan API returned a scan that ran. The
// CSPM_NOT_ENABLED placeholder carries no ID.
func isRealScan(scan *godo.Scan) bool {
	return scan != nil && scan.ID != ""
}

// findings fetches the scan's findings via GetScan. The scan list API
// returns scans without findings, so they are loaded on demand here.
func (r *mqlDigitaloceanSecurityScan) findings() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()

	// GetScan decodes into a struct that carries no pagination links, so
	// godo never populates resp.Links for this endpoint (unlike ListScans).
	// Drive pagination off the returned page size instead: keep advancing
	// while a full page comes back, bounded by maxPages so a misbehaving
	// cursor can't hang the scan.
	const perPage = 200
	const maxPages = 1000
	var all []any
	opt := &godo.ScanFindingsOptions{PerPage: perPage, Page: 1}
	for range maxPages {
		scan, _, err := client.Security.GetScan(context.Background(), r.Id.Data, opt)
		if err != nil {
			return nil, err
		}
		if scan == nil {
			break
		}
		for _, f := range scan.Findings {
			if f == nil {
				continue
			}
			mqlFinding, err := r.newFinding(f)
			if err != nil {
				return nil, err
			}
			all = append(all, mqlFinding)
		}
		if len(scan.Findings) < perPage {
			break
		}
		opt.Page++
	}
	return all, nil
}

type mqlDigitaloceanSecurityScanFindingInternal struct {
	scanUUID string

	// The affected resources feed both affectedResources and
	// impactedResources, so the list is read once.
	affectedOnce  sync.Once
	affectedValue []*godo.AffectedResource
	affectedErr   error
}

func (r *mqlDigitaloceanSecurityScan) newFinding(f *godo.ScanFinding) (*mqlDigitaloceanSecurityScanFinding, error) {
	steps := make([]any, 0, len(f.MitigationSteps))
	for _, s := range f.MitigationSteps {
		if s == nil {
			continue
		}
		steps = append(steps, map[string]any{
			"step":        int64(s.Step),
			"title":       s.Title,
			"description": s.Description,
		})
	}
	res, err := CreateResource(r.MqlRuntime, "digitalocean.securityScan.finding", map[string]*llx.RawData{
		"__id":                   llx.StringData(r.Id.Data + "/" + f.RuleUUID),
		"ruleUuid":               llx.StringData(f.RuleUUID),
		"name":                   llx.StringData(f.Name),
		"severity":               llx.StringData(f.Severity),
		"businessImpact":         llx.StringData(f.BusinessImpact),
		"details":                llx.StringData(f.Details),
		"technicalDetails":       llx.StringData(f.TechnicalDetails),
		"foundAt":                llx.TimeDataPtr(parseScanTime(f.FoundAt)),
		"affectedResourcesCount": llx.IntData(int64(f.AffectedResourcesCount)),
		"mitigationSteps":        llx.ArrayData(steps, types.Dict),
	})
	if err != nil {
		return nil, err
	}
	finding := res.(*mqlDigitaloceanSecurityScanFinding)
	finding.scanUUID = r.Id.Data
	return finding, nil
}

// listAffectedResources returns the resources a finding applies to, read once.
func (r *mqlDigitaloceanSecurityScanFinding) listAffectedResources() ([]*godo.AffectedResource, error) {
	r.affectedOnce.Do(func() {
		r.affectedValue, r.affectedErr = r.fetchAffectedResources()
	})
	return r.affectedValue, r.affectedErr
}

// fetchAffectedResources walks the resources a finding applies to.
func (r *mqlDigitaloceanSecurityScanFinding) fetchAffectedResources() ([]*godo.AffectedResource, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	client := conn.Client()
	req := &godo.ListFindingAffectedResourcesRequest{
		ScanUUID:    r.scanUUID,
		FindingUUID: r.RuleUuid.Data,
	}
	return paginate(context.Background(), func(c context.Context, o *godo.ListOptions) ([]*godo.AffectedResource, *godo.Response, error) {
		return client.Security.ListFindingAffectedResources(c, req, o)
	})
}

func (r *mqlDigitaloceanSecurityScanFinding) affectedResources() ([]any, error) {
	resources, err := r.listAffectedResources()
	if err != nil {
		return nil, err
	}
	var all []any
	for _, a := range resources {
		if a == nil {
			continue
		}
		all = append(all, map[string]any{
			"urn":  a.URN,
			"name": a.Name,
			"type": a.Type,
		})
	}
	return all, nil
}

// scanAffectedResourceArgs maps one resource a finding applies to. The URN
// identifies it within the finding.
func scanAffectedResourceArgs(scanID, ruleID string, a *godo.AffectedResource) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.securityScan.affectedResource", scanID, ruleID, a.URN)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id": llx.StringData(id),
		"urn":  llx.StringData(a.URN),
		"name": llx.StringData(a.Name),
		"type": llx.StringData(a.Type),
	}, nil
}

func (r *mqlDigitaloceanSecurityScanFinding) impactedResources() ([]any, error) {
	resources, err := r.listAffectedResources()
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(resources))
	for _, a := range resources {
		if a == nil || a.URN == "" {
			continue
		}
		args, err := scanAffectedResourceArgs(r.scanUUID, r.RuleUuid.Data, a)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.securityScan.affectedResource", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// urnTarget splits a "do:<type>:<id>" URN into its type and id. Both are
// empty for anything that does not follow that shape.
func urnTarget(urn string) (kind, id string) {
	parts := strings.SplitN(urn, ":", 3)
	if len(parts) != 3 || parts[0] != "do" || parts[2] == "" {
		return "", ""
	}
	return parts[1], parts[2]
}

func (r *mqlDigitaloceanSecurityScanAffectedResource) droplet() (*mqlDigitaloceanDroplet, error) {
	kind, _ := urnTarget(r.Urn.Data)
	id, ok := parseDropletID(r.Urn.Data)
	if kind != "droplet" || !ok {
		r.Droplet.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return dropletRef(r.MqlRuntime, id, &r.Droplet)
}

func (r *mqlDigitaloceanSecurityScanAffectedResource) database() (*mqlDigitaloceanDatabase, error) {
	kind, id := urnTarget(r.Urn.Data)
	if kind != "dbaas" {
		id = ""
	}
	return databaseClusterRef(r.MqlRuntime, id, &r.Database)
}

func (r *mqlDigitaloceanSecurityScanAffectedResource) kubernetesCluster() (*mqlDigitaloceanKubernetesCluster, error) {
	kind, id := urnTarget(r.Urn.Data)
	if kind != "kubernetes" || id == "" {
		r.KubernetesCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	c, err := parent.kubernetesClusterByID(id)
	if err != nil {
		return nil, err
	}
	if c == nil {
		r.KubernetesCluster.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, nil
}

func (r *mqlDigitaloceanSecurityScanAffectedResource) loadBalancer() (*mqlDigitaloceanLoadBalancer, error) {
	kind, id := urnTarget(r.Urn.Data)
	if kind != "loadbalancer" || id == "" {
		r.LoadBalancer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	lbs, err := parent.loadBalancerByUIDs([]any{id})
	if err != nil {
		return nil, err
	}
	if len(lbs) == 0 {
		r.LoadBalancer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return lbs[0].(*mqlDigitaloceanLoadBalancer), nil
}
