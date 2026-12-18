// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"fmt"
	"slices"
	"sort"

	"github.com/hashicorp/hcl"
)

// aclRules mirrors the grammar of a Nomad ACL policy (nomad/acl/policy.go).
type aclRules struct {
	Namespaces  []*aclNamedRule `hcl:"namespace,expand"`
	NodePools   []*aclNamedRule `hcl:"node_pool,expand"`
	HostVolumes []*aclNamedRule `hcl:"host_volume,expand"`
	Agent       *aclRule        `hcl:"agent"`
	Node        *aclRule        `hcl:"node"`
	Operator    *aclRule        `hcl:"operator"`
	Quota       *aclRule        `hcl:"quota"`
	Plugin      *aclRule        `hcl:"plugin"`
}

type aclRule struct {
	Policy       string   `hcl:"policy"`
	Capabilities []string `hcl:"capabilities"`
}

type aclNamedRule struct {
	Name         string           `hcl:",key"`
	Policy       string           `hcl:"policy"`
	Capabilities []string         `hcl:"capabilities"`
	Variables    *aclVariableRule `hcl:"variables"`
}

type aclVariableRule struct {
	Paths []*aclVariablePath `hcl:"path"`
}

type aclVariablePath struct {
	PathSpec     string   `hcl:",key"`
	Capabilities []string `hcl:"capabilities"`
}

// writePolicies are the coarse policies that grant more than read. Nomad's
// scale policy lets a token change the count of a job, and write implies
// every capability of its scope.
var writePolicies = []string{"write", "scale"}

// writeCapabilities are the fine-grained capabilities that change state, from
// the capability lists of nomad/acl/policy.go. deny and the read and list
// capabilities are left out.
var writeCapabilities = []string{
	// namespace
	"submit-job", "dispatch-job", "alloc-exec", "alloc-node-exec", "alloc-lifecycle",
	"sentinel-override", "csi-register-plugin", "csi-write-volume", "csi-mount-volume",
	"host-volume-create", "host-volume-register", "host-volume-write", "host-volume-delete",
	"scale-job", "submit-recommendation", "register-job", "revert-job", "deregister-job",
	"purge-job", "evaluate-job", "tag-job-version", "stable-job", "fail-deployment",
	"pause-deployment", "promote-deployment", "unblock-deployment", "cancel-deployment",
	"set-alloc-health-deployment", "gc-allocation", "pause-allocation", "force-periodic-job",
	"delete-service-registration",
	// node pool and variables
	"write", "delete", "destroy",
	// host volume
	"mount-readwrite",
}

func grantsWrite(policy string, capabilities []string) bool {
	if slices.Contains(writePolicies, policy) {
		return true
	}
	for _, c := range capabilities {
		if slices.Contains(writeCapabilities, c) {
			return true
		}
	}
	return false
}

// WriteScopes parses the HCL rules of an ACL policy and returns the scopes
// where it grants more than read, sorted. Empty rules grant nothing.
func WriteScopes(rules string) ([]string, error) {
	var p aclRules
	if err := hcl.Decode(&p, rules); err != nil {
		return nil, fmt.Errorf("cannot parse the ACL policy rules: %w", err)
	}
	scopes := []string{}
	for _, ns := range p.Namespaces {
		if grantsWrite(ns.Policy, ns.Capabilities) {
			scopes = append(scopes, "namespace:"+ns.Name)
		}
		if ns.Variables != nil {
			for _, path := range ns.Variables.Paths {
				if grantsWrite("", path.Capabilities) {
					scopes = append(scopes, "namespace:"+ns.Name+"/variables:"+path.PathSpec)
				}
			}
		}
	}
	for _, np := range p.NodePools {
		if grantsWrite(np.Policy, np.Capabilities) {
			scopes = append(scopes, "node_pool:"+np.Name)
		}
	}
	for _, hv := range p.HostVolumes {
		if grantsWrite(hv.Policy, hv.Capabilities) {
			scopes = append(scopes, "host_volume:"+hv.Name)
		}
	}
	for name, r := range map[string]*aclRule{
		"agent": p.Agent, "node": p.Node, "operator": p.Operator, "quota": p.Quota, "plugin": p.Plugin,
	} {
		if r != nil && grantsWrite(r.Policy, nil) {
			scopes = append(scopes, name)
		}
	}
	sort.Strings(scopes)
	return scopes, nil
}
