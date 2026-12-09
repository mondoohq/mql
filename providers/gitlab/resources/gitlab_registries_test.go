// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"
)

func TestRegistryGatedReadsClassifyRefusals(t *testing.T) {
	// Synthetic: a project without the container or package registry answers
	// 404, a token without access to it 403; no target showed these.
	for name, read := range map[string]func(*mqlGitlabProject) (bool, error){
		"containerExpirationPolicy":        func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetContainerExpirationPolicy()) },
		"containerRegistryRepositories":    func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetContainerRegistryRepositories()) },
		"containerRegistryProtectionRules": func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetContainerRegistryProtectionRules()) },
		"packages":                         func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetPackages()) },
		"packageProtectionRules":           func(p *mqlGitlabProject) (bool, error) { return gatedResult(p.GetPackageProtectionRules()) },
	} {
		t.Run(name, func(t *testing.T) {
			assertGatedRead(t, func(t *testing.T, status int) (bool, error) { return read(newStatusProject(t, status)) })
		})
	}
}
