// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/azuredevops/connection"
)

// optionalBool is a switch Azure DevOps may leave out of its answer, which
// leaves the field null.
func optionalBool(v *bool, field *plugin.TValue[bool]) (bool, error) {
	if v == nil {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *v, nil
}

func (r *mqlAzuredevopsProject) pipelineSetting(field *plugin.TValue[bool], pick func(*connection.PipelineSettings) *bool) (bool, error) {
	settings, err := connectionOf(r.MqlRuntime).Client().PipelineSettings(apiContext(), r.Name.Data)
	if err != nil {
		return false, connection.Classify(err)
	}
	return optionalBool(pick(settings), field)
}

func (r *mqlAzuredevopsProject) pipelineJobScopeLimitedToProject() (bool, error) {
	return r.pipelineSetting(&r.PipelineJobScopeLimitedToProject,
		func(s *connection.PipelineSettings) *bool { return s.EnforceJobAuthScope })
}

func (r *mqlAzuredevopsProject) releaseJobScopeLimitedToProject() (bool, error) {
	return r.pipelineSetting(&r.ReleaseJobScopeLimitedToProject,
		func(s *connection.PipelineSettings) *bool { return s.EnforceJobAuthScopeForReleases })
}

func (r *mqlAzuredevopsProject) pipelineRepositoryAccessLimited() (bool, error) {
	return r.pipelineSetting(&r.PipelineRepositoryAccessLimited,
		func(s *connection.PipelineSettings) *bool { return s.EnforceReferencedRepoScopedToken })
}
