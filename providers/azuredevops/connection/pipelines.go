// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import "context"

// PipelineSettings is the part of GET /{project}/_apis/build/generalsettings
// that limits what the job access token of a pipeline reaches. A setting the
// answer leaves out is nil.
type PipelineSettings struct {
	EnforceJobAuthScope              *bool `json:"enforceJobAuthScope"`
	EnforceJobAuthScopeForReleases   *bool `json:"enforceJobAuthScopeForReleases"`
	EnforceReferencedRepoScopedToken *bool `json:"enforceReferencedRepoScopedToken"`
}

// PipelineSettings reads the pipeline settings of one project. Each project is
// read once per client.
func (c *Client) PipelineSettings(ctx context.Context, project string) (*PipelineSettings, error) {
	return c.pipelineSettings.get(project, func() (*PipelineSettings, error) {
		out := &PipelineSettings{}
		if _, err := c.getJSON(ctx, request{
			segments: []string{project, "_apis", "build", "generalsettings"},
		}, out); err != nil {
			return nil, err
		}
		return out, nil
	})
}
