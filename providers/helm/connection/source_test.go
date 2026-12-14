// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestClassifyChartSource(t *testing.T) {
	tests := []struct {
		name string
		path string
		opts map[string]string
		want ChartSource
	}{
		{
			name: "local directory",
			path: "./charts/app",
			want: ChartSource{Type: SourceLocal},
		},
		{
			name: "local path ignores --version",
			path: "./charts/app",
			opts: map[string]string{OptionVersion: "1.0.0"},
			want: ChartSource{Type: SourceLocal},
		},
		{
			name: "git checkout drops credentials",
			path: "/tmp/clone/charts/app",
			opts: map[string]string{optionGitURL: "https://x-token:secret@github.com/acme/infra.git"},
			want: ChartSource{Type: SourceGit, RepositoryURL: "https://github.com/acme/infra.git"},
		},
		{
			name: "repository chart with version",
			path: "nginx",
			opts: map[string]string{OptionRepo: "https://u:p@charts.example.com/stable?token=t", OptionVersion: "15.1.0"},
			want: ChartSource{Type: SourceRepository, RepositoryURL: "https://charts.example.com/stable", RequestedVersion: "15.1.0"},
		},
		{
			name: "archive url",
			path: "https://charts.example.com/app-1.0.0.tgz",
			want: ChartSource{Type: SourceURL},
		},
		{
			name: "oci reference",
			path: "oci://ghcr.io/acme/charts/redis",
			opts: map[string]string{OptionVersion: "19.0.0"},
			want: ChartSource{Type: SourceOCI, OCIReference: "oci://ghcr.io/acme/charts/redis", RequestedVersion: "19.0.0"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := tc.opts
			if opts == nil {
				opts = map[string]string{}
			}
			assert.Equal(t, tc.want, classifyChartSource(tc.path, opts))
		})
	}
}

func TestLocalChartSource(t *testing.T) {
	conn, err := newTestConnection("../testdata/multi-chart")
	assert.NoError(t, err)
	for _, c := range conn.Charts() {
		assert.Equal(t, ChartSource{Type: SourceLocal}, c.Source, c.Path)
	}
}
