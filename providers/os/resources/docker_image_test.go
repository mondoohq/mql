// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/moby/moby/api/types/image"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// The fixtures in testdata/docker/image-inspect-*.json are `docker image
// inspect` output from Docker Desktop 29.8.2 (containerd image store) for
// alpine:3.22, nginx:latest, and an image built from alpine:3.22 with
// MAINTAINER, `USER 1000:1000`, `WORKDIR /srv`, `EXPOSE 8080/tcp 8443`,
// `HEALTHCHECK --interval=15s CMD wget ...`, and an ENTRYPOINT and CMD
// (hardened).
func loadDockerImageInspect(t *testing.T, name string) *image.InspectResponse {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "docker", "image-inspect-"+name+".json"))
	require.NoError(t, err)
	var res []image.InspectResponse
	require.NoError(t, json.Unmarshal(data, &res))
	require.Len(t, res, 1)
	return &res[0]
}

func TestDockerImageConfig(t *testing.T) {
	hard := loadDockerImageInspect(t, "hardened")
	cfg := dockerImageConfig(hard)
	assert.Equal(t, "1000:1000", cfg.User)
	assert.False(t, imageUserIsRoot(cfg.User))
	assert.Equal(t, "/srv", cfg.WorkingDir)
	assert.Equal(t, []string{"/bin/sh", "-c"}, cfg.Entrypoint)
	assert.Equal(t, []string{"sleep 3600"}, cfg.Cmd)
	assert.Equal(t, []any{"8080/tcp", "8443/tcp"}, sortedPorts(cfg.ExposedPorts))
	assert.True(t, healthcheckDefined(cfg.Healthcheck))
	secs, ok := healthcheckIntervalSeconds(cfg.Healthcheck)
	assert.True(t, ok)
	assert.Equal(t, int64(15), secs)
	assert.Equal(t, "Example Maintainer <maint@example.com>", hard.Author)
	assert.Equal(t, "arm64", hard.Architecture)
	assert.Equal(t, "linux", hard.Os)
	assert.Len(t, hard.RootFS.Layers, 3)
	assert.Equal(t, "sha256:9fd9b3248f2fb670edfab1393d1d1e8cd828eb9c65de376b2fcc23268a45d500", hard.RootFS.Layers[0])

	nginx := loadDockerImageInspect(t, "nginx")
	cfg = dockerImageConfig(nginx)
	assert.Empty(t, cfg.User)
	assert.True(t, imageUserIsRoot(cfg.User))
	assert.Equal(t, []string{"/docker-entrypoint.sh"}, cfg.Entrypoint)
	assert.Equal(t, []any{"80/tcp"}, sortedPorts(cfg.ExposedPorts))
	assert.False(t, healthcheckDefined(cfg.Healthcheck))
	assert.Equal(t, "v8", nginx.Variant)

	alpine := loadDockerImageInspect(t, "alpine")
	cfg = dockerImageConfig(alpine)
	assert.Equal(t, []any{}, sortedPorts(cfg.ExposedPorts))
	assert.Empty(t, cfg.Entrypoint)
	assert.Equal(t, []string{"/bin/sh"}, cfg.Cmd)
	assert.Empty(t, alpine.Author)
}

func TestDockerImageConfigAbsent(t *testing.T) {
	cfg := dockerImageConfig(&image.InspectResponse{})
	require.NotNil(t, cfg)
	assert.Empty(t, cfg.User)
	assert.Nil(t, cfg.Healthcheck)
	assert.NotNil(t, dockerImageConfig(nil))
}

func TestImageUserIsRoot(t *testing.T) {
	for user, want := range map[string]bool{
		"":            true,
		"0":           true,
		"root":        true,
		"0:0":         true,
		"root:root":   true,
		"0:1000":      true,
		"1000":        false,
		"1000:0":      false,
		"nginx":       false,
		"65532:65532": false,
		"00":          true,
		"+0:1000":     true,
		"-0":          true,
		"0001":        false,
		"Root":        false,
	} {
		assert.Equal(t, want, imageUserIsRoot(user), user)
	}
}

func TestDockerImageCreated(t *testing.T) {
	ts, err := dockerImageCreated("2026-09-19T00:21:31.454274978Z")
	require.NoError(t, err)
	require.NotNil(t, ts)
	assert.Equal(t, time.Date(2026, 9, 19, 0, 21, 31, 454274978, time.UTC), ts.UTC())

	ts, err = dockerImageCreated("")
	require.NoError(t, err)
	assert.Nil(t, ts, "absent build time is null, not year 1")

	_, err = dockerImageCreated("yesterday")
	require.Error(t, err)
	assert.ErrorIs(t, err, llx.ErrMalformedData)
}

func TestDockerImageHistorySteps(t *testing.T) {
	// Measured: `GET /images/mqltest/history:1/history` on docker:dind (Docker
	// 29.10.2), 2026-12-15, for an image built with buildkit from
	// `FROM alpine:3.21`, `ENV APP=demo`, `RUN apk update`,
	// `RUN apk add --no-cache curl`, `LABEL x=y`, `USER nobody`.
	const raw = `[{"Comment":"buildkit.dockerfile.v0","Created":1797361499,"CreatedBy":"USER nobody","Id":"sha256:5ebe7ea373c21fc2c799c7ab50d7f59703ce282d9d160eca2c79fba8cfe7780c","Size":0,"Tags":["mqltest/history:1"]},{"Comment":"buildkit.dockerfile.v0","Created":1797361499,"CreatedBy":"LABEL x=y","Id":"<missing>","Size":0,"Tags":null},{"Comment":"buildkit.dockerfile.v0","Created":1797361499,"CreatedBy":"RUN /bin/sh -c apk add --no-cache curl # buildkit","Id":"<missing>","Size":5185536,"Tags":null},{"Comment":"buildkit.dockerfile.v0","Created":1797361498,"CreatedBy":"RUN /bin/sh -c apk update # buildkit","Id":"<missing>","Size":2486272,"Tags":null},{"Comment":"buildkit.dockerfile.v0","Created":1797361498,"CreatedBy":"ENV APP=demo","Id":"<missing>","Size":0,"Tags":null},{"Comment":"buildkit.dockerfile.v0","Created":1793901648,"CreatedBy":"CMD [\"/bin/sh\"]","Id":"<missing>","Size":0,"Tags":null},{"Comment":"buildkit.dockerfile.v0","Created":1793901648,"CreatedBy":"ADD alpine-minirootfs-3.21.10-aarch64.tar.gz / # buildkit","Id":"<missing>","Size":8798208,"Tags":null}]`
	var items []image.HistoryResponseItem
	require.NoError(t, json.Unmarshal([]byte(raw), &items))

	steps := dockerImageHistorySteps(items)
	require.Len(t, steps, 7)

	createdBy := make([]string, len(steps))
	for i, s := range steps {
		createdBy[i] = s.createdBy
	}
	// Build order: the base image's steps first, the image's last step last.
	assert.Equal(t, []string{
		"ADD alpine-minirootfs-3.21.10-aarch64.tar.gz / # buildkit",
		`CMD ["/bin/sh"]`,
		"ENV APP=demo",
		"RUN /bin/sh -c apk update # buildkit",
		"RUN /bin/sh -c apk add --no-cache curl # buildkit",
		"LABEL x=y",
		"USER nobody",
	}, createdBy)

	assert.False(t, steps[0].emptyLayer)
	assert.Equal(t, int64(8798208), steps[0].size)
	assert.True(t, steps[1].emptyLayer, "CMD changes metadata only")
	assert.True(t, steps[2].emptyLayer, "ENV changes metadata only")
	assert.False(t, steps[3].emptyLayer)
	assert.Equal(t, "buildkit.dockerfile.v0", steps[3].comment)
	require.NotNil(t, steps[3].createdAt)
	assert.Equal(t, time.Unix(1797361498, 0).UTC(), *steps[3].createdAt)

	// Measured: the same daemon, a `RUN true` step that changed no file still
	// adds a layer (4096 bytes in the containerd image store), so it is not an
	// empty layer, matching the image config, which leaves empty_layer unset.
	steps = dockerImageHistorySteps([]image.HistoryResponseItem{
		{CreatedBy: "RUN /bin/sh -c true # buildkit", Created: 1797361507, Size: 4096, Comment: "buildkit.dockerfile.v0"},
	})
	assert.False(t, steps[0].emptyLayer)

	// Synthetic: an image that records no build time (Created 0) reports a
	// null time, not 1970.
	steps = dockerImageHistorySteps([]image.HistoryResponseItem{{CreatedBy: "imported", Created: 0, Size: 100}})
	assert.Nil(t, steps[0].createdAt)
	assert.Nil(t, steps[0].args()["createdAt"].Value)

	// Synthetic: an image without history.
	assert.Empty(t, dockerImageHistorySteps(nil))
}
