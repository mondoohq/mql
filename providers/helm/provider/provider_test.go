// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/helm/connection"
)

func newTestService(path string) (*Service, *plugin.ConnectRes) {
	srv := Init()

	resp, err := srv.Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{
			Connections: []*inventory.Config{
				{
					Type:    DefaultConnectionType,
					Options: map[string]string{"path": path},
				},
			},
		},
	}, nil)
	if err != nil {
		panic(err)
	}
	return srv, resp
}

// getData is a test helper that calls GetData and fails the test on error.
func getData(t *testing.T, srv *Service, connID uint32, resource, resourceID, field string) *plugin.DataRes {
	t.Helper()
	resp, err := srv.GetData(&plugin.DataReq{
		Connection: connID,
		Resource:   resource,
		ResourceId: resourceID,
		Field:      field,
	})
	require.NoError(t, err)
	require.Empty(t, resp.Error)
	return resp
}

func TestParseCLI(t *testing.T) {
	srv := Init()

	t.Run("path argument", func(t *testing.T) {
		res, err := srv.ParseCLI(&plugin.ParseCLIReq{
			Connector: "helm",
			Args:      []string{"./my-chart"},
		})
		require.NoError(t, err)
		require.NotNil(t, res.Asset)
		require.Len(t, res.Asset.Connections, 1)
		assert.Equal(t, "helm", res.Asset.Connections[0].Type)
		assert.Equal(t, "./my-chart", res.Asset.Connections[0].Options["path"])
	})

	t.Run("no args errors", func(t *testing.T) {
		_, err := srv.ParseCLI(&plugin.ParseCLIReq{
			Connector: "helm",
			Args:      []string{},
		})
		assert.Error(t, err)
		assert.Contains(t, err.Error(), "requires a path argument")
	})
}

func TestConnect(t *testing.T) {
	t.Run("single chart", func(t *testing.T) {
		srv, resp := newTestService("../testdata/mychart")
		require.NotNil(t, srv)
		require.NotNil(t, resp)
		assert.NotZero(t, resp.Id)
		assert.Contains(t, resp.Asset.Name, "mychart")
		assert.Equal(t, "helm", resp.Asset.Platform.Name)
	})

	t.Run("multi-chart directory", func(t *testing.T) {
		srv, resp := newTestService("../testdata/multi-chart")
		require.NotNil(t, srv)
		require.NotNil(t, resp)
		assert.Contains(t, resp.Asset.Name, "multi-chart")
	})

	t.Run("nonexistent path", func(t *testing.T) {
		srv := Init()
		_, err := srv.Connect(&plugin.ConnectReq{
			Asset: &inventory.Asset{
				Connections: []*inventory.Config{
					{
						Type:    DefaultConnectionType,
						Options: map[string]string{"path": "../testdata/nonexistent"},
					},
				},
			},
		}, nil)
		assert.Error(t, err)
	})

	t.Run("nil request", func(t *testing.T) {
		srv := Init()
		_, err := srv.Connect(nil, nil)
		assert.Error(t, err)
	})
}

func TestDetect(t *testing.T) {
	_, resp := newTestService(copyOutOfCheckout(t, "../testdata/mychart"))
	assert.Equal(t, "helm", resp.Asset.Platform.Name)
	assert.Equal(t, []string{"helm"}, resp.Asset.Platform.Family)
	assert.Equal(t, "Helm Chart", resp.Asset.Platform.Title)
	assert.NotEmpty(t, resp.Asset.PlatformIds)
	assert.Contains(t, resp.Asset.PlatformIds[0], "//platformid.api.mondoo.app/runtime/helm/hash/")
	// A local chart is identified by its platform ID, not the connection type.
	assert.Equal(t, resp.Asset.PlatformIds[0], resp.Asset.Id)
	assert.Equal(t, "Helm Chart directory mychart", resp.Asset.Name)
}

// A caller who passed --asset-name has already named the asset; detection
// must keep that name while still deriving identity from the path.
func TestDetectKeepsAssetName(t *testing.T) {
	srv := Init()
	resp, err := srv.Connect(&plugin.ConnectReq{
		Asset: &inventory.Asset{
			Name: "payments chart",
			Connections: []*inventory.Config{
				{
					Type:    DefaultConnectionType,
					Options: map[string]string{"path": copyOutOfCheckout(t, "../testdata/mychart")},
				},
			},
		},
	}, nil)
	require.NoError(t, err)
	assert.Equal(t, "payments chart", resp.Asset.Name)
	assert.Contains(t, resp.Asset.Id, "//platformid.api.mondoo.app/runtime/helm/hash/")
}

// copyOutOfCheckout copies src, a file or a directory, into a new temporary
// directory and returns the copy's path. The fixtures sit inside this
// repository's own checkout, where detect() would identify them by the
// repository instead of by their path.
func copyOutOfCheckout(t *testing.T, src string) string {
	t.Helper()
	dst := filepath.Join(t.TempDir(), filepath.Base(src))
	fi, err := os.Stat(src)
	require.NoError(t, err)
	if fi.IsDir() {
		require.NoError(t, os.CopyFS(dst, os.DirFS(src)))
		return dst
	}
	data, err := os.ReadFile(src)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(dst, data, 0o644))
	return dst
}

// gitCheckout turns dir into a git checkout with the given origin remote and
// commits everything in it on master. It returns the commit hash.
func gitCheckout(t *testing.T, dir, origin string) string {
	t.Helper()
	repo, err := git.PlainInit(dir, false)
	require.NoError(t, err)
	_, err = repo.CreateRemote(&config.RemoteConfig{Name: git.DefaultRemoteName, URLs: []string{origin}})
	require.NoError(t, err)
	wt, err := repo.Worktree()
	require.NoError(t, err)
	require.NoError(t, wt.AddWithOptions(&git.AddOptions{All: true}))
	hash, err := wt.Commit("seed", &git.CommitOptions{Author: &object.Signature{Name: "test", Email: "test@example.com", When: time.Unix(0, 0)}})
	require.NoError(t, err)
	return hash.String()
}

// A chart inside a git checkout is identified by the repository and its path
// in it, the identity a git integration gives the same chart.
func TestDetect_GitCheckout(t *testing.T) {
	repo := t.TempDir()
	require.NoError(t, os.CopyFS(filepath.Join(repo, "charts", "mychart"), os.DirFS("../testdata/mychart")))
	commit := gitCheckout(t, repo, "git@github.com:exampleorg/charts.git")

	_, resp := newTestService(filepath.Join(repo, "charts", "mychart"))
	assert.Equal(t, []string{"//platformid.api.mondoo.app/runtime/helm/domain/github.com/org/exampleorg/repo/charts/path/charts/mychart"}, resp.Asset.PlatformIds)
	assert.Equal(t, resp.Asset.PlatformIds[0], resp.Asset.Id)
	assert.Equal(t, "Helm Chart exampleorg/charts/charts/mychart", resp.Asset.Name)
	assert.Equal(t, map[string]string{
		plugin.GitUrlOptionKey:   "https://github.com/exampleorg/charts",
		plugin.GitBranchLabelKey: "master",
		plugin.GitCommitLabelKey: commit,
	}, resp.Asset.Labels)

	srv := Init()
	cloned, err := srv.Connect(&plugin.ConnectReq{Asset: &inventory.Asset{
		Connections: []*inventory.Config{{Type: DefaultConnectionType, Options: map[string]string{
			"ssh-url":  "git@github.com:exampleorg/charts.git",
			"http-url": "file://" + repo,
			"path":     "charts/mychart",
		}}},
	}}, nil)
	require.NoError(t, err)
	assert.Equal(t, resp.Asset.PlatformIds, cloned.Asset.PlatformIds, "a checkout and a clone of one repository are one asset")
	assert.Equal(t, "master", cloned.Asset.Labels[plugin.GitBranchLabelKey])
	assert.Equal(t, commit, cloned.Asset.Labels[plugin.GitCommitLabelKey])
}

// The platform version of a single chart is the version in its Chart.yaml.
func TestDetect_ChartVersion(t *testing.T) {
	_, single := newTestService(copyOutOfCheckout(t, "../testdata/mychart"))
	assert.Equal(t, "1.2.3", single.Asset.Platform.Version)

	_, multi := newTestService(copyOutOfCheckout(t, "../testdata/multi-chart"))
	assert.Equal(t, "", multi.Asset.Platform.Version, "a directory of several charts has no one version")
}

func TestParseNameFromPath(t *testing.T) {
	tests := []struct {
		path     string
		expected string
	}{
		{"../testdata/mychart", "directory mychart"},
		{"/tmp/some-chart.tgz", "some-chart"},
	}
	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			result := parseNameFromPath(tt.path)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestHelmCharts(t *testing.T) {
	srv, resp := newTestService("../testdata/mychart")

	// Get the helm resource
	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)

	// Fetch charts
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	require.Len(t, chartsResp.Data.Array, 1)
	chartID := string(chartsResp.Data.Array[0].Value)

	t.Run("chart metadata", func(t *testing.T) {
		nameResp := getData(t, srv, resp.Id, "helm.chart", chartID, "name")
		assert.Equal(t, "mychart", string(nameResp.Data.Value))

		versionResp := getData(t, srv, resp.Id, "helm.chart", chartID, "version")
		assert.Equal(t, "1.2.3", string(versionResp.Data.Value))

		apiResp := getData(t, srv, resp.Id, "helm.chart", chartID, "apiVersion")
		assert.Equal(t, "v2", string(apiResp.Data.Value))

		typeResp := getData(t, srv, resp.Id, "helm.chart", chartID, "type")
		assert.Equal(t, "application", string(typeResp.Data.Value))

		appResp := getData(t, srv, resp.Id, "helm.chart", chartID, "appVersion")
		assert.Equal(t, "4.5.6", string(appResp.Data.Value))

		descResp := getData(t, srv, resp.Id, "helm.chart", chartID, "description")
		assert.Equal(t, "A test Helm chart", string(descResp.Data.Value))

		depResp := getData(t, srv, resp.Id, "helm.chart", chartID, "deprecated")
		assert.Equal(t, []byte{0x0}, depResp.Data.Value)
	})

	t.Run("chart keywords", func(t *testing.T) {
		kwResp := getData(t, srv, resp.Id, "helm.chart", chartID, "keywords")
		require.Len(t, kwResp.Data.Array, 2)
	})

	t.Run("chart dependencies", func(t *testing.T) {
		depsResp := getData(t, srv, resp.Id, "helm.chart", chartID, "dependencies")
		require.Len(t, depsResp.Data.Array, 1)

		depID := string(depsResp.Data.Array[0].Value)
		nameResp := getData(t, srv, resp.Id, "helm.dependency", depID, "name")
		assert.Equal(t, "redis", string(nameResp.Data.Value))

		condResp := getData(t, srv, resp.Id, "helm.dependency", depID, "condition")
		assert.Equal(t, "redis.enabled", string(condResp.Data.Value))
	})

	t.Run("chart maintainers", func(t *testing.T) {
		maintResp := getData(t, srv, resp.Id, "helm.chart", chartID, "maintainers")
		require.Len(t, maintResp.Data.Array, 1)

		maintID := string(maintResp.Data.Array[0].Value)
		nameResp := getData(t, srv, resp.Id, "helm.maintainer", maintID, "name")
		assert.Equal(t, "Test User", string(nameResp.Data.Value))

		emailResp := getData(t, srv, resp.Id, "helm.maintainer", maintID, "email")
		assert.Equal(t, "test@example.com", string(emailResp.Data.Value))
	})

	t.Run("chart values", func(t *testing.T) {
		valResp := getData(t, srv, resp.Id, "helm.chart", chartID, "values")
		require.NotNil(t, valResp.Data.Value)
	})
}

func TestHelmTemplates(t *testing.T) {
	srv, resp := newTestService("../testdata/mychart")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	chartID := string(chartsResp.Data.Array[0].Value)

	templatesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "templates")
	require.GreaterOrEqual(t, len(templatesResp.Data.Array), 3, "should have at least deployment, service, and multi-doc templates")

	// Find the deployment template
	for _, tpl := range templatesResp.Data.Array {
		tplID := string(tpl.Value)
		nameResp := getData(t, srv, resp.Id, "helm.template", tplID, "name")
		name := string(nameResp.Data.Value)

		if name == "templates/deployment.yaml" {
			t.Run("deployment template raw content", func(t *testing.T) {
				rawResp := getData(t, srv, resp.Id, "helm.template", tplID, "raw")
				raw := string(rawResp.Data.Value)
				assert.Contains(t, raw, "kind: Deployment")
				assert.Contains(t, raw, "{{ .Values.replicaCount }}")
			})

			t.Run("deployment template rendered content", func(t *testing.T) {
				rendResp := getData(t, srv, resp.Id, "helm.template", tplID, "rendered")
				rendered := string(rendResp.Data.Value)
				assert.Contains(t, rendered, "kind: Deployment")
				assert.Contains(t, rendered, "replicas: 3")
				assert.Contains(t, rendered, "namespace: production")
			})

			t.Run("deployment template directives", func(t *testing.T) {
				dirResp := getData(t, srv, resp.Id, "helm.template", tplID, "directives")
				// The deployment template has no if/range/with, only action expressions
				assert.NotNil(t, dirResp.Data)
			})
		}
	}
}

func TestHelmResources(t *testing.T) {
	srv, resp := newTestService("../testdata/mychart")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	chartID := string(chartsResp.Data.Array[0].Value)

	resourcesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "resources")
	// mychart has: 1 Deployment, 1 Service, 2 ConfigMaps (multi-doc) = 4 resources
	require.GreaterOrEqual(t, len(resourcesResp.Data.Array), 4, "should have at least 4 K8s resources")

	// Find the Deployment resource and verify fields
	for _, res := range resourcesResp.Data.Array {
		resID := string(res.Value)
		kindResp := getData(t, srv, resp.Id, "helm.resource", resID, "kind")
		kind := string(kindResp.Data.Value)

		if kind == "Deployment" {
			t.Run("deployment resource", func(t *testing.T) {
				nameResp := getData(t, srv, resp.Id, "helm.resource", resID, "name")
				assert.Contains(t, string(nameResp.Data.Value), "-app")

				nsResp := getData(t, srv, resp.Id, "helm.resource", resID, "namespace")
				assert.Equal(t, "production", string(nsResp.Data.Value))

				apiResp := getData(t, srv, resp.Id, "helm.resource", resID, "apiVersion")
				assert.Equal(t, "apps/v1", string(apiResp.Data.Value))

				manifestResp := getData(t, srv, resp.Id, "helm.resource", resID, "manifest")
				assert.NotNil(t, manifestResp.Data.Value)
			})
			break
		}
	}
}

func TestHelmFiles(t *testing.T) {
	srv, resp := newTestService("../testdata/mychart")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	chartID := string(chartsResp.Data.Array[0].Value)

	filesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "files")
	// Files excludes Chart.yaml, values.yaml, and templates/ — only "extra" files
	// mychart doesn't have extra files, so this may be empty
	assert.NotNil(t, filesResp.Data)
}

func TestHelmMultiChart(t *testing.T) {
	srv, resp := newTestService("../testdata/multi-chart")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)

	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	require.Len(t, chartsResp.Data.Array, 2)

	names := map[string]bool{}
	for _, c := range chartsResp.Data.Array {
		cID := string(c.Value)
		nameResp := getData(t, srv, resp.Id, "helm.chart", cID, "name")
		names[string(nameResp.Data.Value)] = true
	}
	assert.True(t, names["chart-a"])
	assert.True(t, names["chart-b"])
}

func TestHelmNoTemplates(t *testing.T) {
	srv, resp := newTestService("../testdata/no-templates")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	chartID := string(chartsResp.Data.Array[0].Value)

	templatesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "templates")
	assert.Empty(t, templatesResp.Data.Array)

	resourcesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "resources")
	assert.Empty(t, resourcesResp.Data.Array)
}

// A chart whose render fails (here a `required` value that is not set) must
// not answer its rendered fields with an empty list: a policy over the
// resources would then pass with nothing checked. Every rendered field
// returns the render error, while the chart's static fields still work.
func TestHelmRenderFailureIsAnError(t *testing.T) {
	srv, resp := newTestService("../testdata/required-values")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	chartID := string(chartsResp.Data.Array[0].Value)

	for _, field := range []string{"resources", "images", "hooks", "notes"} {
		res, err := srv.GetData(&plugin.DataReq{
			Connection: resp.Id,
			Resource:   "helm.chart",
			ResourceId: chartID,
			Field:      field,
		})
		require.NoError(t, err)
		assert.Contains(t, res.Error, "clusterName is required", field)
	}

	// The values were coalesced before the render failed, so they are known.
	valuesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "renderedValues")
	assert.Contains(t, string(valuesResp.Data.Value), "clusterName")

	// The raw templates stay readable.
	templatesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "templates")
	require.GreaterOrEqual(t, len(templatesResp.Data.Array), 1)

	nameResp := getData(t, srv, resp.Id, "helm.chart", chartID, "name")
	assert.Equal(t, "required-values", string(nameResp.Data.Value))
}

func TestHelmNoValues(t *testing.T) {
	srv, resp := newTestService("../testdata/no-values")

	helmResp := getData(t, srv, resp.Id, "helm", "", "")
	helmID := string(helmResp.Data.Value)
	chartsResp := getData(t, srv, resp.Id, "helm", helmID, "charts")
	chartID := string(chartsResp.Data.Array[0].Value)

	valResp := getData(t, srv, resp.Id, "helm.chart", chartID, "values")
	// Empty values should still be a valid (possibly nil/empty) dict
	assert.NotNil(t, valResp.Data)

	// Templates should still render (with no values substituted)
	templatesResp := getData(t, srv, resp.Id, "helm.chart", chartID, "templates")
	require.GreaterOrEqual(t, len(templatesResp.Data.Array), 1)
}

// Synthetic: remote chart references; no target showed this. A fetched chart
// is identified by where it came from, independent of the directory the scan
// runs in, and the same chart name in two repositories is two assets.
func TestDetect_RemoteChartIdentity(t *testing.T) {
	conn, err := connection.NewHelmConnection(0, &inventory.Asset{Connections: []*inventory.Config{{
		Options: map[string]string{"path": copyOutOfCheckout(t, "../testdata/mychart")},
	}}}, &inventory.Config{})
	require.NoError(t, err)

	detectID := func(t *testing.T, opts map[string]string) string {
		t.Helper()
		asset := &inventory.Asset{Connections: []*inventory.Config{{Type: DefaultConnectionType, Options: opts}}}
		require.NoError(t, Init().detect(asset, conn))
		assert.Equal(t, asset.Id, asset.PlatformIds[0])
		return asset.Id
	}

	cases := map[string]map[string]string{
		"oci":    {"path": "oci://ghcr.io/acme/charts/redis"},
		"url":    {"path": "https://charts.example.com/redis-1.0.0.tgz"},
		"repo a": {"path": "redis", "repo": "https://a.example.com/charts"},
		"repo b": {"path": "redis", "repo": "https://b.example.com/charts"},
	}
	first := map[string]string{}
	t.Chdir(t.TempDir())
	for name, opts := range cases {
		first[name] = detectID(t, opts)
	}
	t.Chdir(t.TempDir())
	seen := map[string]string{}
	for name, opts := range cases {
		id := detectID(t, opts)
		assert.Equal(t, first[name], id, "%s: the id must not depend on the working directory", name)
		if other, dup := seen[id]; dup {
			t.Errorf("%s and %s share the id %s", name, other, id)
		}
		seen[id] = name
	}

	// Credentials and a version don't change the identity.
	assert.Equal(t, first["repo a"], detectID(t, map[string]string{"path": "redis", "repo": "https://user:pw@a.example.com/charts/", "version": "1.2.3"}))
}

// Synthetic: a local path keeps the id it always had, the hash of its
// absolute path; no target showed this.
func TestDetect_LocalChartIdentityUnchanged(t *testing.T) {
	dir := copyOutOfCheckout(t, "../testdata/mychart")
	t.Chdir(filepath.Dir(dir))
	_, resp := newTestService(filepath.Base(dir))
	abs, err := filepath.Abs(filepath.Base(dir))
	require.NoError(t, err)
	sum := sha256.Sum256([]byte(abs))
	assert.Equal(t, "//platformid.api.mondoo.app/runtime/helm/hash/"+hex.EncodeToString(sum[:]), resp.Asset.Id)
}
