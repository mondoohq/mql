// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shared

import (
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
)

type ManifestParserSuite struct {
	suite.Suite
	manifestParser ManifestParser
}

func (s *ManifestParserSuite) SetupSuite() {
	manifest, err := LoadManifestFile("./resources/testdata/mixed.yaml")
	s.Require().NoError(err)
	manP, err := NewManifestParser(manifest, "", "")
	s.Require().NoError(err)

	s.manifestParser = manP
}

func (s *ManifestParserSuite) TestNamespace() {
	ns, err := s.manifestParser.Namespace("default")
	s.Require().NoError(err)
	s.Equal("default", ns.Name)
	s.Equal("Namespace", ns.Kind)
}

func (s *ManifestParserSuite) TestNamespaces() {
	nss, err := s.manifestParser.Namespaces()
	s.Require().NoError(err)
	s.Len(nss, 2)

	nsNames := make([]string, 0, len(nss))
	for _, ns := range nss {
		nsNames = append(nsNames, ns.Name)
		s.Equal("Namespace", ns.Kind)
	}
	s.ElementsMatch([]string{"default", "custom"}, nsNames)
}

func TestManifestParserSuite(t *testing.T) {
	suite.Run(t, new(ManifestParserSuite))
}

func TestNamespaces_StandaloneObjectsCarryMetadata(t *testing.T) {
	manifest, err := LoadManifestFile("./resources/testdata/namespaces.yaml")
	require.NoError(t, err)
	parser, err := NewManifestParser(manifest, "", "")
	require.NoError(t, err)

	nss, err := parser.Namespaces()
	require.NoError(t, err)

	byName := map[string]v1.Namespace{}
	for _, ns := range nss {
		byName[ns.Name] = ns
		// every returned namespace must carry the Namespace kind
		require.Equal(t, "Namespace", ns.Kind, "namespace %q missing kind", ns.Name)
	}

	// standalone Namespace objects and a reference-only namespace are all present
	require.ElementsMatch(t, []string{"secured", "privileged-ns", "referenced-only"}, keysOf(byName))

	// standalone Namespace objects keep their full metadata
	secured := byName["secured"]
	require.Equal(t, "restricted", secured.Labels["pod-security.kubernetes.io/enforce"])
	require.Equal(t, "v1.30", secured.Labels["pod-security.kubernetes.io/enforce-version"])
	require.Equal(t, "baseline", secured.Labels["pod-security.kubernetes.io/warn"])
	require.Equal(t, "platform-team", secured.Annotations["owner"])
	require.Equal(t, "11111111-1111-1111-1111-111111111111", string(secured.UID))

	require.Equal(t, "privileged", byName["privileged-ns"].Labels["pod-security.kubernetes.io/enforce"])

	// reference-only namespaces are synthesized minimally (no labels)
	require.Empty(t, byName["referenced-only"].Labels)
}

func TestNamespace_StandaloneObjectLookup(t *testing.T) {
	manifest, err := LoadManifestFile("./resources/testdata/namespaces.yaml")
	require.NoError(t, err)
	parser, err := NewManifestParser(manifest, "", "")
	require.NoError(t, err)

	ns, err := parser.Namespace("secured")
	require.NoError(t, err)
	require.Equal(t, "secured", ns.Name)
	require.Equal(t, "restricted", ns.Labels["pod-security.kubernetes.io/enforce"])

	_, err = parser.Namespace("does-not-exist")
	require.Error(t, err)
}

func TestManifestParserListsCustomResourceByPlural(t *testing.T) {
	// Synthetic: custom resources with no CRD in the manifest, listed by the
	// plural the API server serves them under.
	manifest := []byte(`apiVersion: cilium.io/v2
kind: CiliumClusterwideNetworkPolicy
metadata:
  name: default-deny
spec:
  endpointSelector: {}
---
apiVersion: networking.istio.io/v1
kind: Gateway
metadata:
  name: edge
  namespace: default
---
apiVersion: example.com/v1
kind: Ingress
metadata:
  name: lb
  namespace: default
`)
	parser, err := NewManifestParser(manifest, "", "")
	require.NoError(t, err)

	for kind, want := range map[string]string{
		"ciliumclusterwidenetworkpolicies.v2.cilium.io": "default-deny",
		"gateways.v1.networking.istio.io":               "edge",
		"ingresses.v1.example.com":                      "lb",
	} {
		result, err := parser.Resources(kind, "", "")
		require.NoError(t, err, kind)
		require.Len(t, result.Resources, 1, kind)
		obj, err := meta.Accessor(result.Resources[0])
		require.NoError(t, err)
		assert.Equal(t, want, obj.GetName(), kind)
	}
}

func TestManifestParserListsGatewayRoutes(t *testing.T) {
	// Synthetic: one route of every Gateway API kind, all at v1, with no other
	// version of the kind in the manifest.
	for kind, plural := range map[string]string{
		"HTTPRoute": "httproutes",
		"GRPCRoute": "grpcroutes",
		"TCPRoute":  "tcproutes",
		"TLSRoute":  "tlsroutes",
		"UDPRoute":  "udproutes",
	} {
		parser, err := NewManifestParser([]byte("apiVersion: gateway.networking.k8s.io/v1\nkind: "+kind+"\nmetadata:\n  name: r\n"), "", "")
		require.NoError(t, err)
		result, err := parser.Resources(plural+".v1.gateway.networking.k8s.io", "", "")
		require.NoError(t, err, kind)
		assert.Len(t, result.Resources, 1, kind)
	}
}

func TestGuessKindPlural(t *testing.T) {
	// Synthetic: kinds whose CRDs declare these plurals.
	for kind, want := range map[string]string{
		"CiliumNetworkPolicy": "ciliumnetworkpolicies",
		"Gateway":             "gateways",
		"Ingress":             "ingresses",
		"Mailbox":             "mailboxes",
		"Pod":                 "pods",
		"":                    "",
	} {
		assert.Equal(t, want, guessKindPlural(kind), kind)
	}
}

func keysOf(m map[string]v1.Namespace) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestRepositoryPath(t *testing.T) {
	root := filepath.Join("tmp", "mql-git-clone123")
	cases := []struct {
		name, path, want string
	}{
		{"a file in the root", filepath.Join(root, "deployment.yaml"), "deployment.yaml"},
		{"a nested file", filepath.Join(root, "scenarios", "hunger-check", "deployment.yaml"), "scenarios/hunger-check/deployment.yaml"},
		{"a dotted name is not the parent", filepath.Join(root, "..config.yaml"), "..config.yaml"},
		{"the root itself", root, root},
		{"the parent of the root", "tmp", "tmp"},
		{"a file outside the root", filepath.Join("tmp", "other", "a.yaml"), filepath.Join("tmp", "other", "a.yaml")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, RepositoryPath(root, tc.path))
		})
	}
}

// Synthetic: four namespaces, a cluster-scoped kind, and a Pod without a
// namespace that Kubernetes would create in "default".
const namespaceFilterManifest = `apiVersion: v1
kind: Pod
metadata: {name: a, namespace: team-a}
---
apiVersion: v1
kind: Pod
metadata: {name: b, namespace: team-b}
---
apiVersion: v1
kind: Pod
metadata: {name: s, namespace: kube-system}
---
apiVersion: v1
kind: Pod
metadata: {name: d}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata: {name: admin}
`

func TestManifestParserNamespaceFilter(t *testing.T) {
	parser, err := NewManifestParser([]byte(namespaceFilterManifest), "", "")
	require.NoError(t, err)
	require.NoError(t, parser.SetDefaultNamespaces())

	names := func(include, exclude, kind string) []string {
		t.Helper()
		filter, err := NewNamespaceFilter(include, exclude)
		require.NoError(t, err)
		p := parser.WithNamespaceFilter(filter)
		res, err := p.Resources(kind, "", "")
		require.NoError(t, err)
		out := []string{}
		for _, o := range res.Resources {
			obj, err := meta.Accessor(o)
			require.NoError(t, err)
			out = append(out, obj.GetName())
		}
		return out
	}

	assert.ElementsMatch(t, []string{"a", "b", "s", "d"}, names("", "", "pods"), "no filter")
	assert.ElementsMatch(t, []string{"a"}, names("team-a", "", "pods"), "one namespace")
	assert.ElementsMatch(t, []string{"a", "b"}, names("team-a,team-b", "", "pods"), "a list of namespaces")
	assert.ElementsMatch(t, []string{"a", "b"}, names("team-*", "", "pods"), "a glob")
	assert.ElementsMatch(t, []string{"a", "b", "d"}, names("", "kube-*", "pods"), "exclude")
	assert.ElementsMatch(t, []string{"d"}, names("default", "", "pods"), "objects without a namespace are in default")
	assert.ElementsMatch(t, []string{"a"}, names("team-a", "team-*", "pods"), "include wins over exclude")
	assert.ElementsMatch(t, []string{"admin"}, names("team-a", "", "clusterroles"), "cluster-scoped kinds are not filtered")
}

// Synthetic: AllNamespacesResources ignores the namespace scope, and
// NamespaceScoped reports whether there is one.
func TestManifestParserAllNamespacesResources(t *testing.T) {
	parser, err := NewManifestParser([]byte(namespaceFilterManifest), "", "")
	require.NoError(t, err)
	require.NoError(t, parser.SetDefaultNamespaces())

	for _, tc := range []struct{ include, exclude string }{{"", ""}, {"team-a", ""}, {"team-*", ""}, {"", "kube-*"}} {
		filter, err := NewNamespaceFilter(tc.include, tc.exclude)
		require.NoError(t, err)
		p := parser.WithNamespaceFilter(filter)
		assert.Equal(t, tc.include != "" || tc.exclude != "", p.NamespaceScoped(), tc)

		res, err := p.AllNamespacesResources("pods")
		require.NoError(t, err)
		assert.True(t, res.AllNs)
		out := []string{}
		for _, o := range res.Resources {
			obj, err := meta.Accessor(o)
			require.NoError(t, err)
			out = append(out, obj.GetName())
		}
		assert.ElementsMatch(t, []string{"a", "b", "s", "d"}, out, tc)
	}
	assert.True(t, ptr(parser.WithNamespace("team-a")).NamespaceScoped())
}

func ptr[T any](v T) *T { return &v }

// Synthetic: a minimal manifest the decoder accepts; no target showed this.
const loadManifestFilesPod = "apiVersion: v1\nkind: Pod\nmetadata: {name: p}\n"

func writeManifestTree(t *testing.T, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o755))
		require.NoError(t, os.WriteFile(p, []byte(loadManifestFilesPod), 0o644))
	}
	return root
}

func manifestPaths(t *testing.T, root string, files []ManifestFile) []string {
	t.Helper()
	out := make([]string, 0, len(files))
	for _, f := range files {
		rel, err := filepath.Rel(root, f.Path)
		require.NoError(t, err)
		out = append(out, filepath.ToSlash(rel))
	}
	return out
}

// Synthetic: dependency and tool caches that hold manifests nobody deploys
// from this tree; no target showed this.
func TestLoadManifestFilesSkipsDependencyDirectories(t *testing.T) {
	root := writeManifestTree(t,
		"app.yaml",
		"deploy/svc.yaml",
		".git/refs/x.yaml",
		".terraform/modules/m/pod.yaml",
		"node_modules/chart/pod.yaml",
		"vendor/k8s.io/api/pod.yaml",
	)

	files, err := LoadManifestFiles(root)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"app.yaml", "deploy/svc.yaml"}, manifestPaths(t, root, files))
}

// Synthetic: a skipped name is only skipped below the path asked for; no
// target showed this.
func TestLoadManifestFilesReadsAnIgnoredNameWhenItIsTheRoot(t *testing.T) {
	root := writeManifestTree(t, "vendor/pod.yaml")

	files, err := LoadManifestFiles(filepath.Join(root, "vendor"))
	require.NoError(t, err)
	assert.Len(t, files, 1)
}

// Synthetic: a subdirectory the scanning user cannot read, such as a
// root-owned bind mount; no target showed this.
func TestLoadManifestFilesSkipsUnreadableSubdirectory(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a mode 000 directory")
	}
	root := writeManifestTree(t, "a-locked/pod.yaml", "z.yaml")
	locked := filepath.Join(root, "a-locked")
	require.NoError(t, os.Chmod(locked, 0))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })

	files, err := LoadManifestFiles(root)
	require.NoError(t, err)
	assert.Equal(t, []string{"z.yaml"}, manifestPaths(t, root, files))
}

func TestNamespaceInferred(t *testing.T) {
	parser, err := NewManifestParser([]byte(`apiVersion: v1
kind: Namespace
metadata:
  name: declared
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: a
  namespace: declared
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: b
  namespace: referenced
`), "", "")
	require.NoError(t, err)

	assert.False(t, parser.NamespaceInferred("declared"))
	assert.True(t, parser.NamespaceInferred("referenced"))
}

// writeFiles writes files, keyed by their path below a new directory, and
// returns that directory.
func writeFiles(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
		require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	}
	return dir
}

const configMapWeb = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: web\n"

func TestObjectIDSuffix(t *testing.T) {
	suffixes := func(t *testing.T, files map[string]string, kind string) []string {
		t.Helper()
		sources, err := LoadManifestFiles(writeFiles(t, files))
		require.NoError(t, err)
		parser, err := NewManifestFilesParser(sources)
		require.NoError(t, err)
		res, err := parser.Resources(kind, "", "")
		require.NoError(t, err)
		out := []string{}
		for _, o := range res.Resources {
			out = append(out, parser.ObjectIDSuffix(o))
		}
		return out
	}

	t.Run("an object declared once keeps its id", func(t *testing.T) {
		assert.Equal(t, []string{"", ""}, suffixes(t, map[string]string{
			"a.yaml": configMapWeb,
			"b.yaml": configMapWeb + "  namespace: other\n",
		}, "configmaps"))
	})
	t.Run("two files", func(t *testing.T) {
		assert.Equal(t, []string{"@dev/web.yaml", "@prod/web.yaml"}, suffixes(t, map[string]string{
			"dev/web.yaml":  configMapWeb,
			"prod/web.yaml": configMapWeb + "  namespace: default\n",
		}, "configmaps"), "an object without a namespace is in default")
	})
	t.Run("one file", func(t *testing.T) {
		assert.Equal(t, []string{"", "#2"}, suffixes(t, map[string]string{
			"web.yaml": configMapWeb + "---\n" + configMapWeb,
		}, "configmaps"))
	})
	t.Run("same kind in another API group", func(t *testing.T) {
		assert.Equal(t, []string{""}, suffixes(t, map[string]string{
			"gateway.yaml": "apiVersion: gateway.networking.k8s.io/v1\nkind: Gateway\nmetadata:\n  name: web\n",
			"istio.yaml":   "apiVersion: networking.istio.io/v1\nkind: Gateway\nmetadata:\n  name: web\n",
		}, "gateways.v1.gateway.networking.k8s.io"))
	})
}

func TestLoadManifestFiles_KustomizePatches(t *testing.T) {
	const (
		base    = "base/web.yaml"
		overlay = "overlays/prod/kustomization.yaml"
		patch   = "overlays/prod/patch.yaml"
		listed  = "resources: [../../base]\npatches: [{path: patch.yaml}]\n"
	)
	secret := strings.ReplaceAll(configMapWeb, "ConfigMap", "Secret")
	// A ConfigMap declared in base, and an overlay that patches it.
	tree := func(files map[string]string) map[string]string {
		out := map[string]string{
			"base/kustomization.yaml": "resources: [web.yaml]\n",
			base:                      configMapWeb,
			overlay:                   listed,
			patch:                     configMapWeb,
		}
		maps.Copy(out, files)
		return out
	}

	cases := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{"patch", tree(nil), []string{base}},
		{"every way to list a patch", tree(map[string]string{
			overlay: `patches:
  - path: patch.yaml
    target: {kind: ConfigMap}
  - patch: |-
      - op: remove
        path: /data
patchesJson6902:
  - path: json6902.yaml
    target: {version: v1, kind: ConfigMap, name: web}
patchesStrategicMerge:
  - merge.yaml
  - |-
    apiVersion: v1
    kind: ConfigMap
    metadata:
      name: web
`,
			"overlays/prod/json6902.yaml": configMapWeb,
			"overlays/prod/merge.yaml":    configMapWeb,
			"overlays/prod/unlisted.yaml": configMapWeb,
			// No .yaml ending, but kustomize reads it.
			"other/Kustomization": "patchesStrategicMerge: [patch.yaml]\n",
			"other/patch.yaml":    configMapWeb,
		}), []string{base, "overlays/prod/unlisted.yaml"}},
		{"namespace left out of the patch", tree(map[string]string{
			base: configMapWeb + "  namespace: shop\n",
		}), []string{base}},
		{"resource of the same kustomization", tree(map[string]string{
			overlay: "resources: [../../base, ./patch.yaml]\npatches: [{path: patch.yaml}]\n",
		}), []string{base, patch}},
		{"resource of another kustomization", tree(map[string]string{
			"apps/kustomization.yaml": "resources: [../overlays/prod/patch.yaml]\n",
		}), []string{base, patch}},
		{"in a directory that is a resource", tree(map[string]string{
			"apps/kustomization.yaml": "resources: [../overlays/prod]\n",
		}), []string{base, patch}},
		{"in a directory that is a base", tree(map[string]string{
			"apps/kustomization.yaml": "bases: [../overlays]\n",
		}), []string{base, patch}},
		{"another kustomization cannot be parsed", tree(map[string]string{
			"apps/kustomization.yaml": "resources: {}\n",
		}), []string{base, patch}},
		{"outside the directory of the kustomization", tree(map[string]string{
			overlay:                      "patches: [{path: ../shared/patch.yaml}]\n",
			patch:                        "",
			"overlays/shared/patch.yaml": configMapWeb,
		}), []string{base, "overlays/shared/patch.yaml"}},
		{"object that no other file declares", tree(map[string]string{
			patch: configMapWeb + "---\n" + secret,
		}), []string{base, patch}},
		{"object of another namespace", tree(map[string]string{
			patch: configMapWeb + "  namespace: shop\n",
		}), []string{base, patch}},
		{"object that only other patches declare", map[string]string{
			overlay:                    "patches: [{path: patch.yaml}, {path: other.yaml}]\n",
			"overlays/prod/other.yaml": configMapWeb,
			patch:                      configMapWeb,
		}, []string{"overlays/prod/other.yaml", patch}},
		{"only an overlay", map[string]string{overlay: listed, patch: configMapWeb}, []string{patch}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files, err := LoadManifestFiles(writeFiles(t, c.files))
			require.NoError(t, err)
			got := []string{}
			for _, f := range files {
				got = append(got, f.RelPath)
			}
			assert.Equal(t, c.want, got)
		})
	}

	t.Run("resource listed through a symbolic link", func(t *testing.T) {
		dir := writeFiles(t, tree(map[string]string{
			"apps/kustomization.yaml": "resources: [link/patch.yaml]\n",
		}))
		require.NoError(t, os.Symlink(filepath.Join(dir, "overlays", "prod"), filepath.Join(dir, "apps", "link")))
		files, err := LoadManifestFiles(dir)
		require.NoError(t, err)
		assert.Len(t, files, 2)
	})
	t.Run("a patch the user names", func(t *testing.T) {
		files, err := LoadManifestFiles(filepath.Join(writeFiles(t, tree(nil)), filepath.FromSlash(patch)))
		require.NoError(t, err)
		assert.Len(t, files, 1)
	})
}
