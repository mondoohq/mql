// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shared

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	"gopkg.in/yaml.v3"
	v1 "k8s.io/api/core/v1"
	apiextensionsv1 "k8s.io/apiextensions-apiserver/pkg/apis/apiextensions/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8sRuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	k8syaml "k8s.io/apimachinery/pkg/runtime/serializer/yaml"
)

// DefaultNamespace is the namespace Kubernetes places a namespaced object in
// when the object names none and the client supplies none.
// See https://kubernetes.io/docs/concepts/overview/working-with-objects/namespaces/
const DefaultNamespace = "default"

type ManifestParser struct {
	Objects   []runtime.Object
	namespace string
	// nsFilter holds the --namespaces and --namespaces-exclude patterns. A
	// filter naming one namespace is also set as namespace.
	nsFilter           NamespaceFilter
	selectedResourceID string
	// namespaced records, for every kind known to the parser, whether objects
	// of that kind live in a namespace. It is filled by SetDefaultNamespaces.
	namespaced map[schema.GroupKind]bool
	// origins records where each object was declared. It is filled by
	// NewManifestFilesParser, so an admission review has none.
	origins map[any]objectOrigin
}

func NewManifestParser(manifest []byte, namespace, selectedResourceID string) (ManifestParser, error) {
	objs, err := resources.ResourcesFromManifest(bytes.NewReader(manifest))
	if err != nil {
		return ManifestParser{}, errors.Wrap(err, "could not query resource objects")
	}
	if objs, err = addMissingCRDs(objs); err != nil {
		return ManifestParser{}, errors.Wrap(err, "could not query resource objects")
	}
	log.Debug().Msgf("found %d resource objects", len(objs))
	return ManifestParser{
		Objects:            objs,
		namespace:          namespace,
		selectedResourceID: selectedResourceID,
	}, nil
}

// NewManifestFilesParser parses manifest files, places every namespaced object
// that names no namespace in the one Kubernetes creates it in (see
// SetDefaultNamespaces), and records which file declares each object.
func NewManifestFilesParser(files []ManifestFile) (ManifestParser, error) {
	objs := []runtime.Object{}
	declaredIn := map[any]ManifestFile{}
	for _, f := range files {
		fileObjs, err := resources.ResourcesFromManifest(bytes.NewReader(f.Content))
		if err != nil {
			return ManifestParser{}, errors.Wrap(err, "could not query resource objects")
		}
		for _, o := range fileObjs {
			declaredIn[o] = f
		}
		objs = append(objs, fileObjs...)
	}
	objs, err := addMissingCRDs(objs)
	if err != nil {
		return ManifestParser{}, errors.Wrap(err, "could not query resource objects")
	}
	log.Debug().Msgf("found %d resource objects", len(objs))

	t := ManifestParser{Objects: objs}
	if err := t.SetDefaultNamespaces(); err != nil {
		return ManifestParser{}, err
	}
	t.origins = objectOrigins(objs, declaredIn, len(files) > 1)
	return t, nil
}

// objectOrigin is where a manifest declares an object.
type objectOrigin struct {
	path string
	// occurrence counts, from 1, the documents of the file with the object's
	// kind, namespace and name.
	occurrence int
	// idSuffix tells the object apart from others with its API group, kind,
	// namespace and name. Empty for an object that has none.
	idSuffix string
}

// objectOrigins returns the origin of every object that was read from a file.
// Manifests of one folder may declare an object more than once, for example
// once per environment. Those objects are suffixed with their file, and with a
// number from the second one in the same file on, so that they stay apart. An
// object declared once has no suffix.
func objectOrigins(objs []runtime.Object, declaredIn map[any]ManifestFile, severalFiles bool) map[any]objectOrigin {
	type identity struct{ group, id string }
	identityOf := func(o runtime.Object) (identity, bool) {
		m, err := meta.Accessor(o)
		if err != nil || m.GetName() == "" {
			return identity{}, false
		}
		gvk := o.GetObjectKind().GroupVersionKind()
		return identity{gvk.Group, ObjectID(gvk.Kind, m.GetNamespace(), m.GetName())}, true
	}

	declared := map[identity]int{}
	for _, o := range objs {
		if id, ok := identityOf(o); ok {
			declared[id]++
		}
	}

	origins := map[any]objectOrigin{}
	occurrences := map[string]int{}
	for _, o := range objs {
		file, ok := declaredIn[o]
		if !ok {
			continue
		}
		id, ok := identityOf(o)
		if !ok {
			continue
		}
		key := file.Path + "\x00" + id.id
		occurrences[key]++
		origin := objectOrigin{path: file.Path, occurrence: occurrences[key]}
		if declared[id] > 1 {
			if severalFiles {
				origin.idSuffix = "@" + file.RelPath
			}
			if origin.occurrence > 1 {
				origin.idSuffix += fmt.Sprintf("#%d", origin.occurrence)
			}
		}
		origins[o] = origin
	}
	return origins
}

// ObjectIDSuffix returns what to append to the id of an object that shares its
// kind, namespace and name with another object of the manifest, and "" for any
// other object. obj is an object returned by Resources.
func (t *ManifestParser) ObjectIDSuffix(obj any) string {
	return t.origins[obj].idSuffix
}

// ObjectPositionKey returns the file that declares an object returned by
// Resources, and the key of the object's position in that file. It reports
// false for an object that no file declares, such as a CustomResourceDefinition
// added for a kind the manifest does not define.
func (t *ManifestParser) ObjectPositionKey(obj any, objectID string) (string, PositionKey, bool) {
	origin, ok := t.origins[obj]
	return origin.path, PositionKey{ObjectID: objectID, Occurrence: origin.occurrence}, ok
}

// WithNamespace returns a copy of the parser scoped to namespace. The copy
// shares the parsed objects and the namespace-scope map with t, so neither may
// write to them: call SetDefaultNamespaces, which writes both, before taking
// any copy.
func (t *ManifestParser) WithNamespace(namespace string) ManifestParser {
	p := *t
	p.namespace = namespace
	return p
}

// WithNamespaceFilter returns a copy of the parser that only returns
// namespaced objects in namespaces the filter matches, as the API connection
// does. Like WithNamespace, the copy shares the parsed objects with t.
func (t *ManifestParser) WithNamespaceFilter(filter NamespaceFilter) ManifestParser {
	p := *t
	p.nsFilter = filter
	p.namespace = ""
	if ns, ok := filter.SingleNamespace(); ok {
		p.namespace = ns
	}
	return p
}

// SetDefaultNamespaces gives every namespaced object without a
// metadata.namespace the namespace Kubernetes would create it in: "default".
// An object in a manifest that names no namespace is applied to the default
// namespace, so it is discovered, identified and queried there. Cluster-scoped
// objects (Nodes, ClusterRoles, Namespaces, ...) keep their empty namespace,
// as do objects of a kind whose scope is not known.
//
// This is for manifests only. An object in an admission request takes its
// namespace from the request, not from this default.
func (t *ManifestParser) SetDefaultNamespaces() error {
	resTypes, err := t.resourceIndex()
	if err != nil {
		return err
	}

	t.namespaced = map[schema.GroupKind]bool{}
	for _, r := range resTypes.Resources() {
		gk := schema.GroupKind{Group: r.GroupVersion.Group, Kind: r.Resource.Kind}
		t.namespaced[gk] = t.namespaced[gk] || r.Resource.Namespaced
	}
	// A CustomResourceDefinition in the manifest declares the scope of its kind.
	for _, o := range t.Objects {
		if gk, scope, ok := crdScope(o); ok {
			t.namespaced[gk] = scope == string(apiextensionsv1.NamespaceScoped)
		}
	}

	for _, o := range t.Objects {
		gvk := o.GetObjectKind().GroupVersionKind()
		gk := gvk.GroupKind()
		if _, known := t.namespaced[gk]; !known {
			// A kind served under an API group this index does not list (for
			// example extensions/v1beta1 Deployments) is queried by its kind
			// alone, so it takes the scope of the resource that kind resolves to.
			if r, err := resTypes.Lookup(gvk.Kind); err == nil {
				t.namespaced[gk] = r.Resource.Namespaced
			}
		}
		if !t.namespaced[gk] {
			continue
		}
		objMeta, err := meta.Accessor(o)
		if err != nil {
			continue
		}
		if objMeta.GetNamespace() == "" {
			objMeta.SetNamespace(DefaultNamespace)
		}
	}
	return nil
}

// crdScope returns the kind a CustomResourceDefinition defines and the scope
// it declares for it.
func crdScope(o runtime.Object) (schema.GroupKind, string, bool) {
	switch crd := o.(type) {
	case *apiextensionsv1.CustomResourceDefinition:
		if crd.Spec.Names.Kind == "" {
			return schema.GroupKind{}, "", false
		}
		return schema.GroupKind{Group: crd.Spec.Group, Kind: crd.Spec.Names.Kind}, string(crd.Spec.Scope), true
	case *unstructured.Unstructured:
		if crd.GroupVersionKind().GroupKind() != apiextensionsv1.Kind("CustomResourceDefinition") {
			return schema.GroupKind{}, "", false
		}
		group, _, _ := unstructured.NestedString(crd.Object, "spec", "group")
		kind, _, _ := unstructured.NestedString(crd.Object, "spec", "names", "kind")
		scope, _, _ := unstructured.NestedString(crd.Object, "spec", "scope")
		if kind == "" {
			return schema.GroupKind{}, "", false
		}
		return schema.GroupKind{Group: group, Kind: kind}, scope, true
	}
	return schema.GroupKind{}, "", false
}

// EffectiveNamespace returns the namespace an object of the given apiVersion
// and kind, written with the given metadata.namespace, ends up in: its own if
// it names one, "default" for a namespaced kind once SetDefaultNamespaces has
// run, and "" otherwise.
func (t *ManifestParser) EffectiveNamespace(apiVersion, kind, namespace string) string {
	if namespace != "" || t.namespaced == nil {
		return namespace
	}
	gv, err := schema.ParseGroupVersion(apiVersion)
	if err != nil {
		return namespace
	}
	if t.namespaced[schema.GroupKind{Group: gv.Group, Kind: kind}] {
		return DefaultNamespace
	}
	return namespace
}

func (t *ManifestParser) SupportedResourceTypes() (*resources.ApiResourceIndex, error) {
	return resources.NewApiResourceIndex(), nil
}

func (t *ManifestParser) Namespace(name string) (*v1.Namespace, error) {
	nss, err := t.Namespaces()
	if err != nil {
		return nil, err
	}

	for i := range nss {
		if nss[i].Name == name {
			return &nss[i], nil
		}
	}
	return nil, fmt.Errorf("namespace %s not found", name)
}

// Namespaces iterates over all file-based manifests and extracts all namespaces.
//
// Standalone Namespace objects present in the manifest are returned with their
// full metadata (labels, annotations, UID, etc.) so that namespace-level audits
// — for example Pod Security admission labels — work against manifest scans.
// Namespaces that are only referenced by another object's metadata.namespace
// (and have no Namespace object of their own) are synthesized as minimal
// Namespace objects carrying just the name.
func (t *ManifestParser) Namespaces() ([]v1.Namespace, error) {
	namespaces := map[string]v1.Namespace{}

	// First pass: collect standalone Namespace objects, which carry full metadata.
	for i := range t.Objects {
		ns, ok := t.Objects[i].(*v1.Namespace)
		if !ok {
			continue
		}
		// The universal deserializer strips TypeMeta, so set the Kind explicitly.
		// Set it on the copy: the objects are shared between connections.
		nsCopy := *ns
		nsCopy.Kind = "Namespace"
		namespaces[ns.Name] = nsCopy
	}

	// Second pass: add namespaces that are only referenced by other objects'
	// metadata and don't have a Namespace object of their own.
	for i := range t.Objects {
		o, err := meta.Accessor(t.Objects[i])
		if err != nil {
			// There are types of resources that do not have meta data. Instead of
			// erroring skip them.
			continue
		}
		ns := o.GetNamespace()
		if ns == "" {
			continue
		}
		if _, ok := namespaces[ns]; ok {
			continue
		}
		namespaces[ns] = v1.Namespace{
			Kind: "Namespace",
			Name: ns,
		}
	}

	nss := make([]v1.Namespace, 0, len(namespaces))
	for _, ns := range namespaces {
		nss = append(nss, ns)
	}

	return nss, nil
}

// NamespaceInferred reports whether Namespaces returns the namespace only
// because an object is placed in it, not because the manifest declares it.
func (t *ManifestParser) NamespaceInferred(name string) bool {
	for _, o := range t.Objects {
		if ns, ok := o.(*v1.Namespace); ok && ns.Name == name {
			return false
		}
	}
	return true
}

func (t *ManifestParser) resourceIndex() (*resources.ApiResourceIndex, error) {
	// find root nodes
	resList, err := resources.CachedServerResources()
	if err != nil {
		return nil, err
	}

	resTypes, err := resources.ResourceIndex(resList)
	if err != nil {
		return nil, err
	}

	// We have a static list of API resources for the manifest provider. Here we dynamically add
	// API resources for every Unstructured object we encounter.
	for _, o := range t.Objects {
		if unstr, ok := o.(*unstructured.Unstructured); ok {
			gvk := unstr.GetObjectKind().GroupVersionKind()

			// Only add the API resource if it wasn't added already.
			if _, err := resTypes.Lookup(strings.ToLower(gvk.GroupKind().String())); err != nil {
				apiRes := resources.ApiResource{
					GroupVersion: unstr.GroupVersionKind().GroupVersion(),
					Resource: metav1.APIResource{
						Name:         guessKindPlural(gvk.Kind),
						SingularName: strings.ToLower(gvk.Kind),
						Verbs:        []string{"list"},
						Kind:         gvk.Kind,
						Version:      gvk.Version,
						Group:        gvk.Group,
					},
				}
				resTypes.Add(apiRes)
			}
		}
	}

	return resTypes, nil
}

// guessKindPlural returns the resource name the API server most likely serves
// a kind under, the plural its CRD declares by convention:
// CiliumNetworkPolicy is listed as ciliumnetworkpolicies, Gateway as gateways
// and Ingress as ingresses.
func guessKindPlural(kind string) string {
	name := strings.ToLower(kind)
	switch {
	case name == "":
		return ""
	case strings.HasSuffix(name, "y") && len(name) > 1 && !strings.ContainsRune("aeiou", rune(name[len(name)-2])):
		return strings.TrimSuffix(name, "y") + "ies"
	case strings.HasSuffix(name, "s"), strings.HasSuffix(name, "x"), strings.HasSuffix(name, "z"),
		strings.HasSuffix(name, "ch"), strings.HasSuffix(name, "sh"):
		return name + "es"
	default:
		return name + "s"
	}
}

// Resources retrieves the cluster resources. If the connection has a global namespace set, then that's used
func (t *ManifestParser) Resources(kind string, name string, namespace string) (*ResourceResult, error) {
	// The connection namespace has precedence
	if t.namespace != "" {
		namespace = t.namespace
	}

	return t.resources(kind, name, namespace)
}

// NamespaceScoped reports whether Resources leaves out some namespaces.
func (t *ManifestParser) NamespaceScoped() bool {
	return t.namespace != "" || !t.nsFilter.IsEmpty()
}

// AllNamespacesResources returns the manifest's objects of the kind in every
// namespace, ignoring the namespace scope.
func (t *ManifestParser) AllNamespacesResources(kind string) (*ResourceResult, error) {
	resTypes, err := t.resourceIndex()
	if err != nil {
		return nil, err
	}
	resType, err := resTypes.Lookup(kind)
	if err != nil {
		return nil, err
	}
	res, err := resources.FilterResource(resType, t.Objects, "", "")
	return &ResourceResult{
		Kind:         kind,
		ResourceType: resType,
		Resources:    res,
		AllNs:        true,
	}, err
}

// resources retrieves the cluster resources
func (t *ManifestParser) resources(kind string, name string, namespace string) (*ResourceResult, error) {
	var ns string
	if namespace == "" {
		ns = t.namespace
	} else {
		ns = namespace
	}
	allNs := false
	if ns == "" {
		allNs = true
	}

	resTypes, err := t.resourceIndex()
	if err != nil {
		return nil, err
	}

	resType, err := resTypes.Lookup(kind)
	if err != nil {
		return nil, err
	}

	res, err := resources.FilterResource(resType, t.Objects, name, namespace)
	if err == nil && resType.Resource.Namespaced && t.namespace == "" && !t.nsFilter.IsEmpty() {
		res = t.filterNamespaces(res)
	}

	return &ResourceResult{
		Name:         name,
		Kind:         kind,
		ResourceType: resType,
		Resources:    res,
		Namespace:    ns,
		AllNs:        allNs,
	}, err
}

// filterNamespaces keeps the objects whose namespace the namespace filter
// matches. Objects without readable metadata are dropped with a warning, as
// in the API connection.
func (t *ManifestParser) filterNamespaces(objs []runtime.Object) []runtime.Object {
	filtered := make([]runtime.Object, 0, len(objs))
	for i := range objs {
		obj, err := meta.Accessor(objs[i])
		if err != nil {
			log.Warn().Err(err).Msg("skipping object: cannot read metadata to match the namespace filter")
			continue
		}
		if t.nsFilter.Matches(obj.GetNamespace()) {
			filtered = append(filtered, objs[i])
		}
	}
	return filtered
}

// addMissingCRDs appends a CustomResourceDefinition for every kind in res that
// is not a known type.
func addMissingCRDs(res []k8sRuntime.Object) ([]k8sRuntime.Object, error) {
	resList, err := resources.CachedServerResources()
	if err != nil {
		return nil, err
	}

	resTypes, err := resources.ResourceIndex(resList)
	if err != nil {
		return nil, err
	}

	// Every unstructured object here is an object that we couldn't match to an actual type.
	// Such objects we treat as custom resources and should end up in the k8s.customresources list.
	// To do that we need to have a CRD for every kind that couldn't be matched to a type. Here we create
	// the related CRD for every type that needs it.
	addedCrds := make(map[string]struct{})
	for _, o := range res {
		if unstr, ok := o.(*unstructured.Unstructured); ok {
			gvk := unstr.GetObjectKind().GroupVersionKind()
			if _, err := resTypes.Lookup(gvk.Kind); err != nil {
				// Only add the CRD once.
				crdName := strings.ToLower(fmt.Sprintf("%s.%s", gvk.Kind, gvk.Group))
				if _, ok := addedCrds[crdName]; ok {
					continue
				}

				addedCrds[crdName] = struct{}{}
				res = append(
					res,
					&apiextensionsv1.CustomResourceDefinition{Kind: "CustomResourceDefinition", Name: crdName})
			}
		}
	}

	return res, nil
}

func ProjectNameFromPath(file string) string {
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
			name = ProjectNameFromPath(abspath)
		}
	}

	return name
}

// ManifestFile is one manifest file read from disk.
type ManifestFile struct {
	Path string
	// RelPath is Path relative to the directory that was read.
	RelPath string
	Content []byte
}

// LoadManifestFile reads a manifest file, or every Kubernetes manifest in a
// directory, and returns them as one multi-document stream.
func LoadManifestFile(manifestFile string) ([]byte, error) {
	files, err := LoadManifestFiles(manifestFile)
	if err != nil {
		return nil, err
	}
	return MergeManifests(files), nil
}

// MergeManifests joins manifest files into one multi-document stream, the way
// `kubectl apply` reads several files.
func MergeManifests(files []ManifestFile) []byte {
	var buf bytes.Buffer
	for _, f := range files {
		buf.Write(f.Content)
		buf.WriteString("\n---\n")
	}
	return buf.Bytes()
}

// RepositoryPath returns path as a user sees it in the repository cloned at
// root: relative to root, with forward slashes. root itself and a path that is
// not under root are returned as given.
func RepositoryPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return path
	}
	return filepath.ToSlash(rel)
}

// skippedManifestDirs are directory names LoadManifestFiles does not descend
// into below the directory it was given. They hold version control data,
// downloaded modules and dependencies, whose manifests belong to someone
// else's project. The iac meta-target skips the same names by default
// (providers/iac/connection.DefaultIgnore); dist and target are left out here,
// because rendered manifests are commonly written to them.
var skippedManifestDirs = map[string]bool{
	".aws-sam":          true,
	".git":              true,
	".terraform":        true,
	".terragrunt-cache": true,
	".venv":             true,
	"node_modules":      true,
	"vendor":            true,
}

// LoadManifestFiles reads a manifest file, or every Kubernetes manifest in a
// directory, keeping each file separate so a position within it can be
// reported against the file it was read from.
func LoadManifestFiles(manifestFile string) ([]ManifestFile, error) {
	log.Debug().Str("filename", manifestFile).Msg("loading manifest file")

	// return all resources from manifest
	filenames := []string{}
	kustomizations := []string{}

	fi, err := os.Stat(manifestFile)
	if err != nil {
		return nil, err
	}

	if fi.IsDir() {
		yamlDecoder := k8syaml.NewDecodingSerializer(unstructured.UnstructuredJSONScheme)
		walkErr := filepath.WalkDir(manifestFile, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				// The directory asked for must be readable. Below it, one
				// directory the scanning user cannot read, such as a root-owned
				// bind mount, must not hide every manifest next to it.
				if path == manifestFile {
					return err
				}
				log.Warn().Err(err).Str("path", path).Msg("skipping unreadable path while loading manifests")
				if d != nil && d.IsDir() {
					return fs.SkipDir
				}
				return nil
			}

			if d.IsDir() {
				if path != manifestFile && skippedManifestDirs[d.Name()] {
					log.Debug().Str("path", path).Msg("ignore directory, it holds no manifests of this tree")
					return fs.SkipDir
				}
				return nil
			}

			// A kustomization declares a kind, so it decodes as an
			// unstructured object and would make every Kustomize directory
			// look like a folder of manifests -- yielding a second asset
			// beside the kustomize one. It is build instructions, not a
			// manifest to apply, which is also why the forge classifiers
			// match it ahead of their YAML arm. See withoutKustomizePatches
			// for the patches it names.
			switch d.Name() {
			case "kustomization.yaml", "kustomization.yml", "Kustomization":
				log.Debug().Str("file", path).Msg("ignore file, a kustomization is not a manifest")
				kustomizations = append(kustomizations, path)
				return nil
			}

			// only load yaml files for now
			ext := filepath.Ext(path)
			if ext != ".yaml" && ext != ".yml" {
				log.Debug().Str("file", path).Msg("ignore file, no .yaml or .yml ending")
				return nil
			}
			// check whether this is valid k8s yaml
			content, err := os.ReadFile(path)
			if err != nil {
				log.Debug().Str("file", path).Err(err).Msg("ignore file, could not read file")
				return nil
			}
			// At this point, we do not care about specific schemes, just whether the file is a valid k8s yaml
			_, _, err = yamlDecoder.Decode(content, nil, nil)
			if err != nil {
				// the err contains the file content, which is not useful in the output
				errorString := ""
				if len(err.Error()) > 40 {
					errorString = err.Error()[:40] + "..."
				} else {
					errorString = err.Error()
				}
				log.Debug().Str("file", path).Str("error", errorString).Msg("ignore file, no valid kubernetes yaml")
				return nil
			}
			log.Debug().Str("file", path).Msg("add file to manifest loading")
			filenames = append(filenames, path)

			return nil
		})
		if walkErr != nil {
			return nil, walkErr
		}
	} else {
		filenames = append(filenames, manifestFile)
	}

	files := make([]ManifestFile, 0, len(filenames))
	for _, filename := range filenames {
		content, err := os.ReadFile(filename)
		if err != nil {
			return nil, err
		}
		files = append(files, ManifestFile{
			Path:    filename,
			RelPath: RepositoryPath(manifestFile, filename),
			Content: content,
		})
	}
	return withoutKustomizePatches(files, kustomizations), nil
}

// withoutKustomizePatches leaves out the files that only patch objects other
// files declare. Reading such a fragment would report a second, incomplete
// object. A file is left out only when all of this holds, so that listing a
// manifest as a patch does not hide it:
//   - a kustomization lists it as a patch, and it lies in the directory of that
//     kustomization or below, where kustomize allows it
//   - no kustomization lists it, or a directory above it, as a resource
//   - every object in it is also declared by a file that is not such a patch
func withoutKustomizePatches(files []ManifestFile, kustomizations []string) []ManifestFile {
	patches := map[string]bool{}
	resourcePaths := map[string]bool{}
	for _, name := range kustomizations {
		content, err := os.ReadFile(name)
		var k kustomization
		if err == nil {
			err = yaml.Unmarshal(content, &k)
		}
		if err != nil {
			// It may list any of the patches as a resource.
			log.Warn().Err(err).Str("file", name).Msg("could not read kustomization, every patch file of this scan is read as a manifest")
			return files
		}
		dir := filepath.Dir(name)
		root := resolvedPath(dir)
		for _, resource := range slices.Concat(k.Resources, k.Bases) {
			resourcePaths[resolvedPath(filepath.Join(dir, resource))] = true
		}
		for _, patch := range k.patchFiles() {
			if path := resolvedPath(filepath.Join(dir, patch)); isBelow(root, path) {
				patches[path] = true
			}
		}
	}
	if len(patches) == 0 {
		return files
	}

	isPatch := make([]bool, len(files))
	declared := map[manifestObject]bool{}
	for i, f := range files {
		path := resolvedPath(f.Path)
		if patches[path] && !coveredBy(resourcePaths, path) {
			isPatch[i] = true
			continue
		}
		// A file that does not parse fails the scan later, with its error.
		objs, _ := manifestObjects(f.Content)
		for _, o := range objs {
			declared[o] = true
			// A patch may leave out the namespace.
			o.namespace = ""
			declared[o] = true
		}
	}

	kept := make([]ManifestFile, 0, len(files))
	skipped := []string{}
	for i, f := range files {
		if isPatch[i] && declaresOnly(f.Content, declared) {
			skipped = append(skipped, f.RelPath)
			continue
		}
		kept = append(kept, f)
	}
	if len(skipped) > 0 {
		log.Warn().Strs("files", skipped).Msg("not scanning files that a kustomization applies as patches, their objects are declared in other files")
	}
	return kept
}

// manifestObject identifies an object declared in a manifest.
type manifestObject struct{ group, kind, namespace, name string }

// manifestObjects returns the identity of every object in a manifest. It
// reports false when an object cannot be read or has no name.
func manifestObjects(content []byte) ([]manifestObject, bool) {
	objs, err := resources.ResourcesFromManifest(bytes.NewReader(content))
	complete := err == nil
	out := make([]manifestObject, 0, len(objs))
	for _, o := range objs {
		m, err := meta.Accessor(o)
		if err != nil || m.GetName() == "" {
			complete = false
			continue
		}
		gvk := o.GetObjectKind().GroupVersionKind()
		out = append(out, manifestObject{gvk.Group, gvk.Kind, m.GetNamespace(), m.GetName()})
	}
	return out, complete
}

// declaresOnly reports whether every object of a manifest is in declared.
func declaresOnly(content []byte, declared map[manifestObject]bool) bool {
	objs, complete := manifestObjects(content)
	if !complete {
		return false
	}
	for _, o := range objs {
		if !declared[o] {
			return false
		}
	}
	return true
}

// resolvedPath returns path as an absolute path without symbolic links, as far
// as it can be resolved.
func resolvedPath(path string) string {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// isBelow reports whether path lies in dir or in a directory below it.
func isBelow(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// coveredBy reports whether paths holds path or a directory above it.
func coveredBy(paths map[string]bool, path string) bool {
	for !paths[path] {
		parent := filepath.Dir(path)
		if parent == path {
			return false
		}
		path = parent
	}
	return true
}

// kustomization is the part of a kustomization file that names other files.
type kustomization struct {
	Resources []string `yaml:"resources"`
	// Bases is the deprecated form of directories under resources.
	Bases                 []string    `yaml:"bases"`
	Patches               []yaml.Node `yaml:"patches"`
	PatchesJSON6902       []yaml.Node `yaml:"patchesJson6902"`
	PatchesStrategicMerge []yaml.Node `yaml:"patchesStrategicMerge"`
}

// patchFiles returns the files the kustomization applies as patches, relative
// to its directory. An inline patch names no file.
func (k *kustomization) patchFiles() []string {
	var files []string
	for _, patch := range slices.Concat(k.Patches, k.PatchesJSON6902, k.PatchesStrategicMerge) {
		// patchesStrategicMerge lists paths, the other two mappings with one.
		path := patch.Value
		if patch.Kind == yaml.MappingNode {
			path = mappingScalar(&patch, "path")
		}
		if path != "" && !strings.Contains(path, "\n") {
			files = append(files, path)
		}
	}
	return files
}
