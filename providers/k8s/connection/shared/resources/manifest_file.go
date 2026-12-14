// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"embed"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	autoscalingv2 "k8s.io/api/autoscaling/v2"
	batchv1 "k8s.io/api/batch/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	coordinationv1 "k8s.io/api/coordination/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	v1beta1 "k8s.io/api/extensions/v1beta1"
	networkingv1 "k8s.io/api/networking/v1"
	nodev1 "k8s.io/api/node/v1"
	policyv1 "k8s.io/api/policy/v1"
	policyv1beta1 "k8s.io/api/policy/v1beta1"
	rbacv1 "k8s.io/api/rbac/v1"
	schedulingv1 "k8s.io/api/scheduling/v1"
	storagev1 "k8s.io/api/storage/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	k8sRuntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/serializer"
	"k8s.io/apimachinery/pkg/runtime/serializer/yaml"
	yamlutil "k8s.io/apimachinery/pkg/util/yaml"
	"k8s.io/client-go/kubernetes/scheme"
	apiregistrationv1 "k8s.io/kube-aggregator/pkg/apis/apiregistration/v1"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
	gatewayv1beta1 "sigs.k8s.io/gateway-api/apis/v1beta1"
)

var (
	yamlsplit  = regexp.MustCompile(`(?m)^---\n`)
	whitespace = regexp.MustCompile(`\s*$`)
)

func MergeManifestFiles(filenames []string) (io.Reader, error) {
	// we read multiple files into a single stream so that it behaves like kubectl apply output
	buf := bytes.NewBuffer(nil)
	for _, filename := range filenames {
		f, err := os.Open(filename)
		if err != nil {
			return nil, err
		}

		io.Copy(buf, f)
		f.Close()
		// poor man's version to concat yaml files
		buf.WriteString("\n---\n")
	}
	return buf, nil
}

// clientScheme is the scheme built by ClientSchema, shared by the decoders
// below. A scheme is safe for concurrent use once it is built, and building
// one registers every type of every group again, so it is built once instead
// of for every object decoded.
var clientScheme = sync.OnceValue(ClientSchema)

// manifestDecoder decodes manifest documents into the types clientScheme
// knows.
var manifestDecoder = sync.OnceValue(func() runtime.Decoder {
	return serializer.NewCodecFactory(clientScheme()).UniversalDeserializer()
})

func ClientSchema() *runtime.Scheme {
	scheme := runtime.NewScheme()
	admissionv1.AddToScheme(scheme)
	appsv1.AddToScheme(scheme)
	autoscalingv2.AddToScheme(scheme)
	corev1.AddToScheme(scheme)
	discoveryv1.AddToScheme(scheme)
	v1beta1.AddToScheme(scheme)
	batchv1.AddToScheme(scheme)
	policyv1beta1.AddToScheme(scheme)
	networkingv1.AddToScheme(scheme)
	rbacv1.AddToScheme(scheme)
	schedulingv1.AddToScheme(scheme)
	nodev1.AddToScheme(scheme)
	storagev1.AddToScheme(scheme)
	admissionregistrationv1.AddToScheme(scheme)
	certificatesv1.AddToScheme(scheme)
	coordinationv1.AddToScheme(scheme)
	policyv1.AddToScheme(scheme)
	apiregistrationv1.AddToScheme(scheme)
	gatewayv1.Install(scheme)
	gatewayv1beta1.Install(scheme)

	return scheme
}

func ClientGroups(scheme *runtime.Scheme) (*metav1.APIGroupList, error) {
	vgk := scheme.AllKnownTypes()

	alreadyIncluded := map[string]struct{}{}
	groups := []metav1.APIGroup{}
	for k := range vgk {
		// if group is already added, ignore followup kinds for that group
		_, ok := alreadyIncluded[k.GroupVersion().String()]
		if ok {
			continue
		}

		alreadyIncluded[k.GroupVersion().String()] = struct{}{}

		groups = append(groups,
			metav1.APIGroup{
				Name: k.GroupVersion().Group,
				Versions: []metav1.GroupVersionForDiscovery{
					{
						GroupVersion: k.GroupVersion().String(),
						Version:      k.GroupVersion().Version,
					},
				},
			})
	}

	return &metav1.APIGroupList{
		Groups: groups,
	}, nil
}

//go:embed serverresources/*
var serverresources embed.FS

// CachedServerResources mimics the CachedServerResources call from the dynamic client but based on a manifest file
func CachedServerResources() ([]*metav1.APIResourceList, error) {
	arl := []*metav1.APIResourceList{}
	// Running mql with DEBUG=1 will create a .cache folder in the working dir which contains these files for the
	// different k8s resource types.
	dir := "serverresources"
	entries, err := serverresources.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for i := range entries {
		fs := entries[i]
		cachedBytes, err := serverresources.ReadFile(filepath.Join(dir, fs.Name()))
		if err != nil {
			return nil, err
		}
		cachedResources := &metav1.APIResourceList{}
		if err := runtime.DecodeInto(scheme.Codecs.UniversalDecoder(), cachedBytes, cachedResources); err == nil {
			arl = append(arl, cachedResources)
		}
	}

	return arl, nil
}

func ResourcesFromManifest(r io.Reader) ([]k8sRuntime.Object, error) {
	uniDecoder := manifestDecoder()

	decoder := yamlutil.NewYAMLOrJSONDecoder(r, 100)
	var objs []k8sRuntime.Object
	var err error
	for {
		var rawObj runtime.RawExtension
		if err = decoder.Decode(&rawObj); err != nil {
			break
		}

		// If for some reason there is no content in the raw object, we skip it.
		if len(rawObj.Raw) == 0 {
			continue
		}

		decoded, err := decodeManifestObject(uniDecoder, rawObj.Raw, 0)
		if err != nil {
			return objs, err
		}
		objs = append(objs, decoded...)
	}
	// If the error is EOF, it is to be expected since the last iteration of the loop above will always give EOF in
	// the happy flow.
	if err == io.EOF {
		err = nil
	}
	return objs, err
}

// maxManifestListDepth bounds how deeply List documents may nest.
const maxManifestListDepth = 8

// decodeManifestObject decodes one manifest document. A list (`kind: List`
// as `kubectl get -o yaml` writes it, or a typed list such as
// DeploymentList) is replaced by its items, so each object in it is scanned
// like a document of its own. An item that leaves out apiVersion or kind
// takes them from a typed list, as kubectl does.
func decodeManifestObject(decoder runtime.Decoder, raw []byte, depth int) ([]k8sRuntime.Object, error) {
	obj, _, err := decoder.Decode(raw, nil, nil)
	if err != nil {
		obj, _, err = yaml.NewDecodingSerializer(unstructured.UnstructuredJSONScheme).Decode(raw, nil, nil)
		if err != nil {
			return nil, err
		}
	}
	if !meta.IsListType(obj) {
		return []k8sRuntime.Object{obj}, nil
	}
	if depth >= maxManifestListDepth {
		return nil, fmt.Errorf("manifest lists are nested more than %d deep", maxManifestListDepth)
	}

	var list struct {
		APIVersion string           `json:"apiVersion"`
		Kind       string           `json:"kind"`
		Items      []map[string]any `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("could not read the items of a manifest list: %w", err)
	}
	itemKind := ""
	if list.Kind != "List" {
		itemKind = strings.TrimSuffix(list.Kind, "List")
	}

	var out []k8sRuntime.Object
	for _, item := range list.Items {
		if item == nil {
			continue
		}
		if itemKind != "" {
			if _, ok := item["kind"]; !ok {
				item["kind"] = itemKind
			}
			if _, ok := item["apiVersion"]; !ok {
				item["apiVersion"] = list.APIVersion
			}
		}
		itemRaw, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		objs, err := decodeManifestObject(decoder, itemRaw, depth+1)
		if err != nil {
			return nil, err
		}
		out = append(out, objs...)
	}
	return out, nil
}
