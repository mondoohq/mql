// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"encoding/pem"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	certificatesv1 "k8s.io/api/certificates/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sClusterTrustBundleInternal struct {
	obj *certificatesv1.ClusterTrustBundle
}

// ClusterTrustBundle is GA (certificates.k8s.io/v1) since Kubernetes 1.37.
// Earlier clusters serve it as v1beta1 (1.33 to 1.36) or v1alpha1 (1.26 to
// 1.34) behind a feature gate, or not at all. The kind is looked up by its
// plural name, which resolves to the version the cluster prefers, and every
// version is decoded into the v1 type: the three versions share one wire
// format.
const clusterTrustBundleKind = "clustertrustbundles"

func (k *mqlK8s) clusterTrustBundles() ([]any, error) {
	list, err := k8sOptionalResourceToMql(k.MqlRuntime, clusterTrustBundleKind, func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		ctb, err := decodeAdmissionObject[certificatesv1.ClusterTrustBundle](resource)
		if err != nil {
			return nil, err
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.clusterTrustBundle", map[string]*llx.RawData{
			"id":              llx.StringData(objIdFromK8sObj(obj, objT)),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
			"signerName":      llx.StringData(ctb.Spec.SignerName),
			"trustBundle":     llx.StringData(ctb.Spec.TrustBundle),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sClusterTrustBundle).obj = ctb
		return r, nil
	})
	if err != nil {
		return nil, err
	}
	return dedupeClusterTrustBundles(list), nil
}

// dedupeClusterTrustBundles keeps the first bundle of each name. A bundle is
// cluster-scoped and its name is unique across the API versions, so a
// manifest that holds the same bundle in two versions lists it once.
func dedupeClusterTrustBundles(list []any) []any {
	seen := make(map[string]struct{}, len(list))
	out := make([]any, 0, len(list))
	for _, x := range list {
		b := x.(*mqlK8sClusterTrustBundle)
		if _, ok := seen[b.Name.Data]; ok {
			continue
		}
		seen[b.Name.Data] = struct{}{}
		out = append(out, x)
	}
	return out
}

func (k *mqlK8sClusterTrustBundle) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sClusterTrustBundle) manifest() (map[string]any, error) {
	return convert.JsonToDict(k.obj)
}

func (k *mqlK8sClusterTrustBundle) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sClusterTrustBundle) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sClusterTrustBundle) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sClusterTrustBundle) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

func initK8sClusterTrustBundle(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initResource[*mqlK8sClusterTrustBundle](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetClusterTrustBundles() })
}

// certificates parses the bundle's trust anchors. The API server rejects a
// bundle with a block that does not parse, but a manifest is not validated,
// so blocks that are not certificates or that fail to parse are skipped
// rather than failing the field.
func (k *mqlK8sClusterTrustBundle) certificates() ([]any, error) {
	certs := parsePEMCertificates([]byte(k.obj.Spec.TrustBundle))
	if len(certs) == 0 {
		return []any{}, nil
	}

	var buf bytes.Buffer
	for _, cert := range certs {
		if err := pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}); err != nil {
			return nil, err
		}
	}

	c, err := k.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(buf.String()),
	})
	if err != nil {
		return nil, err
	}
	list, err := k.MqlRuntime.GetSharedData("certificates", c.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	return list.Value.([]any), nil
}
