// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"regexp"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

type mqlK8sServiceaccountInternal struct {
	lock sync.Mutex
	obj  *corev1.ServiceAccount

	// effectiveRules is aggregated once and shared by the access rollups
	// (isClusterAdmin, canEscalatePrivileges, canReadSecrets,
	// hasWildcardPermissions) so they make a single pass over the bindings.
	effectiveRulesOnce sync.Once
	effectiveRulesData []rbacv1.PolicyRule
	// clusterRulesData holds only the rules reached through ClusterRoleBindings.
	// Rules from a RoleBinding apply inside one namespace, so only these can
	// confer cluster-admin.
	clusterRulesData  []rbacv1.PolicyRule
	effectiveRulesErr error
}

func (k *mqlK8s) serviceaccounts() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(corev1.SchemeGroupVersion.WithKind("serviceaccounts")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		serviceAccount, ok := resource.(*corev1.ServiceAccount)
		if !ok {
			return nil, errors.New("not a k8s serviceaccount")
		}

		secrets, err := convert.JsonToDictSlice(serviceAccount.Secrets)
		if err != nil {
			return nil, err
		}

		imagePullSecrets, err := convert.JsonToDictSlice(serviceAccount.ImagePullSecrets)
		if err != nil {
			return nil, err
		}

		// Implement k8s default of auto-mounting:
		// https://kubernetes.io/docs/tasks/configure-pod-container/configure-service-account/#use-the-default-service-account-to-access-the-api-server
		// As discussed here, this behavior will not change for core/v1:
		// https://github.com/kubernetes/kubernetes/issues/57601
		// ServiceAccount only exists in core/v1, so an unset field always
		// defaults to true. Compute the value with a nil-safe local rather than
		// dereferencing the pointer (which is nil whenever TypeMeta isn't
		// populated, e.g. on the manifest path).
		automountServiceAccountToken := true
		if serviceAccount.AutomountServiceAccountToken != nil {
			automountServiceAccountToken = *serviceAccount.AutomountServiceAccountToken
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.serviceaccount", map[string]*llx.RawData{
			"id":                           llx.StringData(objIdFromK8sObj(k.MqlRuntime, obj, objT)),
			"uid":                          llx.StringData(string(obj.GetUID())),
			"resourceVersion":              llx.StringData(obj.GetResourceVersion()),
			"name":                         llx.StringData(obj.GetName()),
			"namespace":                    llx.StringData(obj.GetNamespace()),
			"kind":                         llx.StringData(objT.GetKind()),
			"created":                      creationTimestampData(ts),
			"secrets":                      llx.ArrayData(secrets, types.Dict),
			"imagePullSecrets":             llx.ArrayData(imagePullSecrets, types.Dict),
			"automountServiceAccountToken": llx.BoolData(automountServiceAccountToken),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sServiceaccount).obj = serviceAccount
		return r, nil
	})
}

func (k *mqlK8sServiceaccount) manifest() (map[string]any, error) {
	manifest, err := convert.JsonToDict(k.obj)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

func (k *mqlK8sServiceaccount) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sServiceaccount(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sServiceaccount](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetServiceaccounts() })
}

func (k *mqlK8sServiceaccount) annotations() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetAnnotations()), nil
}

func (k *mqlK8sServiceaccount) labels() (map[string]any, error) {
	return convert.MapToInterfaceMap(k.obj.GetLabels()), nil
}

func (k *mqlK8sServiceaccount) k8sResource() (*mqlK8s, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlK8s), nil
}

// roleBindings returns the RoleBindings that grant this ServiceAccount a role,
// by naming it or through a group it belongs to (system:serviceaccounts,
// system:serviceaccounts:<namespace>, system:authenticated).
func (k *mqlK8sServiceaccount) roleBindings() ([]any, error) {
	o, err := k.k8sResource()
	if err != nil {
		return nil, err
	}
	rbs := o.GetRolebindings()
	if rbs.Error != nil {
		return nil, rbs.Error
	}
	out := []any{}
	for i := range rbs.Data {
		rb, ok := rbs.Data[i].(*mqlK8sRbacRolebinding)
		if !ok {
			continue
		}
		if anySubjectGrantsTo(rb.obj.Subjects, "ServiceAccount", k.Namespace.Data, k.Name.Data, rb.obj.Namespace) {
			out = append(out, rb)
		}
	}
	return out, nil
}

// clusterRoleBindings returns the ClusterRoleBindings that grant this
// ServiceAccount a cluster role, by naming it or through a group it belongs to.
func (k *mqlK8sServiceaccount) clusterRoleBindings() ([]any, error) {
	o, err := k.k8sResource()
	if err != nil {
		return nil, err
	}
	crbs := o.GetClusterrolebindings()
	if crbs.Error != nil {
		return nil, crbs.Error
	}
	out := []any{}
	for i := range crbs.Data {
		crb, ok := crbs.Data[i].(*mqlK8sRbacClusterrolebinding)
		if !ok {
			continue
		}
		if anySubjectGrantsTo(crb.obj.Subjects, "ServiceAccount", k.Namespace.Data, k.Name.Data, "") {
			out = append(out, crb)
		}
	}
	return out, nil
}

// effectiveRules aggregates the policy rules of every Role and ClusterRole bound
// to this ServiceAccount, the union of what the account is permitted to do. The
// result is computed once and reused by the four access rollups.
func (k *mqlK8sServiceaccount) effectiveRules() ([]rbacv1.PolicyRule, error) {
	all, _, err := k.scopedRules()
	return all, err
}

// scopedRules returns every rule bound to this ServiceAccount, and separately
// the subset reached through ClusterRoleBindings. Keeping them apart matters
// because a RoleBinding to a wildcard ClusterRole grants those verbs only
// inside its own namespace.
func (k *mqlK8sServiceaccount) scopedRules() ([]rbacv1.PolicyRule, []rbacv1.PolicyRule, error) {
	k.effectiveRulesOnce.Do(func() {
		k.effectiveRulesData, k.clusterRulesData, k.effectiveRulesErr = k.computeEffectiveRules()
	})
	return k.effectiveRulesData, k.clusterRulesData, k.effectiveRulesErr
}

func (k *mqlK8sServiceaccount) computeEffectiveRules() ([]rbacv1.PolicyRule, []rbacv1.PolicyRule, error) {
	var rules, clusterRules []rbacv1.PolicyRule

	rbs := k.GetRoleBindings()
	if rbs.Error != nil {
		return nil, nil, rbs.Error
	}
	for i := range rbs.Data {
		rr, err := rbs.Data[i].(*mqlK8sRbacRolebinding).referencedRules()
		if err != nil {
			return nil, nil, err
		}
		rules = append(rules, rr...)
	}

	crbs := k.GetClusterRoleBindings()
	if crbs.Error != nil {
		return nil, nil, crbs.Error
	}
	for i := range crbs.Data {
		rr, err := crbs.Data[i].(*mqlK8sRbacClusterrolebinding).referencedRules()
		if err != nil {
			return nil, nil, err
		}
		rules = append(rules, rr...)
		clusterRules = append(clusterRules, rr...)
	}

	return rules, clusterRules, nil
}

func (k *mqlK8sServiceaccount) isClusterAdmin() (bool, error) {
	_, clusterRules, err := k.scopedRules()
	if err != nil {
		return false, err
	}
	// Only a ClusterRoleBinding confers cluster-wide power. A RoleBinding to
	// the same wildcard ClusterRole is namespace admin, which must not raise
	// the cluster-admin alarm.
	return rbacGrantsClusterAdmin(clusterRules), nil
}

func (k *mqlK8sServiceaccount) canEscalatePrivileges() (bool, error) {
	rules, clusterRules, err := k.scopedRules()
	if err != nil {
		return false, err
	}
	return rbacAllowsPrivilegeEscalation(clusterRules) || rbacAllowsNamespacedPrivilegeEscalation(rules), nil
}

func (k *mqlK8sServiceaccount) canReadSecrets() (bool, error) {
	rules, err := k.effectiveRules()
	if err != nil {
		return false, err
	}
	return rbacCanReadSecrets(rules), nil
}

func (k *mqlK8sServiceaccount) hasWildcardPermissions() (bool, error) {
	rules, err := k.effectiveRules()
	if err != nil {
		return false, err
	}
	return rbacHasWildcardRule(rules), nil
}

func (k *mqlK8sServiceaccount) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sServiceaccount) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// secretRefs resolves the ObjectReferences in the account's secrets list to
// the Secret objects themselves. The list can name Opaque Secrets as well as
// tokens, and since Kubernetes 1.24 token Secrets are not added to it;
// tokenSecrets finds every token Secret that authenticates as the account.
func (k *mqlK8sServiceaccount) secretRefs() ([]any, error) {
	names := make([]string, 0, len(k.obj.Secrets))
	for _, ref := range k.obj.Secrets {
		names = append(names, ref.Name)
	}
	return resolveNamespaced[*mqlK8sSecret](
		k.MqlRuntime, k.obj.GetNamespace(), names,
		func(x *mqlK8s) *plugin.TValue[[]any] { return x.GetSecrets() })
}

// imagePullSecretRefs resolves the LocalObjectReferences in the account's
// imagePullSecrets list to the Secret objects themselves.
func (k *mqlK8sServiceaccount) imagePullSecretRefs() ([]any, error) {
	names := make([]string, 0, len(k.obj.ImagePullSecrets))
	for _, ref := range k.obj.ImagePullSecrets {
		names = append(names, ref.Name)
	}
	return resolveNamespaced[*mqlK8sSecret](
		k.MqlRuntime, k.obj.GetNamespace(), names,
		func(x *mqlK8s) *plugin.TValue[[]any] { return x.GetSecrets() })
}

// pods returns the pods in the account's namespace that run as it, read from
// an index over the already-fetched pod list.
func (k *mqlK8sServiceaccount) pods() ([]any, error) {
	root, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := cachedIndex(root, "pods by service account", func() (map[string][]any, error) {
		pods := root.GetPods()
		if pods.Error != nil {
			return nil, pods.Error
		}
		return groupBy(pods.Data, podServiceAccountKeys), nil
	})
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}

// podServiceAccountKeys returns the namespace/name of the account a pod runs
// as. A pod that names none runs as the namespace's default account.
func podServiceAccountKeys(p *mqlK8sPod) []string {
	pod, err := p.getPod()
	if err != nil {
		return nil
	}
	return []string{pod.Namespace + "/" + podServiceAccountName(&pod.Spec)}
}

// Annotations that bind a service account to a cloud identity.
const (
	// https://github.com/aws/amazon-eks-pod-identity-webhook
	annotationEKSRoleArn = "eks.amazonaws.com/role-arn"
	// https://cloud.google.com/kubernetes-engine/docs/how-to/workload-identity
	annotationGKEServiceAccount = "iam.gke.io/gcp-service-account"
	// https://github.com/Azure/azure-workload-identity
	annotationAzureClientID       = "azure.workload.identity/client-id"
	annotationAzureTenantID       = "azure.workload.identity/tenant-id"
	labelAzureWorkloadIdentityUse = "azure.workload.identity/use"
)

var (
	iamRoleArnPattern = regexp.MustCompile(`^arn:aws[a-z-]*:iam::[0-9]{12}:role/.+$`)
	guidPattern       = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// isEmailAddress accepts a single local@domain address with no whitespace,
// which is the shape of every Google service account email.
func isEmailAddress(s string) bool {
	local, domain, ok := strings.Cut(s, "@")
	return ok && local != "" && domain != "" &&
		!strings.Contains(domain, "@") && !strings.ContainsAny(s, " \t\r\n")
}

// cloudIdentityAnnotation returns the trimmed annotation value when it passes
// valid, and false when it is absent, empty, or malformed.
func cloudIdentityAnnotation(annotations map[string]string, key string, valid func(string) bool) (string, bool) {
	v := strings.TrimSpace(annotations[key])
	if v == "" || !valid(v) {
		return "", false
	}
	return v, true
}

func (k *mqlK8sServiceaccount) cloudIdentity(field *plugin.TValue[string], key string, valid func(string) bool) (string, error) {
	v, ok := cloudIdentityAnnotation(k.obj.GetAnnotations(), key, valid)
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return v, nil
}

func (k *mqlK8sServiceaccount) awsIamRoleArn() (string, error) {
	return k.cloudIdentity(&k.AwsIamRoleArn, annotationEKSRoleArn, iamRoleArnPattern.MatchString)
}

func (k *mqlK8sServiceaccount) gcpServiceAccountEmail() (string, error) {
	return k.cloudIdentity(&k.GcpServiceAccountEmail, annotationGKEServiceAccount, isEmailAddress)
}

func (k *mqlK8sServiceaccount) azureClientId() (string, error) {
	return k.cloudIdentity(&k.AzureClientId, annotationAzureClientID, guidPattern.MatchString)
}

func (k *mqlK8sServiceaccount) azureTenantId() (string, error) {
	return k.cloudIdentity(&k.AzureTenantId, annotationAzureTenantID, guidPattern.MatchString)
}
