// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	rbacv1 "k8s.io/api/rbac/v1"
)

type mqlK8sRbacSubjectInternal struct {
	effectiveRulesOnce sync.Once
	effectiveRulesData []rbacv1.PolicyRule
	// clusterRulesData holds only the rules reached through ClusterRoleBindings;
	// a RoleBinding's grants stop at its namespace.
	clusterRulesData  []rbacv1.PolicyRule
	effectiveRulesErr error
}

// subjectID builds the stable, unique cache key for an RBAC subject. The fields
// are NUL-joined because a NUL byte cannot appear in a Kubernetes identifier, so
// names containing other separators can never collide.
func subjectID(kind, namespace, name string) string {
	return fmt.Sprintf("k8s.rbac.subject\x00%s\x00%s\x00%s", kind, namespace, name)
}

// subjectNamespace resolves the effective namespace of a binding subject. For a
// ServiceAccount it applies the binding's namespace as a fallback and reports
// false when neither is set (an invalid subject to skip). Users and groups are
// cluster-scoped and carry no namespace.
func subjectNamespace(s rbacv1.Subject, fallbackNamespace string) (string, bool) {
	if s.Kind == "ServiceAccount" {
		ns := s.Namespace
		if ns == "" {
			ns = fallbackNamespace
		}
		if ns == "" {
			return "", false
		}
		return ns, true
	}
	return "", true
}

func newK8sRbacSubject(runtime *plugin.Runtime, kind, namespace, name string) (plugin.Resource, error) {
	return CreateResource(runtime, "k8s.rbac.subject", map[string]*llx.RawData{
		"__id":      llx.StringData(subjectID(kind, namespace, name)),
		"kind":      llx.StringData(kind),
		"namespace": llx.StringData(namespace),
		"name":      llx.StringData(name),
	})
}

// appendSubject adds a distinct subject resource to out, deduplicating by cache
// key. Empty kind or name entries are ignored.
func appendSubject(runtime *plugin.Runtime, out []any, seen map[string]struct{}, kind, namespace, name string) ([]any, error) {
	if kind == "" || name == "" {
		return out, nil
	}
	id := subjectID(kind, namespace, name)
	if _, ok := seen[id]; ok {
		return out, nil
	}
	seen[id] = struct{}{}
	r, err := newK8sRbacSubject(runtime, kind, namespace, name)
	if err != nil {
		return out, err
	}
	return append(out, r), nil
}

func subjectMatches(s rbacv1.Subject, kind, namespace, name, fallbackNamespace string) bool {
	if s.Kind != kind || s.Name != name {
		return false
	}
	if kind == "ServiceAccount" {
		ns := s.Namespace
		if ns == "" {
			ns = fallbackNamespace
		}
		return ns == namespace
	}
	return true
}

const (
	rbacGroupAuthenticated   = "system:authenticated"
	rbacGroupUnauthenticated = "system:unauthenticated"
	rbacGroupServiceAccounts = "system:serviceaccounts"
	rbacUserAnonymous        = "system:anonymous"
	rbacServiceAccountPrefix = "system:serviceaccount:"
)

// subjectGrantsTo reports whether a binding subject s applies to the identity
// (kind, namespace, name), either by naming it or through a group the API
// server places that identity in. A service account is the user
// system:serviceaccount:<ns>:<name> in the groups system:serviceaccounts,
// system:serviceaccounts:<ns> and system:authenticated; every other user is in
// system:authenticated, except system:anonymous, which is in
// system:unauthenticated. A Group identity matches only bindings that name it:
// what a group's members get through other groups depends on the member.
func subjectGrantsTo(s rbacv1.Subject, kind, namespace, name, fallbackNamespace string) bool {
	if subjectMatches(s, kind, namespace, name, fallbackNamespace) {
		return true
	}
	// A User subject named system:serviceaccount:<ns>:<name> is that service
	// account, and the reverse.
	if kind == "User" && strings.HasPrefix(name, rbacServiceAccountPrefix) {
		if ns, sa, ok := strings.Cut(strings.TrimPrefix(name, rbacServiceAccountPrefix), ":"); ok {
			return subjectGrantsTo(s, "ServiceAccount", ns, sa, fallbackNamespace)
		}
	}
	switch kind {
	case "ServiceAccount":
		switch s.Kind {
		case "User":
			return s.Name == rbacServiceAccountPrefix+namespace+":"+name
		case "Group":
			return s.Name == rbacGroupServiceAccounts ||
				s.Name == rbacGroupServiceAccounts+":"+namespace ||
				s.Name == rbacGroupAuthenticated
		}
	case "User":
		if s.Kind != "Group" {
			return false
		}
		if name == rbacUserAnonymous {
			return s.Name == rbacGroupUnauthenticated
		}
		return s.Name == rbacGroupAuthenticated
	}
	return false
}

func anySubjectGrantsTo(subjects []rbacv1.Subject, kind, namespace, name, fallbackNamespace string) bool {
	for i := range subjects {
		if subjectGrantsTo(subjects[i], kind, namespace, name, fallbackNamespace) {
			return true
		}
	}
	return false
}

// rbacSubjects enumerates every distinct subject (user, group, or service
// account) named in any RoleBinding or ClusterRoleBinding, deduplicated across
// all bindings.
func (k *mqlK8s) rbacSubjects() ([]any, error) {
	rbs := k.GetRolebindings()
	if rbs.Error != nil {
		return nil, rbs.Error
	}
	crbs := k.GetClusterrolebindings()
	if crbs.Error != nil {
		return nil, crbs.Error
	}

	seen := map[string]struct{}{}
	out := []any{}
	var err error

	for i := range rbs.Data {
		rb, ok := rbs.Data[i].(*mqlK8sRbacRolebinding)
		if !ok {
			continue
		}
		for _, s := range rb.obj.Subjects {
			ns, valid := subjectNamespace(s, rb.obj.Namespace)
			if !valid {
				continue
			}
			if out, err = appendSubject(k.MqlRuntime, out, seen, s.Kind, ns, s.Name); err != nil {
				return nil, err
			}
		}
	}

	for i := range crbs.Data {
		crb, ok := crbs.Data[i].(*mqlK8sRbacClusterrolebinding)
		if !ok {
			continue
		}
		for _, s := range crb.obj.Subjects {
			ns, valid := subjectNamespace(s, "")
			if !valid {
				continue
			}
			if out, err = appendSubject(k.MqlRuntime, out, seen, s.Kind, ns, s.Name); err != nil {
				return nil, err
			}
		}
	}

	return out, nil
}

func (k *mqlK8sRbacSubject) k8sParent() (*mqlK8s, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return o.(*mqlK8s), nil
}

func (k *mqlK8sRbacSubject) serviceAccount() (*mqlK8sServiceaccount, error) {
	if k.Kind.Data != "ServiceAccount" || k.Namespace.Data == "" || k.Name.Data == "" {
		k.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.serviceaccount", map[string]*llx.RawData{
		"name":      llx.StringData(k.Name.Data),
		"namespace": llx.StringData(k.Namespace.Data),
	})
	if err != nil {
		// The subject can outlive the ServiceAccount it names; resolve a missing
		// account to null and surface any other error.
		if errors.Is(err, ErrResourceNotFound) {
			k.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return r.(*mqlK8sServiceaccount), nil
}

// roleBindings returns the RoleBindings that apply to this subject: those that
// name it and those bound to a group it belongs to (see subjectGrantsTo).
func (k *mqlK8sRbacSubject) roleBindings() ([]any, error) {
	o, err := k.k8sParent()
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
		if anySubjectGrantsTo(rb.obj.Subjects, k.Kind.Data, k.Namespace.Data, k.Name.Data, rb.obj.Namespace) {
			out = append(out, rb)
		}
	}
	return out, nil
}

// clusterRoleBindings returns the ClusterRoleBindings that apply to this
// subject: those that name it and those bound to a group it belongs to.
func (k *mqlK8sRbacSubject) clusterRoleBindings() ([]any, error) {
	o, err := k.k8sParent()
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
		if anySubjectGrantsTo(crb.obj.Subjects, k.Kind.Data, k.Namespace.Data, k.Name.Data, "") {
			out = append(out, crb)
		}
	}
	return out, nil
}

// effectiveRules aggregates the policy rules of every Role and ClusterRole bound
// to this subject, the union of what the subject is permitted to do. The result
// is computed once and reused by the four access rollups.
func (k *mqlK8sRbacSubject) effectiveRules() ([]rbacv1.PolicyRule, error) {
	all, _, err := k.scopedRules()
	return all, err
}

// scopedRules returns every rule bound to this subject, and separately the
// subset reached through ClusterRoleBindings.
func (k *mqlK8sRbacSubject) scopedRules() ([]rbacv1.PolicyRule, []rbacv1.PolicyRule, error) {
	k.effectiveRulesOnce.Do(func() {
		k.effectiveRulesData, k.clusterRulesData, k.effectiveRulesErr = k.computeEffectiveRules()
	})
	return k.effectiveRulesData, k.clusterRulesData, k.effectiveRulesErr
}

// computeEffectiveRules collects the rules of every binding that applies to
// this subject, including bindings to a group the subject is placed in (for
// example system:serviceaccounts for a service account), the same bindings
// roleBindings and clusterRoleBindings list.
func (k *mqlK8sRbacSubject) computeEffectiveRules() ([]rbacv1.PolicyRule, []rbacv1.PolicyRule, error) {
	o, err := k.k8sParent()
	if err != nil {
		return nil, nil, err
	}
	return rulesGrantedTo(o, k.Kind.Data, k.Namespace.Data, k.Name.Data)
}

// rulesGrantedTo returns the rules of every RoleBinding and ClusterRoleBinding
// that applies to the identity (see subjectGrantsTo), and separately the subset
// reached through ClusterRoleBindings.
func rulesGrantedTo(o *mqlK8s, kind, namespace, name string) ([]rbacv1.PolicyRule, []rbacv1.PolicyRule, error) {
	var rules, clusterRules []rbacv1.PolicyRule

	rbs := o.GetRolebindings()
	if rbs.Error != nil {
		return nil, nil, rbs.Error
	}
	for i := range rbs.Data {
		rb, ok := rbs.Data[i].(*mqlK8sRbacRolebinding)
		if !ok || !anySubjectGrantsTo(rb.obj.Subjects, kind, namespace, name, rb.obj.Namespace) {
			continue
		}
		rr, err := rb.referencedRules()
		if err != nil {
			return nil, nil, err
		}
		rules = append(rules, rr...)
	}

	crbs := o.GetClusterrolebindings()
	if crbs.Error != nil {
		return nil, nil, crbs.Error
	}
	for i := range crbs.Data {
		crb, ok := crbs.Data[i].(*mqlK8sRbacClusterrolebinding)
		if !ok || !anySubjectGrantsTo(crb.obj.Subjects, kind, namespace, name, "") {
			continue
		}
		rr, err := crb.referencedRules()
		if err != nil {
			return nil, nil, err
		}
		rules = append(rules, rr...)
		clusterRules = append(clusterRules, rr...)
	}

	return rules, clusterRules, nil
}

func (k *mqlK8sRbacSubject) isClusterAdmin() (bool, error) {
	_, clusterRules, err := k.scopedRules()
	if err != nil {
		return false, err
	}
	// Only a ClusterRoleBinding confers cluster-wide power; a RoleBinding to
	// the same wildcard ClusterRole is namespace admin.
	return rbacGrantsClusterAdmin(clusterRules), nil
}

func (k *mqlK8sRbacSubject) canEscalatePrivileges() (bool, error) {
	rules, clusterRules, err := k.scopedRules()
	if err != nil {
		return false, err
	}
	return rbacAllowsPrivilegeEscalation(clusterRules) || rbacAllowsNamespacedPrivilegeEscalation(rules), nil
}

func (k *mqlK8sRbacSubject) canReadSecrets() (bool, error) {
	rules, err := k.effectiveRules()
	if err != nil {
		return false, err
	}
	return rbacCanReadSecrets(rules), nil
}

func (k *mqlK8sRbacSubject) hasWildcardPermissions() (bool, error) {
	rules, err := k.effectiveRules()
	if err != nil {
		return false, err
	}
	return rbacHasWildcardRule(rules), nil
}

// initK8sRbacWhoCan defaults the optional selectors to the empty string and
// derives a stable cache key from the action under test.
func initK8sRbacWhoCan(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	for _, f := range []string{"verb", "resource", "group", "namespace", "name"} {
		if _, ok := args[f]; !ok {
			args[f] = llx.StringData("")
		}
	}
	str := func(k string) string {
		if v, ok := args[k]; ok && v.Value != nil {
			if s, ok := v.Value.(string); ok {
				return s
			}
		}
		return ""
	}
	args["__id"] = llx.StringData(fmt.Sprintf("k8s.rbac.whoCan\x00verb=%s\x00grp=%s\x00res=%s\x00ns=%s\x00name=%s",
		str("verb"), str("group"), str("resource"), str("namespace"), str("name")))
	return args, nil, nil
}

type mqlK8sRbacWhoCanInternal struct {
	resolveOnce sync.Once
	resolved    whoCanResult
	resolveErr  error
}

// whoCanResult holds everything whoCan derives from one pass over the bindings.
type whoCanResult struct {
	subjects            []any
	clusterRoleBindings []any
	roleBindings        []any
	grants              []any
}

// subjects resolves the users, groups, and service accounts whose bound roles
// grant the queried action. ClusterRoleBindings apply cluster-wide; RoleBindings
// apply only within their own namespace, so a namespace selector narrows the
// RoleBinding set while an empty selector considers every namespace.
func (k *mqlK8sRbacWhoCan) subjects() ([]any, error) {
	r, err := k.resolve()
	return r.subjects, err
}

// clusterRoleBindings returns the ClusterRoleBindings whose role grants the
// queried action.
func (k *mqlK8sRbacWhoCan) clusterRoleBindings() ([]any, error) {
	r, err := k.resolve()
	return r.clusterRoleBindings, err
}

// roleBindings returns the RoleBindings whose role grants the queried action,
// including RoleBindings to ClusterRoles.
func (k *mqlK8sRbacWhoCan) roleBindings() ([]any, error) {
	r, err := k.resolve()
	return r.roleBindings, err
}

// grants returns one entry per (subject, binding) pair that grants the
// queried action.
func (k *mqlK8sRbacWhoCan) grants() ([]any, error) {
	r, err := k.resolve()
	return r.grants, err
}

// resolve walks the bindings once and caches the subjects, the granting
// bindings, and the per-subject grants for every field of this resource.
func (k *mqlK8sRbacWhoCan) resolve() (whoCanResult, error) {
	k.resolveOnce.Do(func() {
		k.resolved, k.resolveErr = k.computeWhoCan()
	})
	return k.resolved, k.resolveErr
}

// grantID builds the cache key of a whoCan grant: the binding and the subject,
// NUL-joined like subjectID.
func grantID(bindingKind, bindingNamespace, bindingName, subjectKey string) string {
	return fmt.Sprintf("k8s.rbac.whoCan.grant\x00%s\x00%s\x00%s\x00%s", bindingKind, bindingNamespace, bindingName, subjectKey)
}

// appendGrants adds the subjects of one granting binding to res: each distinct
// subject to res.subjects, and one grant per distinct subject of the binding.
// Exactly one of crb and rb is set.
func appendGrants(runtime *plugin.Runtime, res *whoCanResult, seenSubjects map[string]struct{},
	crb *mqlK8sRbacClusterrolebinding, rb *mqlK8sRbacRolebinding,
) error {
	var (
		bindingSubjects []rbacv1.Subject
		bindingKind     string
		bindingNs       string
		bindingName     string
		fallbackNs      string
		crbData         = llx.NilData
		rbData          = llx.NilData
	)
	if crb != nil {
		bindingSubjects, bindingKind, bindingName = crb.obj.Subjects, "ClusterRoleBinding", crb.obj.Name+manifestIDSuffix(runtime, crb.obj)
		crbData = llx.ResourceData(crb, crb.MqlName())
	} else {
		bindingSubjects, bindingKind, bindingNs, bindingName = rb.obj.Subjects, "RoleBinding", rb.obj.Namespace, rb.obj.Name+manifestIDSuffix(runtime, rb.obj)
		fallbackNs = rb.obj.Namespace
		rbData = llx.ResourceData(rb, rb.MqlName())
	}

	seenInBinding := map[string]struct{}{}
	var err error
	for _, s := range bindingSubjects {
		ns, valid := subjectNamespace(s, fallbackNs)
		if !valid || s.Kind == "" || s.Name == "" {
			continue
		}
		if res.subjects, err = appendSubject(runtime, res.subjects, seenSubjects, s.Kind, ns, s.Name); err != nil {
			return err
		}
		sid := subjectID(s.Kind, ns, s.Name)
		if _, ok := seenInBinding[sid]; ok {
			continue
		}
		seenInBinding[sid] = struct{}{}
		subject, err := newK8sRbacSubject(runtime, s.Kind, ns, s.Name)
		if err != nil {
			return err
		}
		g, err := CreateResource(runtime, "k8s.rbac.whoCan.grant", map[string]*llx.RawData{
			"__id":               llx.StringData(grantID(bindingKind, bindingNs, bindingName, sid)),
			"subject":            llx.ResourceData(subject, subject.MqlName()),
			"clusterRoleBinding": crbData,
			"roleBinding":        rbData,
			"clusterWide":        llx.BoolData(crb != nil),
		})
		if err != nil {
			return err
		}
		res.grants = append(res.grants, g)
	}
	return nil
}

func (k *mqlK8sRbacWhoCan) computeWhoCan() (whoCanResult, error) {
	res := whoCanResult{subjects: []any{}, clusterRoleBindings: []any{}, roleBindings: []any{}, grants: []any{}}

	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return res, err
	}
	parent := o.(*mqlK8s)

	verb := k.Verb.Data
	resource := k.Resource.Data
	group := k.Group.Data
	resourceName := k.Name.Data
	queryNamespace := k.Namespace.Data

	grants := func(rules []rbacv1.PolicyRule) bool {
		for i := range rules {
			if rbacRuleGrants(rules[i], group, resource, verb, resourceName) {
				return true
			}
		}
		return false
	}

	seen := map[string]struct{}{}

	crbs := parent.GetClusterrolebindings()
	if crbs.Error != nil {
		return res, crbs.Error
	}
	for i := range crbs.Data {
		crb, ok := crbs.Data[i].(*mqlK8sRbacClusterrolebinding)
		if !ok {
			continue
		}
		rules, err := crb.referencedRules()
		if err != nil {
			return res, err
		}
		if !grants(rules) {
			continue
		}
		res.clusterRoleBindings = append(res.clusterRoleBindings, crb)
		if err := appendGrants(k.MqlRuntime, &res, seen, crb, nil); err != nil {
			return res, err
		}
	}

	// A RoleBinding grants only inside its namespace, so it can never grant
	// an action on a cluster-scoped resource such as nodes. The one exception
	// is a namespace object itself: the API server authorizes a request for
	// namespaces/<name> in namespace <name>.
	clusterScoped := isClusterScopedResource(k.MqlRuntime, group, resource)
	baseResource, _, _ := strings.Cut(resource, "/")

	rbs := parent.GetRolebindings()
	if rbs.Error != nil {
		return res, rbs.Error
	}
	for i := range rbs.Data {
		rb, ok := rbs.Data[i].(*mqlK8sRbacRolebinding)
		if !ok {
			continue
		}
		if queryNamespace != "" && rb.obj.Namespace != queryNamespace {
			continue
		}
		if clusterScoped {
			ownNamespace := group == "" && baseResource == "namespaces" &&
				(resourceName == "" || resourceName == rb.obj.Namespace)
			if !ownNamespace {
				continue
			}
		}
		rules, err := rb.referencedRules()
		if err != nil {
			return res, err
		}
		if !grants(rules) {
			continue
		}
		res.roleBindings = append(res.roleBindings, rb)
		if err := appendGrants(k.MqlRuntime, &res, seen, nil, rb); err != nil {
			return res, err
		}
	}

	return res, nil
}

// builtinClusterScopedResources lists the cluster-scoped resources of the
// built-in API groups, keyed by "<group>/<resource>". It answers when the
// connection's API resource index does not list the resource.
var builtinClusterScopedResources = map[string]struct{}{
	"/nodes":                                 {},
	"/namespaces":                            {},
	"/persistentvolumes":                     {},
	"/componentstatuses":                     {},
	"rbac.authorization.k8s.io/clusterroles": {},
	"rbac.authorization.k8s.io/clusterrolebindings":                  {},
	"storage.k8s.io/storageclasses":                                  {},
	"storage.k8s.io/csidrivers":                                      {},
	"storage.k8s.io/csinodes":                                        {},
	"storage.k8s.io/volumeattachments":                               {},
	"storage.k8s.io/volumeattributesclasses":                         {},
	"apiextensions.k8s.io/customresourcedefinitions":                 {},
	"apiregistration.k8s.io/apiservices":                             {},
	"admissionregistration.k8s.io/validatingwebhookconfigurations":   {},
	"admissionregistration.k8s.io/mutatingwebhookconfigurations":     {},
	"admissionregistration.k8s.io/validatingadmissionpolicies":       {},
	"admissionregistration.k8s.io/validatingadmissionpolicybindings": {},
	"admissionregistration.k8s.io/mutatingadmissionpolicies":         {},
	"admissionregistration.k8s.io/mutatingadmissionpolicybindings":   {},
	"certificates.k8s.io/certificatesigningrequests":                 {},
	"certificates.k8s.io/clustertrustbundles":                        {},
	"networking.k8s.io/ingressclasses":                               {},
	"networking.k8s.io/ipaddresses":                                  {},
	"networking.k8s.io/servicecidrs":                                 {},
	"node.k8s.io/runtimeclasses":                                     {},
	"scheduling.k8s.io/priorityclasses":                              {},
	"flowcontrol.apiserver.k8s.io/flowschemas":                       {},
	"flowcontrol.apiserver.k8s.io/prioritylevelconfigurations":       {},
	"resource.k8s.io/deviceclasses":                                  {},
	"resource.k8s.io/resourceslices":                                 {},
	"resource.k8s.io/devicetaintrules":                               {},
	"authentication.k8s.io/tokenreviews":                             {},
	"authentication.k8s.io/selfsubjectreviews":                       {},
	"authorization.k8s.io/subjectaccessreviews":                      {},
	"authorization.k8s.io/selfsubjectaccessreviews":                  {},
	"authorization.k8s.io/selfsubjectrulesreviews":                   {},
	// Identities an impersonate rule names. The API server serves no such
	// resources, and checks them without a namespace (service accounts are
	// the exception, checked in their own namespace).
	"/users":                           {},
	"/groups":                          {},
	"authentication.k8s.io/uids":       {},
	"authentication.k8s.io/userextras": {},
}

// isClusterScopedResource reports whether (group, resource) names a
// cluster-scoped resource. A "<resource>/<subresource>" form takes the scope
// of its resource. The connection's API resource index answers first, so CRDs
// count; the built-in list covers what the index does not hold. A wildcard
// group or resource covers namespaced resources too and is never cluster-scoped.
func isClusterScopedResource(runtime *plugin.Runtime, group, resource string) bool {
	base, _, _ := strings.Cut(resource, "/")
	if base == "" || base == "*" || group == "*" {
		return false
	}
	if conn, err := k8sProvider(runtime.Connection); err == nil {
		if index, err := conn.SupportedResourceTypes(); err == nil && index != nil {
			for _, r := range index.Resources() {
				if r.Resource.Name == base && r.GroupVersion.Group == group {
					return !r.Resource.Namespaced
				}
			}
		}
	}
	_, ok := builtinClusterScopedResources[group+"/"+base]
	return ok
}
