// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/manifest"
	"go.mondoo.com/mql/utils/syncx"
	rbacv1 "k8s.io/api/rbac/v1"
)

func rbacSubjectsRuntime(t *testing.T) *plugin.Runtime {
	t.Helper()
	conn, err := manifest.NewConnection(0, &inventory.Asset{
		Connections: []*inventory.Config{{}},
	}, manifest.WithManifestFile("./testdata/rbac-subjects.yaml"))
	require.NoError(t, err)

	runtime := &plugin.Runtime{Resources: &syncx.Map[plugin.Resource]{}}
	runtime.Connection = conn
	return runtime
}

func subjectKey(s *mqlK8sRbacSubject) string {
	return s.GetKind().Data + "/" + s.GetNamespace().Data + "/" + s.GetName().Data
}

func subjectsByKey(t *testing.T, k8s *mqlK8s) map[string]*mqlK8sRbacSubject {
	t.Helper()
	res := k8s.GetRbacSubjects()
	require.NoError(t, res.Error)
	out := map[string]*mqlK8sRbacSubject{}
	for i := range res.Data {
		s := res.Data[i].(*mqlK8sRbacSubject)
		out[subjectKey(s)] = s
	}
	return out
}

func TestRbacSubjects_Enumeration(t *testing.T) {
	k8sObj, err := NewResource(rbacSubjectsRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	subjects := subjectsByKey(t, k8s)

	// alice is named in two bindings but must appear once (dedup).
	assert.Len(t, subjects, 6)
	for _, want := range []string{
		"User//alice",
		"Group//ops-admins",
		"User//bob",
		"ServiceAccount/default/secret-sa",
		"ServiceAccount/default/reader-sa",
		"ServiceAccount/default/named-sa",
	} {
		assert.Contains(t, subjects, want)
	}
}

func TestRbacSubjects_Predicates(t *testing.T) {
	k8sObj, err := NewResource(rbacSubjectsRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	subjects := subjectsByKey(t, k8s)

	tests := []struct {
		key          string
		clusterAdmin bool
		readSecrets  bool
		escalate     bool
		wildcard     bool
	}{
		// wildcard-admin confers everything; alice keeps it despite her second,
		// benign binding.
		{"User//alice", true, true, true, true},
		{"Group//ops-admins", true, true, true, true},
		// secret-reader: reads secrets only.
		{"ServiceAccount/default/secret-sa", false, true, false, false},
		// binder: escalation via the bind verb, nothing else.
		{"User//bob", false, false, true, false},
		// configmap-reader: benign.
		{"ServiceAccount/default/reader-sa", false, false, false, false},
		// named-secret-reader: reads secrets (the capability predicate is
		// name-agnostic, so a ResourceNames-scoped grant still counts).
		{"ServiceAccount/default/named-sa", false, true, false, false},
	}

	for _, tt := range tests {
		t.Run(tt.key, func(t *testing.T) {
			s, ok := subjects[tt.key]
			require.True(t, ok, "subject %q not enumerated", tt.key)

			ca := s.GetIsClusterAdmin()
			require.NoError(t, ca.Error)
			assert.Equal(t, tt.clusterAdmin, ca.Data, "isClusterAdmin")

			rs := s.GetCanReadSecrets()
			require.NoError(t, rs.Error)
			assert.Equal(t, tt.readSecrets, rs.Data, "canReadSecrets")

			esc := s.GetCanEscalatePrivileges()
			require.NoError(t, esc.Error)
			assert.Equal(t, tt.escalate, esc.Data, "canEscalatePrivileges")

			wc := s.GetHasWildcardPermissions()
			require.NoError(t, wc.Error)
			assert.Equal(t, tt.wildcard, wc.Data, "hasWildcardPermissions")
		})
	}
}

func TestRbacSubjects_ServiceAccountResolution(t *testing.T) {
	k8sObj, err := NewResource(rbacSubjectsRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	subjects := subjectsByKey(t, k8s)

	// A ServiceAccount subject resolves to its object.
	sa := subjects["ServiceAccount/default/secret-sa"].GetServiceAccount()
	require.NoError(t, sa.Error)
	require.NotNil(t, sa.Data)
	assert.Equal(t, "secret-sa", sa.Data.GetName().Data)

	// A user subject has no backing ServiceAccount.
	none := subjects["User//alice"].GetServiceAccount()
	require.NoError(t, none.Error)
	assert.Nil(t, none.Data)
}

func TestRbacSubjects_Bindings(t *testing.T) {
	k8sObj, err := NewResource(rbacSubjectsRuntime(t), "k8s", nil)
	require.NoError(t, err)
	k8s := k8sObj.(*mqlK8s)

	subjects := subjectsByKey(t, k8s)

	alice := subjects["User//alice"]
	crbs := alice.GetClusterRoleBindings()
	require.NoError(t, crbs.Error)
	require.Len(t, crbs.Data, 1)
	assert.Equal(t, "crb-admins", crbs.Data[0].(*mqlK8sRbacClusterrolebinding).GetName().Data)

	rbs := alice.GetRoleBindings()
	require.NoError(t, rbs.Error)
	require.Len(t, rbs.Data, 1)
	assert.Equal(t, "rb-alice-config", rbs.Data[0].(*mqlK8sRbacRolebinding).GetName().Data)

	// secret-sa is granted only through a RoleBinding.
	secretSA := subjects["ServiceAccount/default/secret-sa"]
	secretRBs := secretSA.GetRoleBindings()
	require.NoError(t, secretRBs.Error)
	require.Len(t, secretRBs.Data, 1)
	assert.Equal(t, "rb-secrets", secretRBs.Data[0].(*mqlK8sRbacRolebinding).GetName().Data)
}

func whoCanKeys(t *testing.T, runtime *plugin.Runtime, args map[string]*llx.RawData) []string {
	t.Helper()
	r, err := NewResource(runtime, "k8s.rbac.whoCan", args)
	require.NoError(t, err)
	res := r.(*mqlK8sRbacWhoCan).GetSubjects()
	require.NoError(t, res.Error)
	keys := []string{}
	for i := range res.Data {
		keys = append(keys, subjectKey(res.Data[i].(*mqlK8sRbacSubject)))
	}
	return keys
}

func TestRbacWhoCan(t *testing.T) {
	runtime := rbacSubjectsRuntime(t)

	// Cluster-wide secret read: wildcard admins plus the namespaced secret-sa
	// (an empty namespace selector considers every namespace).
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins", "ServiceAccount/default/secret-sa"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":     llx.StringData("list"),
			"resource": llx.StringData("secrets"),
		}))

	// Scoped to kube-system: only the cluster-wide grants apply; the default
	// RoleBinding for secret-sa is excluded.
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":      llx.StringData("list"),
			"resource":  llx.StringData("secrets"),
			"namespace": llx.StringData("kube-system"),
		}))

	// Scoped to default: cluster-wide grants plus the default RoleBinding.
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins", "ServiceAccount/default/secret-sa"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":      llx.StringData("list"),
			"resource":  llx.StringData("secrets"),
			"namespace": llx.StringData("default"),
		}))

	// Privilege escalation by binding roles: wildcard admins plus bob.
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins", "User//bob"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":     llx.StringData("bind"),
			"resource": llx.StringData("roles"),
			"group":    llx.StringData("rbac.authorization.k8s.io"),
		}))

	// An action only the wildcard role covers.
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":     llx.StringData("delete"),
			"resource": llx.StringData("pods"),
		}))
}

func TestRbacWhoCan_ResourceName(t *testing.T) {
	runtime := rbacSubjectsRuntime(t)

	// Unscoped get on secrets: wildcard admins, secret-sa (unrestricted secret
	// read), and named-sa (its grant is ResourceNames-scoped but still counts
	// when no specific object is queried).
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins", "ServiceAccount/default/secret-sa", "ServiceAccount/default/named-sa"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":     llx.StringData("get"),
			"resource": llx.StringData("secrets"),
		}))

	// Scoped to the object named-sa is allowed: named-sa is included.
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins", "ServiceAccount/default/secret-sa", "ServiceAccount/default/named-sa"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":     llx.StringData("get"),
			"resource": llx.StringData("secrets"),
			"name":     llx.StringData("app-secret"),
		}))

	// Scoped to a different object: named-sa's ResourceNames-restricted grant no
	// longer matches, but the unrestricted secret-reader and wildcard admins do.
	assert.ElementsMatch(t,
		[]string{"User//alice", "Group//ops-admins", "ServiceAccount/default/secret-sa"},
		whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":     llx.StringData("get"),
			"resource": llx.StringData("secrets"),
			"name":     llx.StringData("other-secret"),
		}))
}

func TestRbacWhoCan_ClusterScoped(t *testing.T) {
	// Synthetic: see testdata/rbac-whocan-cluster-scoped.yaml. The live case
	// (a RoleBinding to a ClusterRole that lists nodes) was checked on minikube.
	runtime := newManifestRuntime(t, "./testdata/rbac-whocan-cluster-scoped.yaml")
	query := func(verb, group, resource, namespace, name string) []string {
		return whoCanKeys(t, runtime, map[string]*llx.RawData{
			"verb":      llx.StringData(verb),
			"group":     llx.StringData(group),
			"resource":  llx.StringData(resource),
			"namespace": llx.StringData(namespace),
			"name":      llx.StringData(name),
		})
	}
	carol, sa := "User//carol", "ServiceAccount/team-a/ns-sa"

	// cluster-scoped: the RoleBinding never grants these
	assert.ElementsMatch(t, []string{carol}, query("list", "", "nodes", "", ""))
	assert.ElementsMatch(t, []string{carol}, query("get", "", "nodes", "", "worker-1"))
	assert.ElementsMatch(t, []string{carol}, query("get", "", "nodes/proxy", "", ""))
	assert.ElementsMatch(t, []string{carol}, query("get", "rbac.authorization.k8s.io", "clusterroles", "", ""))

	// a namespace object is authorized inside itself
	assert.ElementsMatch(t, []string{carol, sa}, query("get", "", "namespaces", "", ""))
	assert.ElementsMatch(t, []string{carol, sa}, query("get", "", "namespaces", "", "team-a"))
	assert.ElementsMatch(t, []string{carol}, query("get", "", "namespaces", "", "team-b"))

	// namespaced resources keep counting the RoleBinding
	assert.ElementsMatch(t, []string{carol, sa}, query("list", "", "configmaps", "", ""))
	assert.ElementsMatch(t, []string{carol, sa}, query("list", "", "configmaps", "team-a", ""))
}

func TestIsClusterScopedResource(t *testing.T) {
	// Synthetic: scopes as the built-in API server reports them.
	runtime := newManifestRuntime(t, "./testdata/rbac-whocan-cluster-scoped.yaml")
	for _, tt := range []struct {
		group, resource string
		want            bool
	}{
		{"", "nodes", true},
		{"", "nodes/proxy", true},
		{"", "persistentvolumes", true},
		{"", "namespaces", true},
		{"storage.k8s.io", "storageclasses", true},
		{"authorization.k8s.io", "subjectaccessreviews", true},
		{"", "users", true},
		{"", "groups", true},
		{"authentication.k8s.io", "userextras/scopes", true},
		{"", "serviceaccounts", false},
		{"", "pods", false},
		{"", "pods/exec", false},
		{"", "secrets", false},
		{"apps", "deployments", false},
		{"", "*", false},
		{"*", "nodes", false},
		{"example.com", "widgets", false},
		{"", "", false},
	} {
		assert.Equal(t, tt.want, isClusterScopedResource(runtime, tt.group, tt.resource), tt.group+"/"+tt.resource)
	}
}

func TestSubjectGrantsTo(t *testing.T) {
	group := func(name string) rbacv1.Subject { return rbacv1.Subject{Kind: "Group", Name: name} }
	user := func(name string) rbacv1.Subject { return rbacv1.Subject{Kind: "User", Name: name} }
	sa := func(ns, name string) rbacv1.Subject {
		return rbacv1.Subject{Kind: "ServiceAccount", Namespace: ns, Name: name}
	}

	// Synthetic: group membership as kube-apiserver's service account and
	// token authenticators assign it.
	tests := []struct {
		name              string
		subject           rbacv1.Subject
		kind, ns, idName  string
		fallbackNamespace string
		want              bool
	}{
		{name: "sa named", subject: sa("prod", "web"), kind: "ServiceAccount", ns: "prod", idName: "web", want: true},
		{name: "sa named via binding namespace", subject: sa("", "web"), kind: "ServiceAccount", ns: "prod", idName: "web", fallbackNamespace: "prod", want: true},
		{name: "sa in all service accounts", subject: group("system:serviceaccounts"), kind: "ServiceAccount", ns: "prod", idName: "web", want: true},
		{name: "sa in its namespace group", subject: group("system:serviceaccounts:prod"), kind: "ServiceAccount", ns: "prod", idName: "web", want: true},
		{name: "sa not in other namespace group", subject: group("system:serviceaccounts:dev"), kind: "ServiceAccount", ns: "prod", idName: "web", want: false},
		{name: "sa in authenticated", subject: group("system:authenticated"), kind: "ServiceAccount", ns: "prod", idName: "web", want: true},
		{name: "sa not in unauthenticated", subject: group("system:unauthenticated"), kind: "ServiceAccount", ns: "prod", idName: "web", want: false},
		{name: "sa not in masters", subject: group("system:masters"), kind: "ServiceAccount", ns: "prod", idName: "web", want: false},
		{name: "sa named by its username", subject: user("system:serviceaccount:prod:web"), kind: "ServiceAccount", ns: "prod", idName: "web", want: true},
		{name: "other sa username", subject: user("system:serviceaccount:prod:api"), kind: "ServiceAccount", ns: "prod", idName: "web", want: false},
		{name: "user in authenticated", subject: group("system:authenticated"), kind: "User", idName: "alice", want: true},
		{name: "user not in service accounts", subject: group("system:serviceaccounts"), kind: "User", idName: "alice", want: false},
		{name: "anonymous not in authenticated", subject: group("system:authenticated"), kind: "User", idName: "system:anonymous", want: false},
		{name: "anonymous in unauthenticated", subject: group("system:unauthenticated"), kind: "User", idName: "system:anonymous", want: true},
		{name: "sa username subject is the sa", subject: group("system:serviceaccounts:prod"), kind: "User", idName: "system:serviceaccount:prod:web", want: true},
		{name: "group matches only itself", subject: group("system:authenticated"), kind: "Group", idName: "ops", want: false},
		{name: "group named", subject: group("ops"), kind: "Group", idName: "ops", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, subjectGrantsTo(tt.subject, tt.kind, tt.ns, tt.idName, tt.fallbackNamespace))
		})
	}
}

func TestRbacSubjects_GroupBindings(t *testing.T) {
	// Synthetic: see testdata/rbac-group-bindings.yaml.
	k8sObj, err := NewResource(newManifestRuntime(t, "./testdata/rbac-group-bindings.yaml"), "k8s", nil)
	require.NoError(t, err)
	subjects := subjectsByKey(t, k8sObj.(*mqlK8s))

	app := subjects["ServiceAccount/team-a/app"]
	require.NotNil(t, app)
	assert.True(t, app.GetIsClusterAdmin().Data, "isClusterAdmin through system:serviceaccounts:team-a")
	assert.True(t, app.GetCanEscalatePrivileges().Data, "canEscalatePrivileges through system:authenticated")
	// The binding lists explain the predicates: they include group bindings.
	assert.ElementsMatch(t, []string{"team-a-admins", "authenticated-binders"}, bindingNames(t, app.GetClusterRoleBindings()))
	assert.ElementsMatch(t, []string{"named", "all-sa-secrets"}, bindingNames(t, app.GetRoleBindings()))

	carol := subjects["User//carol"]
	require.NotNil(t, carol)
	assert.False(t, carol.GetIsClusterAdmin().Data, "isClusterAdmin")
	assert.True(t, carol.GetCanEscalatePrivileges().Data, "canEscalatePrivileges through system:authenticated")
	assert.False(t, carol.GetCanReadSecrets().Data, "canReadSecrets: system:serviceaccounts does not hold users")
	assert.ElementsMatch(t, []string{"authenticated-binders"}, bindingNames(t, carol.GetClusterRoleBindings()))
	assert.ElementsMatch(t, []string{"named"}, bindingNames(t, carol.GetRoleBindings()))
}

func bindingNames(t *testing.T, bindings *plugin.TValue[[]any]) []string {
	t.Helper()
	require.NoError(t, bindings.Error)
	out := []string{}
	for _, b := range bindings.Data {
		switch b := b.(type) {
		case *mqlK8sRbacRolebinding:
			out = append(out, b.Name.Data)
		case *mqlK8sRbacClusterrolebinding:
			out = append(out, b.Name.Data)
		default:
			t.Fatalf("unexpected binding type %T", b)
		}
	}
	return out
}

// whoCanGrant renders a grant as "<subject key> via <binding kind>/<namespace>/<name> clusterWide=<bool>".
func whoCanGrant(t *testing.T, g *mqlK8sRbacWhoCanGrant) string {
	t.Helper()
	subject := g.GetSubject()
	require.NoError(t, subject.Error)
	crb, rb := g.GetClusterRoleBinding(), g.GetRoleBinding()
	require.NoError(t, crb.Error)
	require.NoError(t, rb.Error)
	var binding string
	switch {
	case crb.Data != nil && rb.Data == nil:
		assert.True(t, rb.IsNull(), "roleBinding of a ClusterRoleBinding grant is null")
		binding = "ClusterRoleBinding//" + crb.Data.Name.Data
	case rb.Data != nil && crb.Data == nil:
		assert.True(t, crb.IsNull(), "clusterRoleBinding of a RoleBinding grant is null")
		binding = "RoleBinding/" + rb.Data.Namespace.Data + "/" + rb.Data.Name.Data
	default:
		t.Fatalf("grant must reference exactly one binding")
	}
	return fmt.Sprintf("%s via %s clusterWide=%t", subjectKey(subject.Data), binding, g.GetClusterWide().Data)
}

func TestRbacWhoCan_Bindings(t *testing.T) {
	// Synthetic: see testdata/rbac-whocan-bindings.yaml; no cluster showed this.
	runtime := newManifestRuntime(t, "./testdata/rbac-whocan-bindings.yaml")
	query := func(namespace string) *mqlK8sRbacWhoCan {
		r, err := NewResource(runtime, "k8s.rbac.whoCan", map[string]*llx.RawData{
			"verb":      llx.StringData("get"),
			"resource":  llx.StringData("secrets"),
			"namespace": llx.StringData(namespace),
		})
		require.NoError(t, err)
		return r.(*mqlK8sRbacWhoCan)
	}
	grants := func(w *mqlK8sRbacWhoCan) []string {
		res := w.GetGrants()
		require.NoError(t, res.Error)
		out := []string{}
		for _, g := range res.Data {
			out = append(out, whoCanGrant(t, g.(*mqlK8sRbacWhoCanGrant)))
		}
		return out
	}
	carol, auditors, appSA := "User//carol", "Group//auditors", "ServiceAccount/team-a/app-sa"
	viaCRB := " via ClusterRoleBinding//crb-secrets clusterWide=true"
	viaRole := " via RoleBinding/team-a/rb-role-secrets clusterWide=false"
	viaClusterRole := " via RoleBinding/team-b/rb-cr-secrets clusterWide=false"

	// Every namespace: the ClusterRoleBinding, the RoleBinding to a Role, and
	// the RoleBinding to a ClusterRole. carol is listed twice in crb-secrets
	// but has one grant there, and a second grant through rb-cr-secrets.
	all := query("")
	assert.ElementsMatch(t, []string{"crb-secrets"}, bindingNames(t, all.GetClusterRoleBindings()))
	assert.ElementsMatch(t, []string{"rb-role-secrets", "rb-cr-secrets"}, bindingNames(t, all.GetRoleBindings()))
	assert.ElementsMatch(t, []string{
		carol + viaCRB, auditors + viaCRB, appSA + viaRole, appSA + viaClusterRole, carol + viaClusterRole,
	}, grants(all))
	// subjects is unchanged: each subject once.
	res := all.GetSubjects()
	require.NoError(t, res.Error)
	subjects := []string{}
	for _, s := range res.Data {
		subjects = append(subjects, subjectKey(s.(*mqlK8sRbacSubject)))
	}
	assert.ElementsMatch(t, []string{carol, auditors, appSA}, subjects)

	// The namespace selector narrows the RoleBindings, never the
	// ClusterRoleBindings.
	teamA := query("team-a")
	assert.ElementsMatch(t, []string{"crb-secrets"}, bindingNames(t, teamA.GetClusterRoleBindings()))
	assert.ElementsMatch(t, []string{"rb-role-secrets"}, bindingNames(t, teamA.GetRoleBindings()))
	assert.ElementsMatch(t, []string{carol + viaCRB, auditors + viaCRB, appSA + viaRole}, grants(teamA))

	teamB := query("team-b")
	assert.ElementsMatch(t, []string{"rb-cr-secrets"}, bindingNames(t, teamB.GetRoleBindings()))
	assert.ElementsMatch(t, []string{
		carol + viaCRB, auditors + viaCRB, appSA + viaClusterRole, carol + viaClusterRole,
	}, grants(teamB))

	// No RoleBinding in team-c grants the action: an empty list.
	none := query("team-c")
	assert.ElementsMatch(t, []string{"crb-secrets"}, bindingNames(t, none.GetClusterRoleBindings()))
	assert.Empty(t, bindingNames(t, none.GetRoleBindings()))
}
