// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	corev1 "k8s.io/api/core/v1"
)

// tokenSecretAccountKey returns the namespace/name of the service account a
// token Secret names in its kubernetes.io/service-account.name annotation, or
// "" when the Secret is not a token or names no account.
func tokenSecretAccountKey(s *corev1.Secret) string {
	if s == nil || s.Type != corev1.SecretTypeServiceAccountToken {
		return ""
	}
	name := s.Annotations[corev1.ServiceAccountNameKey]
	if name == "" {
		return ""
	}
	return s.Namespace + "/" + name
}

// tokenSecretMatchesAccount reports whether a token Secret authenticates as
// sa: it names the account, and its kubernetes.io/service-account.uid
// annotation, when set, carries the account's uid. A uid that differs belongs
// to an earlier account of the same name, and its token no longer validates.
func tokenSecretMatchesAccount(s *corev1.Secret, sa *corev1.ServiceAccount) bool {
	if sa == nil || tokenSecretAccountKey(s) != sa.Namespace+"/"+sa.Name {
		return false
	}
	uid := s.Annotations[corev1.ServiceAccountUIDKey]
	return uid == "" || uid == string(sa.UID)
}

// serviceAccountSecretKeys returns the namespace/name of every Secret the
// account lists in secrets or imagePullSecrets.
func serviceAccountSecretKeys(sa *mqlK8sServiceaccount) []string {
	if sa.obj == nil {
		return nil
	}
	keys := make([]string, 0, len(sa.obj.Secrets)+len(sa.obj.ImagePullSecrets))
	for _, ref := range sa.obj.Secrets {
		if ref.Name != "" {
			keys = append(keys, sa.obj.Namespace+"/"+ref.Name)
		}
	}
	for _, ref := range sa.obj.ImagePullSecrets {
		if ref.Name != "" {
			keys = append(keys, sa.obj.Namespace+"/"+ref.Name)
		}
	}
	return keys
}

func serviceAccountsByNamespacedName(cluster *mqlK8s) (map[string]*mqlK8sServiceaccount, error) {
	return cachedIndex(cluster, "serviceAccountsByNamespacedName", func() (map[string]*mqlK8sServiceaccount, error) {
		list := cluster.GetServiceaccounts()
		if list.Error != nil {
			return nil, list.Error
		}
		out := make(map[string]*mqlK8sServiceaccount, len(list.Data))
		for _, x := range list.Data {
			if sa, ok := x.(*mqlK8sServiceaccount); ok {
				out[sa.Namespace.Data+"/"+sa.Name.Data] = sa
			}
		}
		return out, nil
	})
}

func serviceAccountsBySecret(cluster *mqlK8s) (map[string][]any, error) {
	return cachedIndex(cluster, "serviceAccountsBySecret", func() (map[string][]any, error) {
		list := cluster.GetServiceaccounts()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, serviceAccountSecretKeys), nil
	})
}

func tokenSecretsByServiceAccount(cluster *mqlK8s) (map[string][]any, error) {
	return cachedIndex(cluster, "tokenSecretsByServiceAccount", func() (map[string][]any, error) {
		list := cluster.GetSecrets()
		if list.Error != nil {
			return nil, list.Error
		}
		return groupBy(list.Data, func(s *mqlK8sSecret) []string {
			if key := tokenSecretAccountKey(s.obj); key != "" {
				return []string{key}
			}
			return nil
		}), nil
	})
}

// tokenSecrets returns the token Secrets that authenticate as this account,
// whether or not the account lists them in secrets.
func (k *mqlK8sServiceaccount) tokenSecrets() ([]any, error) {
	cluster, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := tokenSecretsByServiceAccount(cluster)
	if err != nil {
		return nil, err
	}
	out := []any{}
	for _, x := range idx[k.Namespace.Data+"/"+k.Name.Data] {
		if s, ok := x.(*mqlK8sSecret); ok && tokenSecretMatchesAccount(s.obj, k.obj) {
			out = append(out, s)
		}
	}
	return out, nil
}

// serviceAccount returns the account a token Secret authenticates as, or null.
func (k *mqlK8sSecret) serviceAccount() (*mqlK8sServiceaccount, error) {
	sa, err := k.tokenAccount()
	if err != nil {
		return nil, err
	}
	if sa == nil {
		k.ServiceAccount.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return sa, nil
}

// tokenAccount looks up the account a token Secret authenticates as, or nil.
func (k *mqlK8sSecret) tokenAccount() (*mqlK8sServiceaccount, error) {
	key := tokenSecretAccountKey(k.obj)
	if key == "" {
		return nil, nil
	}
	cluster, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := serviceAccountsByNamespacedName(cluster)
	if err != nil {
		return nil, err
	}
	sa, ok := idx[key]
	if !ok || !tokenSecretMatchesAccount(k.obj, sa.obj) {
		return nil, nil
	}
	return sa, nil
}

// serviceAccounts returns the accounts that list this Secret in secrets or
// imagePullSecrets.
func (k *mqlK8sSecret) serviceAccounts() ([]any, error) {
	cluster, err := k8sRoot(k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	idx, err := serviceAccountsBySecret(cluster)
	if err != nil {
		return nil, err
	}
	return indexLookup(idx, k.Namespace.Data+"/"+k.Name.Data), nil
}
