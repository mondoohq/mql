// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"
	"sync/atomic"

	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
)

type mqlK8sInternal struct {
	lock                  sync.Mutex
	nodesByName           map[string]*mqlK8sNode
	serviceAccountsByName map[string]*mqlK8sServiceaccount
	// indexes holds the traversal indexes built by cachedIndex, by name.
	indexes sync.Map
	// allNamespaces marks the root k8sAllNamespacesRoot returns, whose lists
	// of the kinds a Gateway's relationships read cross the connection's
	// namespace scope.
	allNamespaces atomic.Bool
}

func (k *mqlK8s) serverVersion() (any, error) {
	kt, err := k8sProvider(k.MqlRuntime.Connection)
	if err != nil {
		return nil, err
	}

	return convert.JsonToDict(kt.ServerVersion())
}
