// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"io"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	k8sErrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/discovery"
	"k8s.io/client-go/discovery/cached/disk"
	"k8s.io/client-go/discovery/cached/memory"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	_ "k8s.io/client-go/plugin/pkg/client/auth" // https://web.archive.org/web/20250501223852/https://github.com/kubernetes/client-go/issues/242
	"k8s.io/client-go/rest"
)

func NewDiscovery(restConfig *rest.Config) (*Discovery, error) {
	// hide deprecation warnings for go api
	// see https://kubernetes.io/blog/2020/09/03/warnings/#customize-client-handling
	rest.SetDefaultWarningHandler(
		rest.NewWarningWriter(io.Discard, rest.WarningWriterOptions{}),
	)

	dynClient, err := dynamic.NewForConfig(restConfig)
	if err != nil {
		return nil, errors.Wrap(err, "failed to construct dynamic client")
	}

	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, errors.Wrap(err, "could not create kubernetes clientset")
	}

	var cachedClient discovery.CachedDiscoveryInterface
	if os.Getenv("DEBUG") == "1" {
		cachedClient, err = disk.NewCachedDiscoveryClientForConfig(restConfig, ".cache/k8s", "", time.Hour)
		if err != nil {
			return nil, errors.Wrap(err, "failed to construct discovery client")
		}
	} else {
		dClient, err := discovery.NewDiscoveryClientForConfig(restConfig)
		if err != nil {
			return nil, errors.Wrap(err, "failed to construct discovery client")
		}
		cachedClient = memory.NewMemCacheClient(dClient)
	}

	// Always request fresh data from the server
	cachedClient.Invalidate()
	serverVersion, err := cachedClient.ServerVersion()
	if err != nil {
		return nil, err
	}

	return &Discovery{
		Config:          restConfig,
		Clientset:       clientset,
		discoveryClient: cachedClient,
		dynClient:       dynClient,
		ServerVersion:   serverVersion,
	}, nil
}

type Discovery struct {
	// Config is the authenticated client configuration and Clientset a client
	// built from it. Connections share both and must not change them.
	Config    *rest.Config
	Clientset kubernetes.Interface

	dynClient       dynamic.Interface
	discoveryClient discovery.CachedDiscoveryInterface
	ServerVersion   *version.Info

	distroOnce sync.Once
	distro     *distro.Result

	firstNodeMu sync.Mutex
	firstNode   string

	// refusedLists maps the schema.GroupVersionResource of every kind whose
	// last cluster-wide list was refused to the classified error.
	refusedLists sync.Map
}

// ListRefusal returns the classified error of the most recent cluster-wide list
// of apiRes when the API server refused it, and nil otherwise.
func (d *Discovery) ListRefusal(apiRes ApiResource) error {
	if err, ok := d.refusedLists.Load(apiRes.GroupVersionResource()); ok {
		return err.(error)
	}
	return nil
}

// FirstNodeName returns the name of the cluster's first node, "" when it has
// none. The name is read once: in a cluster each connection asks for it, and
// there is one connection per asset.
func (d *Discovery) FirstNodeName(ctx context.Context) (string, error) {
	d.firstNodeMu.Lock()
	defer d.firstNodeMu.Unlock()
	if d.firstNode != "" {
		return d.firstNode, nil
	}
	nodes, err := d.Clientset.CoreV1().Nodes().List(ctx, metav1.ListOptions{Limit: 1})
	if err != nil {
		return "", err
	}
	if len(nodes.Items) > 0 {
		d.firstNode = nodes.Items[0].GetName()
	}
	return d.firstNode, nil
}

// Distro returns the cluster's distribution, detected once per API server by
// detect.
func (d *Discovery) Distro(detect func() *distro.Result) *distro.Result {
	d.distroOnce.Do(func() {
		d.distro = detect()
	})
	return d.distro
}

func (d *Discovery) SupportedResourceTypes() (*ApiResourceIndex, error) {
	log.Debug().Msg("query api resource types")
	resList, err := d.discoveryClient.ServerPreferredResources()
	if err != nil {
		if discovery.IsGroupDiscoveryFailedError(err) {
			log.Debug().Err(err).Msg("one or more kubernetes API groups fail to load")
		} else {
			return nil, errors.Wrap(err, "failed to fetch api resource types from kubernetes")
		}
	}
	log.Debug().Msgf("found %d api resource types", len(resList))

	return ResourceIndex(resList)
}

func (d *Discovery) GetAllResources(ctx context.Context, resTypes *ApiResourceIndex, ns string, allNs bool) ([]runtime.Object, error) {
	apis := resTypes.Resources()
	log.Debug().Msgf("query %d api resources concurrently", len(apis))

	var out []runtime.Object
	var mu sync.Mutex
	var wg sync.WaitGroup

	var collectErr error
	for _, api := range apis {
		wg.Add(1)
		go func(a ApiResource) {
			defer wg.Done()
			log.Debug().Msgf("query api resources: %s", a.GroupVersionResource())
			v, err := d.GetKindResources(ctx, a, ns, allNs)
			if err != nil {
				log.Debug().Msgf("query api resources error: %s, error=%v", a.GroupVersionResource(), err)
				// Keep the first failure so later goroutines cannot overwrite
				// it, and take the lock: this shares `mu` with `out` below, so
				// an unguarded write here is a data race.
				mu.Lock()
				if collectErr == nil {
					collectErr = err
				}
				mu.Unlock()
				return
			}
			mu.Lock()
			out = append(out, v...)
			mu.Unlock()
			log.Debug().Msgf("query api resources done: %s, found %d resources", a.GroupVersionResource(), len(v))
		}(api)
	}

	log.Debug().Msg("waiting for all queries to return")
	wg.Wait()
	log.Debug().Msgf("query api resources completed: objects=%d, error=%v", len(out), collectErr)
	return out, collectErr
}

func (d *Discovery) GetKindResources(ctx context.Context, apiRes ApiResource, ns string, allNs bool) ([]runtime.Object, error) {
	var out []runtime.Object
	clusterWide := allNs || !apiRes.Resource.Namespaced
	refused := false

	var next string
	for {
		var intf dynamic.ResourceInterface
		nintf := d.dynClient.Resource(apiRes.GroupVersionResource())
		log.Debug().Msgf("query resources for %s (namespaced: %t)", apiRes.Resource.Name, apiRes.Resource.Namespaced)
		if apiRes.Resource.Namespaced && !allNs {
			intf = nintf.Namespace(ns)
		} else {
			intf = nintf
		}
		resp, err := intf.List(ctx, metav1.ListOptions{
			Limit:    250,
			Continue: next,
		})
		if err != nil {
			// A missing permission for a resource type is expected (the user's
			// RBAC may not cover every discovered kind), so swallow it and skip
			// this kind. Any other error (throttling, a transient API-server
			// failure, an expired continue token mid-pagination) must propagate
			// rather than silently truncate the result set to an empty/partial
			// list that looks like "this kind has no objects".
			if k8sErrors.IsForbidden(err) || k8sErrors.IsUnauthorized(err) {
				// Under ADR 046 a refusal is an error that carries its kind,
				// never an empty list: "no secrets" and "may not list
				// secrets" are different answers. A list cut short by a
				// refusal is not returned either, since a partial list reads
				// as the complete one.
				refused = true
				if clusterWide {
					d.refusedLists.Store(apiRes.GroupVersionResource(), ClassifyListRefusal(err, apiRes))
				}
				if plugin.StructuredErrors() {
					return nil, ClassifyListRefusal(err, apiRes)
				}
				// On the first page this simply means "no access to this kind",
				// and we return an empty list. If it happens mid-pagination
				// (e.g. a token rotates during a long list), the results already
				// in `out` are partial, so warn that this kind may be incomplete
				// rather than silently returning a truncated set.
				if len(out) > 0 {
					log.Warn().Err(err).Msgf("lost permission mid-pagination for %v; returning %d partial results", apiRes.GroupVersionResource(), len(out))
				} else {
					log.Debug().Err(err).Msgf("no permission to fetch resources for: %v", apiRes.GroupVersionResource())
				}
				break
			}
			return out, errors.Wrapf(err, "could not fetch resources for %v", apiRes.GroupVersionResource())
		}

		out = append(out, UnstructuredListToObjectList(resp.Items)...)

		next = resp.GetContinue()
		if next == "" {
			break
		}
	}
	if clusterWide && !refused {
		d.refusedLists.Delete(apiRes.GroupVersionResource())
	}
	return out, nil
}

// ClassifyListRefusal turns a refused list of apiRes into its ADR 046 kind. A
// 401 means the credential itself was rejected, so every later call on the
// asset fails the same way and the error is scoped to the asset. A 403 names
// the RBAC permission that was missing, in the form `kubectl auth can-i`
// takes ("list deployments.apps", "list secrets").
func ClassifyListRefusal(err error, apiRes ApiResource) error {
	if k8sErrors.IsUnauthorized(err) {
		return llx.Unauthenticated(err, llx.WithScope(llx.ErrorScope_ERROR_SCOPE_ASSET, ""))
	}
	return llx.Forbidden(err, llx.WithPermissions(listPermission(apiRes)))
}

func listPermission(apiRes ApiResource) string {
	gvr := apiRes.GroupVersionResource()
	if gvr.Group == "" {
		return "list " + gvr.Resource
	}
	return "list " + gvr.Resource + "." + gvr.Group
}

func contains(v []string, s string) bool {
	return slices.Contains(v, s)
}
