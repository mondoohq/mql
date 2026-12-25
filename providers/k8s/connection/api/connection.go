// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/pkg/errors"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	admissionv1 "k8s.io/api/admission/v1"
	authorizationv1 "k8s.io/api/authorization/v1"
	v1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/version"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
	"k8s.io/client-go/util/homedir"
)

type Connection struct {
	plugin.Connection
	asset              *inventory.Asset
	d                  *resources.Discovery
	config             *rest.Config
	namespace          string
	nsFilter           shared.NamespaceFilter
	clientset          kubernetes.Interface
	currentClusterName string
	// kubeconfig is what the kubeconfig says about the cluster, nil in the
	// cluster
	kubeconfig *distro.Kubeconfig
	inCluster  bool
}

func NewConnection(id uint32, asset *inventory.Asset, discoveryCache *resources.DiscoveryCache) (shared.Connection, error) {
	// check if the user .kube/config file exists
	// NOTE: BuildConfigFromFlags falls back to cluster loading when .kube/config string is empty
	// therefore we want to only change the kubeconfig string when the file really exists
	var kubeconfigPath string

	// use KUBECONFIG as default
	// https://kubernetes.io/docs/tasks/access-application-cluster/configure-access-multiple-clusters/#set-the-kubeconfig-environment-variable
	kubeconfigPath = os.Getenv("KUBECONFIG")

	// if no config is set, try to load the default kubeconfig path if nothing was provided
	if kubeconfigPath == "" {
		if home := homedir.HomeDir(); home != "" {
			kubeconfigPathHome := filepath.Join(home, ".kube", "config")
			if _, err := os.Stat(kubeconfigPathHome); err == nil {
				kubeconfigPath = kubeconfigPathHome
			}
		}
	}

	// The requested context selects which cluster in the kubeconfig to talk to.
	// Without it every scan targets whatever current-context happens to be, while
	// still being reported under the requested name.
	contextName := ""
	if len(asset.Connections) > 0 {
		contextName = asset.Connections[0].Options[shared.OPTION_CONTEXT]
	}

	config, inCluster, err := buildConfigFromFlags("", kubeconfigPath, contextName)
	if err != nil {
		return nil, err
	}

	kubeConfig, err := (&clientcmd.ClientConfigLoadingRules{ExplicitPath: kubeconfigPath}).Load()
	if err != nil {
		return nil, err
	}

	// read the kubeconfig's cluster entry and credential plugin for the
	// distribution detection before the helpers below replace the plugin
	var kubeconfig *distro.Kubeconfig
	kubelogin := false
	if len(asset.Connections) > 0 {
		kubelogin, _ = strconv.ParseBool(asset.Connections[0].Options[shared.OPTION_KUBELOGIN])
	}
	if !inCluster {
		kubeconfig = kubeconfigInfo(kubeConfig, contextName, config, kubelogin)
	}

	// Identify the cluster and credential before the helpers below replace a
	// credential plugin with minted tokens, which differ on every mint.
	proxyURL := ""
	if !inCluster {
		proxyURL = clusterProxyURL(kubeConfig, contextName)
	}
	cacheKey := resources.CredentialKey(config,
		"kubelogin="+strconv.FormatBool(kubelogin), "proxy-url="+proxyURL)

	// Every asset of the scan connects on its own, but to the same cluster as the
	// same identity. The first connection authenticates and builds the clients,
	// the others share them, so a token is minted once per cluster instead of
	// once per asset.
	d, err := discoveryCache.Get(cacheKey, func() (*rest.Config, error) {
		if err := attemptKubeloginAuthFlow(asset, config); err != nil {
			return nil, err
		}
		if err := attemptGKEAuthFlow(config); err != nil {
			return nil, err
		}
		if err := attemptEKSAuthFlow(config); err != nil {
			return nil, err
		}

		// enable-client side throttling
		// avoids the cli warning: Waited for 1.000907542s due to client-side throttling, not priority and fairness
		config.QPS = 1000
		config.Burst = 1000
		return config, nil
	})
	if err != nil {
		return nil, err
	}
	log.Debug().Msg("loaded kubeconfig successfully")

	currentClusterName := ""
	selectedContext := kubeConfig.CurrentContext
	if contextName != "" {
		selectedContext = contextName
	}
	if ctx, ok := kubeConfig.Contexts[selectedContext]; ok {
		currentClusterName = ctx.Cluster
	} else {
		// right now we use the name of the first node to identify the cluster
		currentClusterName, err = d.FirstNodeName(context.Background())
		if err != nil {
			return nil, err
		}
	}

	res := Connection{
		Connection:         plugin.NewConnection(id, asset),
		asset:              asset,
		d:                  d,
		config:             d.Config,
		clientset:          d.Clientset,
		currentClusterName: currentClusterName,
		kubeconfig:         kubeconfig,
		inCluster:          inCluster,
	}

	// --namespaces accepts a comma-separated list of globs, and
	// --namespaces-exclude removes namespaces. Only a filter naming exactly one
	// namespace can be pushed down to the API server as a scoped list request;
	// anything else has to list across namespaces and filter the result.
	res.nsFilter, err = shared.NewNamespaceFilter(
		asset.Connections[0].Options[shared.OPTION_NAMESPACE],
		asset.Connections[0].Options[shared.OPTION_NAMESPACE_EXCLUDE],
	)
	if err != nil {
		return nil, err
	}
	if ns, ok := res.nsFilter.SingleNamespace(); ok {
		res.namespace = ns
	}

	return &res, nil
}

// buildConfigFromFlags we rebuild clientcmd.BuildConfigFromFlags to make sure we do not log warnings for every
// scan.
// It also reports whether the config is the in-cluster one.
func buildConfigFromFlags(masterUrl, kubeconfigPath string, context string) (*rest.Config, bool, error) {
	// An in-cluster config has no contexts to choose from, so falling back to it
	// would quietly ignore the requested one. Let the kubeconfig loader run and
	// report that the context is missing instead.
	if kubeconfigPath == "" && masterUrl == "" && context == "" {
		kubeconfig, err := rest.InClusterConfig()
		if err == nil {
			return kubeconfig, true, nil
		}
	}
	config, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(
		&clientcmd.ClientConfigLoadingRules{ExplicitPath: kubeconfigPath},
		&clientcmd.ConfigOverrides{ClusterInfo: clientcmdapi.Cluster{Server: masterUrl}, CurrentContext: context}).ClientConfig()
	return config, false, err
}

func (c *Connection) Runtime() string {
	return "k8s-cluster"
}

func (c *Connection) InventoryConfig() *inventory.Config {
	return c.asset.Connections[0]
}

// clusterProxyURL returns the proxy-url of the cluster that contextName, or the
// current context without one, selects. It is "" when the kubeconfig sets none or
// does not have the context or its cluster.
func clusterProxyURL(kubeConfig *clientcmdapi.Config, contextName string) string {
	if contextName == "" {
		contextName = kubeConfig.CurrentContext
	}
	kubeContext := kubeConfig.Contexts[contextName]
	if kubeContext == nil {
		return ""
	}
	cluster := kubeConfig.Clusters[kubeContext.Cluster]
	if cluster == nil {
		return ""
	}
	return cluster.ProxyURL
}

func (c *Connection) ClusterName() (string, error) {
	// right now we use the name of the first node to identify the cluster
	name, err := c.d.FirstNodeName(context.Background())
	if err != nil {
		return "", err
	}
	if name == "" {
		return "", fmt.Errorf("cannot determine cluster name")
	}
	return name, nil
}

func (c *Connection) Name() string {
	opts := c.asset.Connections[0].Options

	var clusterName string
	// the name is still a bit unreliable
	// see https://github.com/kubernetes/kubernetes/issues/44954
	if len(opts["context"]) > 0 {
		clusterName = opts["context"]
		log.Info().Str("cluster-name", clusterName).Msg("use cluster name from --context")
	} else {
		clusterName = ""

		// try to parse context from kubectl config
		if clusterName == "" && len(c.currentClusterName) > 0 {
			clusterName = c.currentClusterName
		}

		// fallback to first node name if we could not gather the name from kubeconfig
		if clusterName == "" {
			name, err := c.ClusterName()
			if err == nil {
				clusterName = name
				log.Info().Str("cluster-name", clusterName).Msg("use cluster name from node name")
			}
		}

		clusterName = "K8s Cluster " + clusterName
	}
	return clusterName
}

func (c *Connection) Asset() *inventory.Asset {
	return c.asset
}

func (c *Connection) ServerVersion() *version.Info {
	return c.d.ServerVersion
}

func (c *Connection) SupportedResourceTypes() (*resources.ApiResourceIndex, error) {
	return c.d.SupportedResourceTypes()
}

func (c *Connection) Platform() *inventory.Platform {
	v := c.ServerVersion()
	d := c.Distro()
	return &inventory.Platform{
		Metadata:              d.PlatformMetadata(),
		Name:                  "k8s-cluster",
		Build:                 v.BuildDate,
		Version:               v.GitVersion,
		Arch:                  v.Platform,
		Family:                []string{"k8s"},
		Kind:                  "api",
		Runtime:               c.Runtime(),
		Title:                 "Kubernetes Cluster",
		TechnologyUrlSegments: []string{"k8s", "k8s-cluster"},
	}
}

func (c *Connection) BasePlatformId() (string, error) {
	return shared.IdPrefix, nil
}

func (c *Connection) AssetId() (string, error) {
	// we use "kube-system" namespace uid as identifier for the cluster
	// use the internal resources function to make sure we can get the right namespace
	result, err := c.resources("namespaces", "kube-system", "")
	if err != nil {
		return "", err
	}

	if len(result.Resources) != 1 {
		return "", errors.New("could not identify the k8s cluster")
	}

	resource := result.Resources[0]
	obj, err := meta.Accessor(resource)
	if err != nil {
		return "", err
	}

	uid := string(obj.GetUID())
	return shared.NewPlatformId(uid), nil
}

// Resources retrieves the cluster resources. If the connection has a global namespace set, then that's used
func (c *Connection) Resources(kind string, name string, namespace string) (*shared.ResourceResult, error) {
	// The connection namespace has precedence
	if c.namespace != "" {
		namespace = c.namespace
	}

	return c.resources(kind, name, namespace)
}

// resources retrieves the cluster resources
func (c *Connection) resources(kind string, name string, namespace string) (*shared.ResourceResult, error) {
	ctx := context.Background()
	allNs := false
	if len(namespace) == 0 {
		allNs = true
	}

	// discover api and resources that have a list method
	resTypes, err := c.d.SupportedResourceTypes()
	if err != nil {
		return nil, err
	}
	log.Debug().Msg("completed querying resource types")

	resType, err := resTypes.Lookup(kind)
	if err != nil {
		return nil, err
	}

	log.Debug().Msgf("fetch all %s resources", kind)
	objs, err := c.d.GetKindResources(ctx, *resType, namespace, allNs)
	if err != nil {
		return nil, err
	}
	log.Debug().Msgf("found %d resource objects", len(objs))

	objs, err = resources.FilterResource(resType, objs, name, namespace)
	if err != nil {
		return nil, err
	}

	// A multi-namespace or glob filter cannot be pushed into the list request,
	// so it is applied here. Cluster-scoped kinds have no namespace to match and
	// stay in scope, and a filter naming exactly one namespace was already
	// pushed down to the API server, so re-checking it would be redundant.
	if resType.Resource.Namespaced && !c.nsFilter.IsEmpty() && c.namespace == "" {
		filtered := make([]runtime.Object, 0, len(objs))
		for i := range objs {
			obj, err := meta.Accessor(objs[i])
			if err != nil {
				// dropping it silently would look identical to the filter
				// simply not matching, which is the bug this block fixes
				log.Warn().Err(err).Str("kind", kind).
					Msg("skipping object: cannot read metadata to match the namespace filter")
				continue
			}
			if c.nsFilter.Matches(obj.GetNamespace()) {
				filtered = append(filtered, objs[i])
			}
		}
		objs = filtered
	}

	return &shared.ResourceResult{
		Name:         name,
		Kind:         kind,
		ResourceType: resType,
		Resources:    objs,
		Namespace:    namespace,
		AllNs:        allNs,
	}, err
}

// NamespaceScoped reports whether Resources leaves out some namespaces.
func (c *Connection) NamespaceScoped() bool {
	return c.namespace != "" || !c.nsFilter.IsEmpty()
}

// AllNamespacesResources lists the objects of the kind in every namespace,
// ignoring the namespace scope. Namespace-scoped RBAC refuses such a list.
func (c *Connection) AllNamespacesResources(kind string) (*shared.ResourceResult, error) {
	resTypes, err := c.d.SupportedResourceTypes()
	if err != nil {
		return nil, err
	}
	resType, err := resTypes.Lookup(kind)
	if err != nil {
		return nil, err
	}
	objs, err := c.d.GetKindResources(context.Background(), *resType, "", true)
	if err != nil {
		return nil, err
	}
	return &shared.ResourceResult{
		Kind:         kind,
		ResourceType: resType,
		Resources:    objs,
		AllNs:        true,
	}, nil
}

// ListRefusal returns the classified error of the most recent cluster-wide list
// of the kind when the API server refused it, and nil otherwise.
func (c *Connection) ListRefusal(kind string) error {
	resTypes, err := c.d.SupportedResourceTypes()
	if err != nil {
		return nil
	}
	resType, err := resTypes.Lookup(kind)
	if err != nil {
		return nil
	}
	return c.d.ListRefusal(*resType)
}

func (c *Connection) AdmissionReviews() ([]admissionv1.AdmissionReview, error) {
	return []admissionv1.AdmissionReview{}, nil
}

// SubjectAccessAllowed asks the API server, authoritatively, whether the given
// subject may perform verb on the (group, resource, name) in namespace. It
// returns the decision and the authorizer's reason. This folds in aggregated
// ClusterRoles, group bindings, and built-in roles that a static rule analysis
// cannot reconstruct. subjectKind is "User", "Group" or "ServiceAccount"; empty
// infers it from the subject (see SubjectAccessIdentity).
func (c *Connection) SubjectAccessAllowed(ctx context.Context, subject, subjectKind, namespace, verb, group, resource, name string) (bool, string, error) {
	return subjectAccessAllowed(ctx, c.clientset, subject, subjectKind, namespace, verb, group, resource, name)
}

// subjectAccessAllowed runs a SubjectAccessReview against the given client. It is
// split out from the connection method so it can be tested with a fake clientset.
func subjectAccessAllowed(ctx context.Context, client kubernetes.Interface, subject, subjectKind, namespace, verb, group, resource, name string) (bool, string, error) {
	user, groups, err := SubjectAccessIdentity(subject, subjectKind)
	if err != nil {
		return false, "", err
	}
	sar := &authorizationv1.SubjectAccessReview{
		Spec: authorizationv1.SubjectAccessReviewSpec{
			User:   user,
			Groups: groups,
			ResourceAttributes: &authorizationv1.ResourceAttributes{
				Namespace: namespace,
				Verb:      verb,
				Group:     group,
				Resource:  resource,
				Name:      name,
			},
		},
	}
	res, err := client.AuthorizationV1().SubjectAccessReviews().Create(ctx, sar, metav1.CreateOptions{})
	if err != nil {
		return false, "", err
	}
	return res.Status.Allowed, res.Status.Reason, nil
}

const (
	groupAuthenticated   = "system:authenticated"
	groupUnauthenticated = "system:unauthenticated"
	groupServiceAccounts = "system:serviceaccounts"
	groupNodes           = "system:nodes"
	userAnonymous        = "system:anonymous"
	saUserPrefix         = "system:serviceaccount:"
	saGroupPrefix        = "system:serviceaccounts:"
	nodeUserPrefix       = "system:node:"
	bootstrapGroupPrefix = "system:bootstrappers:"
)

// builtinGroups are group names Kubernetes itself assigns or binds and that are
// never usernames. A subject given without a kind that matches one is reviewed
// as a group.
var builtinGroups = map[string]struct{}{
	"system:masters":       {},
	"system:monitoring":    {},
	"system:bootstrappers": {},
	groupAuthenticated:     {},
	groupUnauthenticated:   {},
	groupServiceAccounts:   {},
	groupNodes:             {},
}

// SubjectAccessIdentity maps a subject to the user and groups of a
// SubjectAccessReview. The authorizer evaluates exactly the identity in the
// request and adds nothing, so a request without groups describes a user in no
// group, and every grant through a group binding reads as denied. The groups
// returned are the ones the API server's authenticators attach to that
// identity: system:authenticated for every authenticated user, the
// system:serviceaccounts groups for a service account, system:nodes for a node,
// and system:unauthenticated for system:anonymous.
//
// kind is the RBAC subject kind ("User", "Group" or "ServiceAccount"). Empty
// infers it: "system:serviceaccount:<ns>:<name>" is a service account, a
// built-in group name (system:masters, system:serviceaccounts:<ns>, ...) is a
// group, and anything else is a user. A custom group, such as one from an OIDC
// claim, cannot be told apart from a username and needs kind "Group". A
// ServiceAccount subject is the full username or "<ns>:<name>".
func SubjectAccessIdentity(subject, kind string) (string, []string, error) {
	if subject == "" {
		return "", nil, errors.New("subject is required")
	}
	switch kind {
	case "":
		if strings.HasPrefix(subject, saUserPrefix) {
			return serviceAccountIdentity(strings.TrimPrefix(subject, saUserPrefix))
		}
		if isBuiltinGroup(subject) {
			return "", []string{subject}, nil
		}
		return subject, userGroups(subject), nil
	case "User":
		return subject, userGroups(subject), nil
	case "Group":
		return "", []string{subject}, nil
	case "ServiceAccount":
		return serviceAccountIdentity(strings.TrimPrefix(subject, saUserPrefix))
	default:
		return "", nil, fmt.Errorf("unsupported subject kind %q, expected User, Group or ServiceAccount", kind)
	}
}

func isBuiltinGroup(name string) bool {
	if _, ok := builtinGroups[name]; ok {
		return true
	}
	return strings.HasPrefix(name, saGroupPrefix) || strings.HasPrefix(name, bootstrapGroupPrefix)
}

func userGroups(user string) []string {
	switch {
	case user == userAnonymous:
		return []string{groupUnauthenticated}
	case strings.HasPrefix(user, nodeUserPrefix):
		return []string{groupNodes, groupAuthenticated}
	default:
		return []string{groupAuthenticated}
	}
}

// serviceAccountIdentity takes "<namespace>:<name>".
func serviceAccountIdentity(nsName string) (string, []string, error) {
	ns, name, ok := strings.Cut(nsName, ":")
	if !ok || ns == "" || name == "" || strings.Contains(name, ":") {
		return "", nil, fmt.Errorf("service account subject must be system:serviceaccount:<namespace>:<name> or <namespace>:<name>, got %q", nsName)
	}
	return saUserPrefix + nsName, []string{groupServiceAccounts, saGroupPrefix + ns, groupAuthenticated}, nil
}

func (c *Connection) Namespace(name string) (*v1.Namespace, error) {
	ctx := context.Background()
	ns, err := c.clientset.CoreV1().Namespaces().Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	// needed because of https://web.archive.org/web/20201009041002/https://github.com/kubernetes/client-go/issues/861
	ns.SetGroupVersionKind(v1.SchemeGroupVersion.WithKind("Namespace"))
	return ns, err
}

func (c *Connection) Namespaces() ([]v1.Namespace, error) {
	ctx := context.Background()
	list, err := c.clientset.CoreV1().Namespaces().List(ctx, metav1.ListOptions{})
	if err != nil {
		return nil, err
	}
	// needed because of https://web.archive.org/web/20201009041002/https://github.com/kubernetes/client-go/issues/861
	for i := range list.Items {
		list.Items[i].SetGroupVersionKind(v1.SchemeGroupVersion.WithKind("Namespace"))
	}
	return list.Items, err
}

// APIServerEndpoint returns the TLS endpoint of the API server.
func (c *Connection) APIServerEndpoint() (shared.APIServerEndpoint, bool) {
	return apiServerEndpoint(c.config.Host, c.config.ServerName)
}

// apiServerEndpoint reads the TLS endpoint from a rest.Config host, which is
// a URL or a bare host[:port], and the configured TLS server name. A bare host
// is https, as client-go treats it; https without a port is 443. A plain http
// host has no TLS endpoint.
func apiServerEndpoint(host, serverName string) (shared.APIServerEndpoint, bool) {
	if !strings.Contains(host, "://") {
		host = "https://" + host
	}
	u, err := url.Parse(host)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return shared.APIServerEndpoint{}, false
	}
	port := int64(443)
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil {
			return shared.APIServerEndpoint{}, false
		}
		port = int64(n)
	}
	if serverName == "" && net.ParseIP(u.Hostname()) == nil {
		serverName = u.Hostname()
	}
	return shared.APIServerEndpoint{Host: u.Hostname(), Port: port, ServerName: serverName}, true
}

// GetRaw reads a path of the API server that is not an API resource, the way
// `kubectl get --raw` does.
func (c *Connection) GetRaw(ctx context.Context, path string) ([]byte, error) {
	return c.clientset.Discovery().RESTClient().Get().AbsPath(path).DoRaw(ctx)
}
