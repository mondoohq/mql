// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strings"
	"sync"

	"github.com/cosi-project/runtime/pkg/resource"
	"github.com/cosi-project/runtime/pkg/resource/meta/spec"
	"github.com/cosi-project/runtime/pkg/state"
	"github.com/siderolabs/talos/pkg/machinery/client"
	clientconfig "github.com/siderolabs/talos/pkg/machinery/client/config"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.yaml.in/yaml/v4"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const (
	// OptionTalosconfig is the path of the talosconfig file. Without it, the
	// client reads TALOSCONFIG, then ~/.talos/config.
	OptionTalosconfig = "talosconfig"
	// OptionContext is the talosconfig context to use instead of its current one.
	OptionContext = "context"
	// OptionEndpoints is a comma-separated list of endpoints that replaces the
	// context's endpoints.
	OptionEndpoints = "endpoints"
	// OptionNode is the node the requests go to, through the endpoints. Without
	// it, the context's first node, else the first endpoint.
	OptionNode = "node"
)

// ErrNeedsAdmin is returned when the Talos API refuses a call that only the
// os:admin role may make, such as a file read or a sensitive resource.
var ErrNeedsAdmin = errors.New("the Talos API serves this only to the os:admin role")

type TalosConnection struct {
	plugin.Connection
	Conf   *inventory.Config
	asset  *inventory.Asset
	client *client.Client
	node   string

	sensitiveMu sync.Mutex
	// sensitive records, for each resolved resource type, whether its
	// definition marks it sensitive.
	sensitive map[resource.Type]bool
}

func NewTalosConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*TalosConnection, error) {
	conn := &TalosConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}
	if conf.Options == nil {
		conf.Options = map[string]string{}
	}

	cfg, err := openTalosconfig(conf.Options[OptionTalosconfig])
	if err != nil {
		return nil, fmt.Errorf("talos: failed to read the talosconfig: %w", err)
	}
	opts := []client.OptionFunc{client.WithConfig(cfg)}
	name := conf.Options[OptionContext]
	if name != "" {
		opts = append(opts, client.WithContextName(name))
	}
	var endpoints []string
	if list := conf.Options[OptionEndpoints]; list != "" {
		for _, e := range strings.Split(list, ",") {
			if e = strings.TrimSpace(e); e != "" {
				endpoints = append(endpoints, e)
			}
		}
		opts = append(opts, client.WithEndpoints(endpoints...))
	}
	if err := checkContext(cfg, name, len(endpoints) > 0); err != nil {
		return nil, err
	}

	c, err := client.New(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("talos: %w", err)
	}
	conn.client = c

	conn.node = conf.Options[OptionNode]
	if conn.node == "" {
		conn.node = conf.Host
	}
	cfgCtx := c.GetConfigContext()
	if conn.node == "" && cfgCtx != nil && len(cfgCtx.Nodes) > 0 {
		conn.node = cfgCtx.Nodes[0]
	}
	if conn.node == "" && len(endpoints) > 0 {
		conn.node = endpointHost(endpoints[0])
	}
	if conn.node == "" && cfgCtx != nil && len(cfgCtx.Endpoints) > 0 {
		conn.node = endpointHost(cfgCtx.Endpoints[0])
	}
	if conn.node == "" {
		c.Close() //nolint:errcheck
		return nil, errors.New("talos: no node to connect to: pass one, or set nodes or endpoints in the talosconfig context")
	}

	return conn, nil
}

// openTalosconfig reads the talosconfig at path. Without a path it reads the
// first of the client's default files that exists: TALOSCONFIG, then
// ~/.talos/config, then the service account's. It returns an empty talosconfig
// when none does. clientconfig.Open writes an empty file where it finds none,
// and connecting must not write to the machine it runs on, so Open is only
// called for a file that exists.
func openTalosconfig(path string) (*clientconfig.Config, error) {
	if path != "" {
		if _, err := os.Stat(path); err != nil {
			return nil, err
		}
		return clientconfig.Open(path)
	}
	paths, err := clientconfig.GetDefaultPaths()
	if err != nil {
		return nil, err
	}
	for _, p := range paths {
		if _, err := os.Stat(p.Path); err == nil {
			return clientconfig.Open(p.Path)
		}
	}
	return &clientconfig.Config{}, nil
}

// checkContext reports a context the talosconfig does not have. The Talos
// client only says "failed to determine endpoints" for it. With endpoints
// passed, a missing current context is no error: the endpoints replace it.
func checkContext(cfg *clientconfig.Config, name string, haveEndpoints bool) error {
	if name != "" {
		if _, ok := cfg.Contexts[name]; !ok {
			return fmt.Errorf("talos: context %q not found in the talosconfig%s", name, contextList(cfg))
		}
		return nil
	}
	if haveEndpoints {
		return nil
	}
	if len(cfg.Contexts) == 0 {
		return errors.New("talos: the talosconfig has no contexts: pass --talosconfig, or --endpoints and --node")
	}
	if _, ok := cfg.Contexts[cfg.Context]; !ok {
		return fmt.Errorf("talos: the talosconfig's current context %q is not one of its contexts, pass --context%s", cfg.Context, contextList(cfg))
	}
	return nil
}

func contextList(cfg *clientconfig.Config) string {
	if len(cfg.Contexts) == 0 {
		return ", which has no contexts"
	}
	names := make([]string, 0, len(cfg.Contexts))
	for n := range cfg.Contexts {
		names = append(names, n)
	}
	slices.Sort(names)
	return " (it has: " + strings.Join(names, ", ") + ")"
}

// endpointHost returns an endpoint without its port, so it can name the node:
// "10.5.0.2:50000" is "10.5.0.2", "[fd00::2]:50000" is "fd00::2". An endpoint
// without a port is returned as is, an IPv6 one without its brackets.
func endpointHost(endpoint string) string {
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		return host
	}
	return strings.TrimSuffix(strings.TrimPrefix(endpoint, "["), "]")
}

func (c *TalosConnection) Name() string {
	return "talos"
}

func (c *TalosConnection) Asset() *inventory.Asset {
	return c.asset
}

// Close closes the gRPC connection to the Talos API. The plugin runtime calls
// it when the connection is no longer used (plugin.Closer).
func (c *TalosConnection) Close() {
	if c.client != nil {
		c.client.Close() //nolint:errcheck
	}
}

// Node is the node every request goes to.
func (c *TalosConnection) Node() string {
	return c.node
}

// ctx targets the connection's node, so a request goes to it through the
// endpoints and never fans out to several nodes.
func (c *TalosConnection) ctx() context.Context {
	return client.WithNode(context.Background(), c.node)
}

// Version returns the node's Talos version.
func (c *TalosConnection) Version() (*Version, error) {
	resp, err := c.client.Version(c.ctx())
	if err != nil {
		return nil, wrap(err)
	}
	for _, m := range resp.GetMessages() {
		v := m.GetVersion()
		if v == nil {
			continue
		}
		return &Version{
			Tag:       v.GetTag(),
			Sha:       v.GetSha(),
			GoVersion: v.GetGoVersion(),
			OS:        v.GetOs(),
			Arch:      v.GetArch(),
		}, nil
	}
	return nil, errors.New("talos: the node returned no version")
}

// Version is the node's Talos version.
type Version struct {
	Tag       string
	Sha       string
	GoVersion string
	OS        string
	Arch      string
}

// ResolveType resolves a resource type or alias, as `talosctl get` does, to
// its full type and default namespace.
func (c *TalosConnection) ResolveType(typ string) (resource.Type, resource.Namespace, error) {
	var ns resource.Namespace
	rd, err := c.client.ResolveResourceKind(c.ctx(), &ns, typ)
	if err != nil {
		return "", "", wrap(err)
	}
	def := rd.TypedSpec()
	if ns == "" {
		ns = def.DefaultNamespace
	}
	c.sensitiveMu.Lock()
	if c.sensitive == nil {
		c.sensitive = map[resource.Type]bool{}
	}
	c.sensitive[def.Type] = IsSensitive(def)
	c.sensitiveMu.Unlock()
	return def.Type, ns, nil
}

// IsSensitive reports whether a resource definition marks its resources as
// secret, such as the CA keys and tokens of OSRootSecrets.secrets.talos.dev.
func IsSensitive(def *spec.ResourceDefinitionSpec) bool {
	return def != nil && def.Sensitivity == spec.Sensitive
}

// Sensitive reports whether resources of the type are secret. It resolves the
// type when ResolveType has not seen it yet.
func (c *TalosConnection) Sensitive(typ resource.Type) (bool, error) {
	c.sensitiveMu.Lock()
	s, ok := c.sensitive[typ]
	c.sensitiveMu.Unlock()
	if ok {
		return s, nil
	}
	resolved, _, err := c.ResolveType(typ)
	if err != nil {
		return false, err
	}
	c.sensitiveMu.Lock()
	defer c.sensitiveMu.Unlock()
	return c.sensitive[resolved], nil
}

// List returns every resource of the type in the namespace.
func (c *TalosConnection) List(ns resource.Namespace, typ resource.Type) ([]resource.Resource, error) {
	list, err := c.client.COSI.List(c.ctx(), resource.NewMetadata(ns, typ, "", resource.VersionUndefined),
		state.WithListUnmarshalOptions(state.WithSkipProtobufUnmarshal()))
	if err != nil {
		return nil, wrap(err)
	}
	return list.Items, nil
}

// Get returns one resource.
func (c *TalosConnection) Get(ns resource.Namespace, typ resource.Type, id resource.ID) (resource.Resource, error) {
	r, err := c.client.COSI.Get(c.ctx(), resource.NewMetadata(ns, typ, id, resource.VersionUndefined),
		state.WithGetUnmarshalOptions(state.WithSkipProtobufUnmarshal()))
	if err != nil {
		return nil, wrap(err)
	}
	return r, nil
}

// ReadFile reads a file on the node, which only the os:admin role may do.
func (c *TalosConnection) ReadFile(path string) ([]byte, error) {
	r, err := c.client.Read(c.ctx(), path)
	if err != nil {
		return nil, wrap(err)
	}
	defer r.Close() //nolint:errcheck
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, wrap(err)
	}
	return data, nil
}

// IsNotFound reports whether the Talos API has no such resource. It reads
// the error's kind, never its message.
func IsNotFound(err error) bool {
	return err != nil && (state.IsNotFoundError(err) || status.Code(err) == codes.NotFound)
}

// wrap classifies a failed Talos API call by its gRPC status code (ADR 046).
// A refusal (PermissionDenied) is ErrNeedsAdmin and Forbidden, naming the
// os:admin role. Only the code decides, so a transport error is never taken
// for a refusal. A not-found answer is returned as is: the caller knows
// whether it means that there is none.
func wrap(err error) error {
	if err == nil {
		return nil
	}
	if status.Code(err) == codes.PermissionDenied {
		return llx.Forbidden(fmt.Errorf("%w: %w", ErrNeedsAdmin, err), llx.WithPermissions("os:admin"))
	}
	if IsNotFound(err) {
		return err
	}
	return plugin.ClassifyGRPC(fmt.Errorf("talos: %w", err))
}

// NodeID returns the node's identity, which Talos generates once and keeps
// across reboots (cluster.Identity, the ID discovery uses).
func (c *TalosConnection) NodeID() (string, error) {
	r, err := c.Get("cluster", "Identities.cluster.talos.dev", "local")
	if err != nil {
		return "", err
	}
	spec, err := Spec(r)
	if err != nil {
		return "", err
	}
	id, _ := spec["nodeId"].(string)
	if id == "" {
		return "", errors.New("talos: the node has no identity")
	}
	return id, nil
}

// Hostname returns the node's hostname, or "" when it has none yet.
func (c *TalosConnection) Hostname() string {
	r, err := c.Get("network", "HostnameStatuses.net.talos.dev", "hostname")
	if err != nil {
		return ""
	}
	spec, err := Spec(r)
	if err != nil {
		return ""
	}
	hostname, _ := spec["hostname"].(string)
	return hostname
}

// Spec returns a resource's spec as a dict, as `talosctl get -o yaml` shows it.
func Spec(r resource.Resource) (map[string]any, error) {
	m, err := Marshal(r)
	if err != nil {
		return nil, err
	}
	spec, _ := m["spec"].(map[string]any)
	return spec, nil
}

// Marshal returns a resource as a dict with its metadata and spec.
func Marshal(r resource.Resource) (map[string]any, error) {
	out, err := resource.MarshalYAML(r)
	if err != nil {
		return nil, err
	}
	data, err := yaml.Marshal(out)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return m, nil
}
