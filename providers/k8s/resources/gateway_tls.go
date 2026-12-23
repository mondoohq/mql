// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/types"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"
)

type mqlK8sGatewayTlsListenerInternal struct {
	// certificateRefs holds the namespace and name of each core Secret the
	// listener's certificateRefs names, in order.
	certificateRefs []secretKey
}

// secretKey names a Secret by namespace and name.
type secretKey struct {
	namespace string
	name      string
}

// tlsListenerSpec holds the fields Gateway listeners and ListenerSet entries
// share.
type tlsListenerSpec struct {
	name     string
	hostname *gatewayv1.Hostname
	port     gatewayv1.PortNumber
	protocol gatewayv1.ProtocolType
	tls      *gatewayv1.ListenerTLSConfig
}

func gatewayTLSListenerSpecs(listeners []gatewayv1.Listener) []tlsListenerSpec {
	out := make([]tlsListenerSpec, 0, len(listeners))
	for _, l := range listeners {
		out = append(out, tlsListenerSpec{name: string(l.Name), hostname: l.Hostname, port: l.Port, protocol: l.Protocol, tls: l.TLS})
	}
	return out
}

func listenerSetTLSListenerSpecs(listeners []gatewayv1.ListenerEntry) []tlsListenerSpec {
	out := make([]tlsListenerSpec, 0, len(listeners))
	for _, l := range listeners {
		out = append(out, tlsListenerSpec{name: string(l.Name), hostname: l.Hostname, port: l.Port, protocol: l.Protocol, tls: l.TLS})
	}
	return out
}

// tlsListenerArgs builds the arguments of a k8s.gateway.tlsListener and the
// Secrets its certificateRefs name. ok is false for a listener without a tls
// block. A reference to anything but a core Secret is left out; a reference
// without a namespace names a Secret in the parent's namespace.
func tlsListenerArgs(parentID, parentNamespace string, l tlsListenerSpec) (map[string]*llx.RawData, []secretKey, bool) {
	if l.tls == nil {
		return nil, nil, false
	}

	mode := string(gatewayv1.TLSModeTerminate)
	if l.tls.Mode != nil && *l.tls.Mode != "" {
		mode = string(*l.tls.Mode)
	}
	options := make(map[string]any, len(l.tls.Options))
	for k, v := range l.tls.Options {
		options[string(k)] = string(v)
	}
	hostname := ""
	if l.hostname != nil {
		hostname = string(*l.hostname)
	}

	var refs []secretKey
	for _, ref := range l.tls.CertificateRefs {
		if ref.Group != nil && *ref.Group != "" {
			continue
		}
		if ref.Kind != nil && *ref.Kind != "Secret" {
			continue
		}
		namespace := parentNamespace
		if ref.Namespace != nil && *ref.Namespace != "" {
			namespace = string(*ref.Namespace)
		}
		refs = append(refs, secretKey{namespace: namespace, name: string(ref.Name)})
	}

	return map[string]*llx.RawData{
		"__id":     llx.StringData(parentID + "/tlsListeners/" + l.name),
		"name":     llx.StringData(l.name),
		"hostname": llx.StringData(hostname),
		"port":     llx.IntData(int64(l.port)),
		"protocol": llx.StringData(string(l.protocol)),
		"mode":     llx.StringData(mode),
		"options":  llx.MapData(options, types.String),
	}, refs, true
}

func newTLSListeners(runtime *plugin.Runtime, parentID, parentNamespace string, listeners []tlsListenerSpec) ([]any, error) {
	out := []any{}
	for _, l := range listeners {
		args, refs, ok := tlsListenerArgs(parentID, parentNamespace, l)
		if !ok {
			continue
		}
		r, err := CreateResource(runtime, "k8s.gateway.tlsListener", args)
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sGatewayTlsListener).certificateRefs = refs
		out = append(out, r)
	}
	return out, nil
}

func (k *mqlK8sGateway) tlsListeners() ([]any, error) {
	return newTLSListeners(k.MqlRuntime, k.Id.Data, k.Namespace.Data, gatewayTLSListenerSpecs(k.obj.Spec.Listeners))
}

func (k *mqlK8sListenerSet) tlsListeners() ([]any, error) {
	return newTLSListeners(k.MqlRuntime, k.Id.Data, k.Namespace.Data, listenerSetTLSListenerSpecs(k.obj.Spec.Listeners))
}

// configMapsByNamespacedName indexes the ConfigMaps the scan lists by
// namespacedNameKey.
func configMapsByNamespacedName(runtime *plugin.Runtime) (map[string][]any, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	return cachedIndex(root, "configmaps by name", func() (map[string][]any, error) {
		configMaps := root.GetConfigmaps()
		if configMaps.Error != nil {
			return nil, configMaps.Error
		}
		return groupBy(configMaps.Data, func(c *mqlK8sConfigmap) []string {
			return []string{namespacedNameKey(c.Namespace.Data, c.Name.Data)}
		}), nil
	})
}

// lookupSecret returns the listed Secret with the namespace and name, or nil.
func lookupSecret(runtime *plugin.Runtime, key secretKey) (*mqlK8sSecret, error) {
	root, err := k8sRoot(runtime)
	if err != nil {
		return nil, err
	}
	idx, err := secretsByNamespacedName(root)
	if err != nil {
		return nil, err
	}
	return idx[namespacedNameKey(key.namespace, key.name)], nil
}

func (k *mqlK8sGatewayTlsListener) certificateSecrets() ([]any, error) {
	out := []any{}
	for _, ref := range k.certificateRefs {
		s, err := lookupSecret(k.MqlRuntime, ref)
		if err != nil {
			return nil, err
		}
		if s != nil {
			out = append(out, s)
		}
	}
	return out, nil
}

func (k *mqlK8sGatewayTlsListener) certificates() ([]any, error) {
	secrets := k.GetCertificateSecrets()
	if secrets.Error != nil {
		return nil, secrets.Error
	}
	out := []any{}
	for _, x := range secrets.Data {
		s, ok := x.(*mqlK8sSecret)
		if !ok {
			continue
		}
		certs := s.GetCertificates()
		if certs.Error != nil {
			return nil, certs.Error
		}
		out = append(out, certs.Data...)
	}
	return out, nil
}

// objectKey names an object by API group, kind, namespace, and name.
type objectKey struct {
	group     string
	kind      string
	namespace string
	name      string
}

// frontendCACertificateRefs lists the objects the Gateway's frontend TLS
// validation names, for the default and for every port, without duplicates.
// A reference without a namespace names an object in the Gateway's namespace.
func frontendCACertificateRefs(gw *gatewayv1.Gateway) []objectKey {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
		return nil
	}
	validations := []*gatewayv1.FrontendTLSValidation{gw.Spec.TLS.Frontend.Default.Validation}
	for _, p := range gw.Spec.TLS.Frontend.PerPort {
		validations = append(validations, p.TLS.Validation)
	}

	var out []objectKey
	seen := map[objectKey]bool{}
	for _, v := range validations {
		if v == nil {
			continue
		}
		for _, ref := range v.CACertificateRefs {
			key := objectKey{group: string(ref.Group), kind: string(ref.Kind), namespace: gw.GetNamespace(), name: string(ref.Name)}
			if ref.Namespace != nil && *ref.Namespace != "" {
				key.namespace = string(*ref.Namespace)
			}
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

// frontendCaCertificates reads ca.crt of every core ConfigMap or Secret the
// frontend TLS validation names. References to other kinds, and to objects
// the scan does not list, contribute nothing.
func (k *mqlK8sGateway) frontendCaCertificates() ([]any, error) {
	out := []any{}
	for _, ref := range frontendCACertificateRefs(k.obj) {
		if ref.group != "" {
			continue
		}
		switch ref.kind {
		case "ConfigMap":
			idx, err := configMapsByNamespacedName(k.MqlRuntime)
			if err != nil {
				return nil, err
			}
			entries := idx[namespacedNameKey(ref.namespace, ref.name)]
			if len(entries) == 0 {
				continue
			}
			c, ok := entries[0].(*mqlK8sConfigmap)
			if !ok {
				continue
			}
			cm, err := c.getConfigMap()
			if err != nil {
				return nil, err
			}
			certs, err := certificateList(k.MqlRuntime, []byte(cm.Data["ca.crt"]))
			if err != nil {
				return nil, err
			}
			out = append(out, certs...)
		case "Secret":
			s, err := lookupSecret(k.MqlRuntime, secretKey{namespace: ref.namespace, name: ref.name})
			if err != nil {
				return nil, err
			}
			if s == nil {
				continue
			}
			certs := s.GetCaCertificates()
			if certs.Error != nil {
				return nil, certs.Error
			}
			out = append(out, certs.Data...)
		}
	}
	return out, nil
}

// backendClientCertificateKey returns the Secret that holds the client
// certificate the Gateway presents to its backends. ok is false when the
// Gateway names none, or names something other than a core Secret.
func backendClientCertificateKey(gw *gatewayv1.Gateway) (key secretKey, ok bool) {
	if gw.Spec.TLS == nil || gw.Spec.TLS.Backend == nil {
		return secretKey{}, false
	}
	ref := gw.Spec.TLS.Backend.ClientCertificateRef
	if ref == nil || (ref.Group != nil && *ref.Group != "") || (ref.Kind != nil && *ref.Kind != "Secret") {
		return secretKey{}, false
	}
	key = secretKey{namespace: gw.GetNamespace(), name: string(ref.Name)}
	if ref.Namespace != nil && *ref.Namespace != "" {
		key.namespace = string(*ref.Namespace)
	}
	return key, true
}

// gatewaySecretReferences collects every Secret a Gateway or ListenerSet names:
// listener certificates, the CA certificates that validate clients, and the
// client certificate presented to backends.
func gatewaySecretReferences(cluster *mqlK8s) (map[secretKey]bool, error) {
	return cachedIndex(cluster, "gatewaySecretReferences", func() (map[secretKey]bool, error) {
		out := map[secretKey]bool{}
		addListeners := func(namespace string, listeners []tlsListenerSpec) {
			for _, l := range listeners {
				_, refs, _ := tlsListenerArgs("", namespace, l)
				for _, ref := range refs {
					out[ref] = true
				}
			}
		}

		gateways := cluster.GetGateways()
		if gateways.Error != nil {
			return nil, gateways.Error
		}
		for _, item := range gateways.Data {
			g, ok := item.(*mqlK8sGateway)
			if !ok || g.obj == nil {
				continue
			}
			addListeners(g.obj.GetNamespace(), gatewayTLSListenerSpecs(g.obj.Spec.Listeners))
			for _, ref := range frontendCACertificateRefs(g.obj) {
				if ref.group == "" && ref.kind == "Secret" {
					out[secretKey{namespace: ref.namespace, name: ref.name}] = true
				}
			}
			if key, ok := backendClientCertificateKey(g.obj); ok {
				out[key] = true
			}
		}

		listenerSets := cluster.GetListenerSets()
		if listenerSets.Error != nil {
			return nil, listenerSets.Error
		}
		for _, item := range listenerSets.Data {
			if ls, ok := item.(*mqlK8sListenerSet); ok && ls.obj != nil {
				addListeners(ls.obj.GetNamespace(), listenerSetTLSListenerSpecs(ls.obj.Spec.Listeners))
			}
		}
		return out, nil
	})
}

// backendClientCertificateSecret resolves the Secret that holds the client
// certificate the Gateway presents to its backends.
func (k *mqlK8sGateway) backendClientCertificateSecret() (*mqlK8sSecret, error) {
	key, ok := backendClientCertificateKey(k.obj)
	if !ok {
		k.BackendClientCertificateSecret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	s, err := lookupSecret(k.MqlRuntime, key)
	if err != nil {
		return nil, err
	}
	if s == nil {
		k.BackendClientCertificateSecret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return s, nil
}
