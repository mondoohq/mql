// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/types"

	corev1 "k8s.io/api/core/v1"
	extensionsv1beta1 "k8s.io/api/extensions/v1beta1"
	networkingv1 "k8s.io/api/networking/v1"
	networkingv1beta1 "k8s.io/api/networking/v1beta1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

type mqlK8sIngressInternal struct {
	lock sync.Mutex
	// obj is the object as it was read, so manifest reports its own apiVersion.
	obj runtime.Object
	// ingress is obj in networking.k8s.io/v1 form.
	ingress *networkingv1.Ingress
	objId   string
}

type mqlK8sIngressservicebackendInternal struct {
	// namespace is the Ingress's namespace, where the backend Service lives.
	namespace string
}

type mqlK8sIngresstlsInternal struct {
	tlsSecret *mqlK8sSecret
}

func (k *mqlK8sIngress) getIngress() (*networkingv1.Ingress, error) {
	if k.ingress != nil {
		return k.ingress, nil
	}
	return nil, errors.New("invalid k8s ingress")
}

func (k *mqlK8s) ingresses() ([]any, error) {
	return k8sResourceToMql(k.MqlRuntime, gvkString(networkingv1.SchemeGroupVersion.WithKind("ingresses")), func(kind string, resource runtime.Object, obj metav1.Object, objT metav1.Type) (any, error) {
		ts := obj.GetCreationTimestamp()

		ingress, err := toNetworkingV1Ingress(resource)
		if err != nil {
			return nil, err
		}

		objId := objIdFromK8sObj(k.MqlRuntime, obj, objT)

		rules, err := buildRules(ingress, objId, k.MqlRuntime)
		if err != nil {
			return nil, err
		}

		r, err := CreateResource(k.MqlRuntime, "k8s.ingress", map[string]*llx.RawData{
			"id":              llx.StringData(objId),
			"uid":             llx.StringData(string(obj.GetUID())),
			"resourceVersion": llx.StringData(obj.GetResourceVersion()),
			"name":            llx.StringData(obj.GetName()),
			"namespace":       llx.StringData(obj.GetNamespace()),
			"kind":            llx.StringData(objT.GetKind()),
			"created":         creationTimestampData(ts),
			"rules":           llx.ArrayData(rules, types.Resource("k8s.ingressrule")),
		})
		if err != nil {
			return nil, err
		}
		r.(*mqlK8sIngress).obj = resource
		r.(*mqlK8sIngress).ingress = ingress
		r.(*mqlK8sIngress).objId = objId
		return r, nil
	})
}

// toNetworkingV1Ingress returns an Ingress in its networking.k8s.io/v1 form.
//
// Manifests can still carry the extensions/v1beta1 and networking.k8s.io/v1beta1
// versions, which were removed in Kubernetes 1.22. Their objects describe the
// same Ingress, so they are converted the way the API server converted them:
// spec.backend becomes spec.defaultBackend, and a backend's serviceName and
// servicePort become service.name and service.port (a number or a port name).
func toNetworkingV1Ingress(resource runtime.Object) (*networkingv1.Ingress, error) {
	switch x := resource.(type) {
	case *networkingv1.Ingress:
		return x, nil
	case *extensionsv1beta1.Ingress:
		return convertV1beta1Ingress(x), nil
	case *unstructured.Unstructured:
		// networking.k8s.io/v1beta1 is not part of the manifest scheme, and its
		// Ingress has the same schema as the extensions/v1beta1 one.
		gvk := x.GroupVersionKind()
		if gvk.Kind == "Ingress" && gvk.Version == "v1beta1" &&
			(gvk.Group == "networking.k8s.io" || gvk.Group == "extensions") {
			legacy := &extensionsv1beta1.Ingress{}
			if err := runtime.DefaultUnstructuredConverter.FromUnstructured(x.Object, legacy); err != nil {
				return nil, fmt.Errorf("could not read %s ingress %q: %w", gvk.GroupVersion(), x.GetName(), err)
			}
			return convertV1beta1Ingress(legacy), nil
		}
		return nil, fmt.Errorf("ingress %q with version %s is not supported", x.GetName(), gvk.GroupVersion())
	}
	return nil, errors.New("not a k8s ingress")
}

func convertV1beta1Ingress(in *extensionsv1beta1.Ingress) *networkingv1.Ingress {
	out := &networkingv1.Ingress{
		APIVersion: networkingv1.SchemeGroupVersion.String(),
		Kind:       "Ingress",
		ObjectMeta: in.ObjectMeta,
		Spec: networkingv1.IngressSpec{
			IngressClassName: in.Spec.IngressClassName,
		},
	}
	if in.Spec.Backend != nil {
		backend := convertV1beta1IngressBackend(*in.Spec.Backend)
		out.Spec.DefaultBackend = &backend
	}
	for _, tls := range in.Spec.TLS {
		out.Spec.TLS = append(out.Spec.TLS, networkingv1.IngressTLS{
			Hosts:      tls.Hosts,
			SecretName: tls.SecretName,
		})
	}
	for _, rule := range in.Spec.Rules {
		r := networkingv1.IngressRule{Host: rule.Host}
		if rule.HTTP != nil {
			r.HTTP = &networkingv1.HTTPIngressRuleValue{}
			for _, path := range rule.HTTP.Paths {
				var pathType *networkingv1.PathType
				if path.PathType != nil {
					pt := networkingv1.PathType(*path.PathType)
					pathType = &pt
				}
				r.HTTP.Paths = append(r.HTTP.Paths, networkingv1.HTTPIngressPath{
					Path:     path.Path,
					PathType: pathType,
					Backend:  convertV1beta1IngressBackend(path.Backend),
				})
			}
		}
		out.Spec.Rules = append(out.Spec.Rules, r)
	}
	for _, lb := range in.Status.LoadBalancer.Ingress {
		ports := make([]networkingv1.IngressPortStatus, 0, len(lb.Ports))
		for _, p := range lb.Ports {
			ports = append(ports, networkingv1.IngressPortStatus{Port: p.Port, Protocol: p.Protocol, Error: p.Error})
		}
		out.Status.LoadBalancer.Ingress = append(out.Status.LoadBalancer.Ingress, networkingv1.IngressLoadBalancerIngress{
			IP:       lb.IP,
			Hostname: lb.Hostname,
			Ports:    ports,
		})
	}
	return out
}

func convertV1beta1IngressBackend(in extensionsv1beta1.IngressBackend) networkingv1.IngressBackend {
	out := networkingv1.IngressBackend{Resource: in.Resource}
	if in.ServiceName != "" {
		out.Service = &networkingv1.IngressServiceBackend{Name: in.ServiceName}
		if in.ServicePort.Type == intstr.String {
			out.Service.Port.Name = in.ServicePort.StrVal
		} else {
			out.Service.Port.Number = in.ServicePort.IntVal
		}
	}
	return out
}

func (k *mqlK8sIngress) tls() ([]any, error) {
	o, err := CreateResource(k.MqlRuntime, "k8s", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	k8s := o.(*mqlK8s)

	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	tls, err := getTLS(ing, k.objId, k.MqlRuntime, k8s.GetSecrets)
	if err != nil {
		return nil, err
	}

	return tls, nil
}

func (k *mqlK8sIngress) defaultBackend() (*mqlK8sIngressbackend, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	if ing.Spec.DefaultBackend == nil {
		k.DefaultBackend.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := buildIngressBackend(*ing.Spec.DefaultBackend, ing.Namespace, k.objId+"/defaultBackend", k.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return r.(*mqlK8sIngressbackend), nil
}

// service resolves the backend Service in the Ingress's namespace. A backend
// that names no Service (a resource backend) or a Service that does not exist
// is null.
func (k *mqlK8sIngressservicebackend) service() (*mqlK8sService, error) {
	if k.Name.Data == "" {
		k.Service.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	r, err := NewResource(k.MqlRuntime, "k8s.service", map[string]*llx.RawData{
		"name":      llx.StringData(k.Name.Data),
		"namespace": llx.StringData(k.namespace),
	})
	if err != nil {
		if errors.Is(err, ErrResourceNotFound) {
			k.Service.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return r.(*mqlK8sService), nil
}

func (k *mqlK8sIngresstls) secret() (*mqlK8sSecret, error) {
	if k.tlsSecret == nil {
		k.Secret.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return k.tlsSecret, nil
}

func (k *mqlK8sIngress) manifest() (map[string]any, error) {
	manifest, err := convert.JsonToDict(k.obj)
	if err != nil {
		return nil, err
	}
	return manifest, nil
}

func (k *mqlK8sIngress) id() (string, error) {
	return k.Id.Data, nil
}

func initK8sIngress(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return initNamespacedResource[*mqlK8sIngress](runtime, args, func(k *mqlK8s) *plugin.TValue[[]any] { return k.GetIngresses() })
}

func (k *mqlK8sIngress) annotations() (map[string]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	return convert.MapToInterfaceMap(ing.GetAnnotations()), nil
}

func (k *mqlK8sIngress) labels() (map[string]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	return convert.MapToInterfaceMap(ing.GetLabels()), nil
}

func (k *mqlK8sIngress) tlsHosts() ([]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	return ingressTLSHosts(ing), nil
}

// ingressTLSHosts lists each host the Ingress's TLS entries name, once.
func ingressTLSHosts(ing *networkingv1.Ingress) []any {
	hosts := []any{}
	seen := map[string]bool{}
	for _, t := range ing.Spec.TLS {
		for _, h := range t.Hosts {
			if h == "" || seen[h] {
				continue
			}
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func (k *mqlK8sIngress) ingressClassName() (string, error) {
	ing, err := k.getIngress()
	if err != nil {
		return "", err
	}
	if ing.Spec.IngressClassName == nil {
		k.IngressClassName.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *ing.Spec.IngressClassName, nil
}

func (k *mqlK8sIngress) ingressClass() (*mqlK8sIngressclass, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}

	name := ""
	if ing.Spec.IngressClassName != nil {
		name = *ing.Spec.IngressClassName
	}
	if name == "" {
		// Without spec.ingressClassName the class comes from the legacy
		// annotation or the default IngressClass, both of which need the
		// cluster's IngressClasses.
		obj, err := CreateResource(k.MqlRuntime, "k8s", nil)
		if err != nil {
			return nil, err
		}
		list := obj.(*mqlK8s).GetIngressClasses()
		if list.Error != nil {
			return nil, list.Error
		}
		classes := make([]*networkingv1.IngressClass, 0, len(list.Data))
		for _, c := range list.Data {
			if ic, ok := c.(*mqlK8sIngressclass); ok && ic.obj != nil {
				classes = append(classes, ic.obj)
			}
		}
		name = resolveIngressClassName(ing, classes)
	}
	if name == "" {
		k.IngressClass.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	ic, err := NewResource(k.MqlRuntime, "k8s.ingressclass", map[string]*llx.RawData{
		"name": llx.StringData(name),
	})
	if err != nil {
		// IngressClass is cluster-scoped, so it isn't loaded when queried
		// from a namespace-scoped asset, and a referenced IngressClass can
		// genuinely have been deleted. Resolve to null; surface other errors.
		if errors.Is(err, ErrResourceNotFound) {
			k.IngressClass.State = plugin.StateIsSet | plugin.StateIsNull
			return nil, nil
		}
		return nil, err
	}
	return ic.(*mqlK8sIngressclass), nil
}

// resolveIngressClassName returns the name of the IngressClass that handles
// an Ingress without spec.ingressClassName, or "" when none does. The legacy
// kubernetes.io/ingress.class annotation names the class; it counts only when
// an IngressClass of that name exists. An Ingress with the annotation never
// falls back to the default class, matching the API server, which assigns the
// default only to an Ingress that names no class either way. Otherwise the
// class is the single IngressClass marked default; with several marked
// default the API server picks none, so neither does this.
func resolveIngressClassName(ing *networkingv1.Ingress, classes []*networkingv1.IngressClass) string {
	if ing.Spec.IngressClassName != nil && *ing.Spec.IngressClassName != "" {
		return *ing.Spec.IngressClassName
	}
	if legacy, ok := ing.GetAnnotations()[networkingv1beta1.AnnotationIngressClass]; ok {
		for _, c := range classes {
			if c.GetName() == legacy {
				return legacy
			}
		}
		return ""
	}
	def := ""
	for _, c := range classes {
		if ingressClassIsDefault(c) {
			if def != "" {
				return ""
			}
			def = c.GetName()
		}
	}
	return def
}

func (k *mqlK8sIngress) loadBalancerIngress() ([]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	return convert.JsonToDictSlice(ing.Status.LoadBalancer.Ingress)
}

func buildRules(ingress *networkingv1.Ingress, objId string, runtime *plugin.Runtime) ([]any, error) {
	k8sIngressRules := []any{}

	for i, rule := range ingress.Spec.Rules {
		paths := []any{}
		ruleId := fmt.Sprintf("%s/rule%d", objId, i)

		if rule.HTTP != nil {
			for i, path := range rule.HTTP.Paths {
				pathId := fmt.Sprintf("%s/path%d", ruleId, i)
				ingresshttprulepath, err := buildIngressHttpRulePaths(path, ingress.Namespace, pathId, runtime)
				if err != nil {
					return nil, err
				}
				paths = append(paths, ingresshttprulepath)
			}
		}

		ingressRule, err := CreateResource(runtime, "k8s.ingressrule", map[string]*llx.RawData{
			"id":        llx.StringData(ruleId),
			"host":      llx.StringData(rule.Host),
			"httpPaths": llx.ArrayData(paths, types.Resource("k8s.ingresshttprulepath")),
		})
		if err != nil {
			return nil, fmt.Errorf("error creating k8s.ingressrule: %s", err)
		}

		k8sIngressRules = append(k8sIngressRules, ingressRule)
	}

	return k8sIngressRules, nil
}

func buildIngressHttpRulePaths(path networkingv1.HTTPIngressPath, namespace, id string, runtime *plugin.Runtime) (plugin.Resource, error) {
	pathType := ""

	if path.PathType != nil {
		pathType = string(*path.PathType)
	}

	ingressbackend, err := buildIngressBackend(path.Backend, namespace, id, runtime)
	if err != nil {
		return nil, err
	}

	ingresshttprulepath, err := CreateResource(runtime, "k8s.ingresshttprulepath", map[string]*llx.RawData{
		"id":       llx.StringData(id),
		"path":     llx.StringData(path.Path),
		"pathType": llx.StringData(pathType),
		"backend":  llx.ResourceData(ingressbackend, "k8s.ingressbackend"),
	})
	if err != nil {
		return nil, fmt.Errorf("error creating k8s.ingresshttprulepath: %s", err)
	}

	return ingresshttprulepath, nil
}

func buildIngressBackend(networkingIngressBackend networkingv1.IngressBackend, namespace, id string, runtime *plugin.Runtime) (plugin.Resource, error) {
	ingressservicebackend, err := buildIngressServiceBackend(networkingIngressBackend.Service, namespace, id, runtime)
	if err != nil {
		return nil, err
	}

	ingressresourceref, err := buildIngressResourceRefBackend(networkingIngressBackend.Resource, id, runtime)
	if err != nil {
		return nil, err
	}

	backendId := id
	if networkingIngressBackend.Service != nil {
		backendId = backendId + "/service"
	}

	if networkingIngressBackend.Resource != nil {
		backendId = backendId + "/resourceRef"
	}
	ingressbackend, err := CreateResource(runtime, "k8s.ingressbackend", map[string]*llx.RawData{
		"id":          llx.StringData(backendId),
		"service":     llx.ResourceData(ingressservicebackend, "k8s.ingressservicebackend"),
		"resourceRef": llx.ResourceData(ingressresourceref, "k8s.ingressresourceref"),
	})
	if err != nil {
		return nil, fmt.Errorf("error creating k8s.ingressbackend: %s", err)
	}

	return ingressbackend, nil
}

func buildIngressServiceBackend(networkingIngressServiceBackend *networkingv1.IngressServiceBackend, namespace, id string, runtime *plugin.Runtime) (plugin.Resource, error) {
	ingressServiceBackendName := ""
	portName := ""
	var portNumber int64
	if networkingIngressServiceBackend != nil {
		ingressServiceBackendName = networkingIngressServiceBackend.Name
		portName = networkingIngressServiceBackend.Port.Name
		portNumber = int64(networkingIngressServiceBackend.Port.Number)
	}

	svcId := fmt.Sprintf("%s/%s-%s-%d", id, ingressServiceBackendName, portName, portNumber)
	ingressservicebackend, err := CreateResource(runtime, "k8s.ingressservicebackend", map[string]*llx.RawData{
		"id":         llx.StringData(svcId),
		"name":       llx.StringData(ingressServiceBackendName),
		"portName":   llx.StringData(portName),
		"portNumber": llx.IntData(portNumber),
	})
	if err != nil {
		return nil, fmt.Errorf("error creating k8s.ingresservicebackend: %s", err)
	}
	ingressservicebackend.(*mqlK8sIngressservicebackend).namespace = namespace
	return ingressservicebackend, nil
}

func buildIngressResourceRefBackend(corev1ResourceRef *corev1.TypedLocalObjectReference, id string, runtime *plugin.Runtime) (plugin.Resource, error) {
	apiGroup := ""
	kind := ""
	name := ""
	if corev1ResourceRef != nil {
		if corev1ResourceRef.APIGroup != nil {
			apiGroup = *corev1ResourceRef.APIGroup
		}
		kind = corev1ResourceRef.Kind
		name = corev1ResourceRef.Name
	}

	resRefId := fmt.Sprintf("%s/%s-%s-%s", id, apiGroup, kind, name)
	ingressresourceref, err := CreateResource(runtime, "k8s.ingressresourceref", map[string]*llx.RawData{
		"id":       llx.StringData(resRefId),
		"apiGroup": llx.StringData(apiGroup),
		"kind":     llx.StringData(kind),
		"name":     llx.StringData(name),
	})
	if err != nil {
		return nil, fmt.Errorf("error creating k8s.ingressresourceref: %s", err)
	}
	return ingressresourceref, nil
}

func (k *mqlK8sIngressrule) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sIngresshttprulepath) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sIngressbackend) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sIngressservicebackend) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sIngressresourceref) id() (string, error) {
	return k.Id.Data, nil
}

func (k *mqlK8sIngresstls) id() (string, error) {
	return k.Id.Data, nil
}

func getTLS(ingress *networkingv1.Ingress, objId string, runtime *plugin.Runtime, getSecrets func() *plugin.TValue[[]any]) ([]any, error) {
	tlsData := []any{}
	if len(ingress.Spec.TLS) > 0 {
		// This returns ALL Secrets found in the cluster!
		secretsInterface := getSecrets()
		if secretsInterface.Error != nil {
			// %w keeps the error's kind: a refused list (Forbidden, under
			// structured errors) stays a refusal.
			return nil, fmt.Errorf("failed to fetch Secrets referenced in Ingress: %w", secretsInterface.Error)
		}

		// Build up a map of Secrets found in the same Namespace as this Ingress resource
		secrets := map[string]*mqlK8sSecret{}
		for _, secInterface := range secretsInterface.Data {
			secret, ok := secInterface.(*mqlK8sSecret)
			if !ok {
				return nil, errors.New("returned list of Secrets failed type assertion")
			}

			if ingress.Namespace != secret.Namespace.Data {
				continue
			}

			secrets[secret.Name.Data] = secret
		}

		// Every spec.tls entry is listed as written. The Secret it names may be
		// missing (always the case in a manifest scan, or in a cluster when the
		// Secret was never created; the controller then serves its default
		// certificate), or its tls.crt may be absent or hold no certificate that
		// parses. Then the entry keeps its hosts and secretName, the secret is
		// null (missing Secret), and certificates is empty.
		//
		// An error reading the certificates of a Secret that exists is not one of
		// these: k8s.secret.certificates already skips blocks that do not parse,
		// so its error means the certificates could not be built (for example the
		// network provider that parses them is unreachable). Returning an empty
		// list then would read as "this Ingress serves no certificate" and pass
		// or skip every certificate check, so the error fails the field.
		for i, tls := range ingress.Spec.TLS {
			secret := secrets[tls.SecretName]
			certs := []any{}
			if secret != nil {
				c := secret.GetCertificates()
				if c.Error != nil {
					return nil, fmt.Errorf("cannot read the certificates of Secret %s/%s referenced in Ingress %s: %w",
						ingress.Namespace, tls.SecretName, ingress.Name, c.Error)
				}
				if c.Data != nil {
					certs = c.Data
				}
			}

			ingressTls, err := CreateResource(runtime, "k8s.ingresstls", map[string]*llx.RawData{
				"id":           llx.StringData(fmt.Sprintf("%s-tls%d", objId, i)),
				"hosts":        llx.ArrayData(convert.SliceAnyToInterface(tls.Hosts), types.String),
				"secretName":   llx.StringData(tls.SecretName),
				"certificates": llx.ArrayData(certs, types.Resource("network.certificate")),
			})
			if err != nil {
				return nil, fmt.Errorf("error creating k8s.ingresstls: %s", err)
			}

			ingressTls.(*mqlK8sIngresstls).tlsSecret = secret
			tlsData = append(tlsData, ingressTls)
		}
	}

	return tlsData, nil
}

func (k *mqlK8sIngress) ownerReferences() ([]any, error) {
	return k8sOwnerReferences(k.MqlRuntime, k.obj)
}

func (k *mqlK8sIngress) managedFields() ([]any, error) {
	return k8sManagedFields(k.MqlRuntime, k.obj)
}

// controllerServices returns the Services, in any namespace, that are reached
// at an address published in the Ingress's status. Ingress controllers publish
// the address of the Service in front of them there, so these are the Services
// that carry the Ingress's traffic. An Ingress without status addresses has
// none.
func (k *mqlK8sIngress) controllerServices() ([]any, error) {
	ing, err := k.getIngress()
	if err != nil {
		return nil, err
	}
	return servicesByExternalAddress(k.MqlRuntime, ingressStatusAddresses(ing))
}
