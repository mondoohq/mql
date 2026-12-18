// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"strconv"
	"strings"
	"text/template"
	"unicode"
)

// Router is an HTTP router.
type Router struct {
	Name string
	Rule string
	// EntryPoints are the entry points the router listens on, in lowercase;
	// nil for the default ones.
	EntryPoints []string
	// Service is the service the router forwards to, as written.
	Service string
	// TLS is set when the router serves HTTPS; CertResolver names the
	// resolver that gets its certificates.
	TLS          bool
	CertResolver string
	// Priority orders the routers of an entry point, highest first: the one
	// configured, or else the length of the rule.
	Priority int64
	// File is the configuration file declaring the router, "" for one from
	// Docker labels.
	File string
}

// Certificate is a certificate the file provider adds to a TLS store.
type Certificate struct {
	CertFile string
	// Stores are the stores it is added to; empty for the default store.
	Stores []string
}

// Dynamic is what websites reads from one dynamic configuration file.
type Dynamic struct {
	Routers      []Router
	Certificates []Certificate
	// DefaultCertificate is the certificate file of the default store's
	// default certificate, "" when Traefik generates one.
	DefaultCertificate string
}

// NewDynamic reads one dynamic configuration file's keys.
func NewDynamic(k Keys, file string) Dynamic {
	d := Dynamic{DefaultCertificate: k["tls.stores.default.defaultcertificate.certfile"]}
	for _, name := range k.Names("http.routers") {
		if r, ok := newRouter(k, "http.routers."+name, name, nil); ok {
			r.File = file
			d.Routers = append(d.Routers, r)
		}
	}
	for i := 0; ; i++ {
		p := "tls.certificates[" + strconv.Itoa(i) + "]"
		if !k.Has(p) {
			break
		}
		if cert := k[p+".certfile"]; cert != "" {
			d.Certificates = append(d.Certificates, Certificate{CertFile: cert, Stores: k.List(p + ".stores")})
		}
	}
	return d
}

// newRouter reads the router at prefix. services are the services a router
// without one links to; nil keeps the service unset. It reports false for a
// router without a rule.
func newRouter(k Keys, prefix, name string, services []string) (Router, bool) {
	r := Router{
		Name:         name,
		Rule:         k[prefix+".rule"],
		Service:      k[prefix+".service"],
		TLS:          k.Enabled(prefix + ".tls"),
		CertResolver: k[prefix+".tls.certresolver"],
	}
	if r.Rule == "" {
		return Router{}, false
	}
	for _, ep := range k.List(prefix + ".entrypoints") {
		r.EntryPoints = append(r.EntryPoints, strings.ToLower(ep))
	}
	if p, err := strconv.ParseInt(k[prefix+".priority"], 10, 64); err == nil && p > 0 {
		r.Priority = p
	} else {
		r.Priority = int64(len(r.Rule))
	}
	if r.Service == "" && services != nil {
		if len(services) != 1 {
			return Router{}, false
		}
		r.Service = services[0]
	}
	return r, true
}

// Container is what DockerRouters reads from a container.
type Container struct {
	// Name is the container's name, without its leading `/`.
	Name   string
	Labels map[string]string
}

// DockerRouters reads a container's labels into its HTTP routers the way
// Traefik's Docker provider does. A container is routed when its
// traefik.enable label says so or, without one, when exposedByDefault is set.
// A router without a service links to the container's only service, which is
// the implicit one named after the container when the labels declare none;
// with several, Traefik drops the router. A container whose labels declare no
// router gets a default one with the provider's defaultRule, rendered with the
// container's name.
func DockerRouters(c Container, exposedByDefault bool, defaultRule string) []Router {
	keys := Keys{}
	for k, v := range c.Labels {
		if rest, found := strings.CutPrefix(k, "traefik."); found {
			keys[strings.ToLower(rest)] = v
		}
	}
	if !keys.Bool("enable", exposedByDefault) {
		return nil
	}

	name := Normalize(dockerServiceName(c))
	services := keys.Names("http.services")
	if len(services) == 0 {
		services = []string{name}
	}

	var routers []Router
	for _, r := range keys.Names("http.routers") {
		if router, ok := newRouter(keys, "http.routers."+r, r, services); ok {
			routers = append(routers, router)
		}
	}
	if len(keys.Names("http.routers")) > 0 || len(services) != 1 {
		return routers
	}

	rule, err := renderRule(defaultRule, name, c)
	if err != nil || rule == "" {
		return nil
	}
	return []Router{{Name: name, Rule: rule, Service: services[0], Priority: int64(len(rule))}}
}

// dockerServiceName is the name Traefik gives a container's service before
// normalizing it: `<service>_<project>` for a Compose container, the
// container's name otherwise.
func dockerServiceName(c Container) string {
	project, service := c.Labels["com.docker.compose.project"], c.Labels["com.docker.compose.service"]
	if project != "" && service != "" {
		return service + "_" + project
	}
	return c.Name
}

// Normalize turns a name into the form Traefik uses for routers and
// services: its letters and digits, with a `-` for each run of anything else.
func Normalize(name string) string {
	return strings.Join(strings.FieldsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsNumber(r)
	}), "-")
}

// renderRule renders a defaultRule template the way Traefik does, with the
// fields Name, ContainerName and Labels and the function normalize. A
// template using anything else cannot be rendered.
func renderRule(rule, name string, c Container) (string, error) {
	tmpl, err := template.New("rule").Funcs(template.FuncMap{"normalize": Normalize}).Parse(rule)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = tmpl.Execute(&b, struct {
		Name          string
		ContainerName string
		Labels        map[string]string
	}{Name: name, ContainerName: c.Name, Labels: c.Labels})
	return b.String(), err
}
