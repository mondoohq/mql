// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"slices"
	"strings"
)

// DockerRouting reads a container's labels into the routing Traefik's Docker
// provider makes of them. It reports false for a container Traefik does not
// route: one whose traefik.enable label says so or, without one, when
// exposedByDefault is off.
//
// As Traefik does, a container whose labels declare only TCP or UDP routing
// gets no HTTP routing. Otherwise, without an HTTP service in the labels,
// the container gets one named after it; an HTTP router without a service
// uses the container's only service and is dropped when there are several;
// and without any HTTP router, the container gets a default one with the
// provider's defaultRule, rendered with the container's name.
func DockerRouting(c Container, exposedByDefault bool, defaultRule string) (Routing, bool) {
	keys := Keys{}
	var written []string
	for k, v := range c.Labels {
		if rest, found := strings.CutPrefix(k, "traefik."); found {
			keys[strings.ToLower(rest)] = v
			written = append(written, rest)
		}
	}
	if !keys.Bool("enable", exposedByDefault) {
		return Routing{}, false
	}
	r := NewRouting(keys, NameCaseOfDotted(written))

	hasHTTP := len(keys.Names("http.routers")) > 0 || len(keys.Names("http.middlewares")) > 0 || len(keys.Names("http.services")) > 0
	tcpOrUDP := slices.ContainsFunc(r.Routers, func(rt RouterConfig) bool { return rt.Protocol != "http" }) ||
		slices.ContainsFunc(r.Services, func(s ServiceConfig) bool { return s.Protocol != "http" })
	if tcpOrUDP && !hasHTTP {
		return r, true
	}

	var services []string
	for _, s := range r.Services {
		if s.Protocol == "http" {
			services = append(services, s.Name)
		}
	}
	if len(services) == 0 {
		name := Normalize(dockerServiceName(c))
		services = []string{name}
		r.Services = append(r.Services, ServiceConfig{
			Name:           name,
			Protocol:       "http",
			Type:           serviceTypeLoadBalancer,
			PassHostHeader: boolPtr(defaultPassHostHeader),
		})
	}

	routers := r.Routers[:0]
	httpRouters := 0
	for _, rt := range r.Routers {
		if rt.Protocol == "http" {
			if rt.Service == "" {
				if len(services) != 1 {
					continue
				}
				rt.Service = services[0]
			}
			httpRouters++
		}
		routers = append(routers, rt)
	}
	r.Routers = routers

	if httpRouters == 0 && len(keys.Names("http.routers")) == 0 && len(services) == 1 {
		name := Normalize(dockerServiceName(c))
		rule, err := renderRule(defaultRule, name, c)
		if err == nil && rule != "" {
			r.Routers = append(r.Routers, RouterConfig{
				Name:     name,
				Protocol: "http",
				Rule:     rule,
				Service:  services[0],
			})
		}
	}
	return r, true
}
