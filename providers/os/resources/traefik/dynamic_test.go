// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Measured: traefik:v3 (3.8.0), 2026-12-03, testdata/routers.yml and
// testdata/tls.toml. /api/http/routers listed each router with the priority
// expected here (the length of its rule), and everywhere@file, which names
// no entry point, on every TCP entry point but traefik. Fails if a router,
// its entry points, its TLS resolver or its priority is misread, or if the
// certificates or the default certificate are lost.
func TestNewDynamicMeasured(t *testing.T) {
	const file = "/opt/traefik/dynamic/routers.yml"
	d := NewDynamic(readTestdata(t, "routers.yml"), file)
	assert.Equal(t, []Router{
		{Name: "acme", Rule: "Host(`acme.example.com`)", EntryPoints: []string{"websecure"}, Service: "shop", TLS: true, CertResolver: "le", Priority: 24, File: file},
		{Name: "apps", Rule: "HostRegexp(`^[a-z]+\\.apps\\.example\\.com$`)", EntryPoints: []string{"websecure"}, Service: "shop", Priority: 42, File: file},
		{Name: "everywhere", Rule: "Host(`all.example.com`)", Service: "shop", Priority: 23, File: file},
		{Name: "internal", Rule: "PathPrefix(`/`)", EntryPoints: []string{"internal"}, Service: "shop-api", Priority: 15, File: file},
		{Name: "shop", Rule: "Host(`shop.example.com`) || Host(`www.shop.example.com`)", EntryPoints: []string{"websecure"}, Service: "shop", Priority: 56, File: file},
		{Name: "shop-api", Rule: "Host(`shop.example.com`) && PathPrefix(`/api`)", EntryPoints: []string{"websecure"}, Service: "shop-api", Priority: 46, File: file},
	}, d.Routers)
	assert.Empty(t, d.Certificates)
	assert.Equal(t, "", d.DefaultCertificate)

	d = NewDynamic(readTestdata(t, "tls.toml"), "/opt/traefik/dynamic/sub/tls.toml")
	assert.Empty(t, d.Routers)
	assert.Equal(t, []Certificate{
		{CertFile: "/opt/traefik/certs/shop.pem"},
		{CertFile: "/opt/traefik/certs/wild-apps.pem"},
	}, d.Certificates)
	assert.Equal(t, "/opt/traefik/certs/default.pem", d.DefaultCertificate)
}

// Synthetic: no target showed these. A router without a rule is not a
// router, an explicit priority wins over the rule's length, entry point
// names are lowercased, a certificate names the stores it goes to, and a
// certificate entry without certFile is skipped.
func TestNewDynamicSynthetic(t *testing.T) {
	d := NewDynamic(Keys{
		"http.routers.norule.service":                  "svc",
		"http.routers.prio.rule":                       "Host(`a`)",
		"http.routers.prio.priority":                   "1000",
		"http.routers.prio.entrypoints":                "WebSecure,web",
		"http.routers.prio.tls":                        "",
		"http.routers.neg.rule":                        "Host(`b`)",
		"http.routers.neg.priority":                    "-5",
		"tls.certificates[0].certfile":                 "/a.pem",
		"tls.certificates[0].stores[0]":                "default",
		"tls.certificates[0].stores[1]":                "other",
		"tls.certificates[1].keyfile":                  "/b.key",
		"tls.certificates[2].certfile":                 "/c.pem",
		"tls.certificates[2].stores":                   "other",
		"tls.stores.other.defaultcertificate.certfile": "/other.pem",
	}, "")
	assert.Equal(t, []Router{
		{Name: "neg", Rule: "Host(`b`)", Priority: 9},
		{Name: "prio", Rule: "Host(`a`)", EntryPoints: []string{"websecure", "web"}, TLS: true, Priority: 1000},
	}, d.Routers)
	assert.Equal(t, []Certificate{
		{CertFile: "/a.pem", Stores: []string{"default", "other"}},
		{CertFile: "/c.pem", Stores: []string{"other"}},
	}, d.Certificates)
	assert.Equal(t, "", d.DefaultCertificate)
}

// measuredContainers are the containers of the measured Docker-provider host
// (traefik:v3 3.8.0 with --providers.docker.exposedByDefault=false,
// 2026-12-03), their labels as `docker inspect` showed them, the image's own
// org.opencontainers labels left out.
var measuredContainers = []Container{
	{Name: "who1", Labels: map[string]string{
		"traefik.enable":                       "true",
		"traefik.http.routers.who.entrypoints": "web",
		"traefik.http.routers.who.rule":        "Host(`who.example.com`)",
	}},
	{Name: "who2", Labels: map[string]string{
		"traefik.enable":                                        "true",
		"traefik.http.routers.who2.entrypoints":                 "websecure",
		"traefik.http.routers.who2.rule":                        "Host(`who2.example.com`) || Host(`www.who2.example.com`)",
		"traefik.http.services.custom.loadbalancer.server.port": "80",
	}},
	{Name: "who3", Labels: map[string]string{
		"traefik.http.routers.hidden.rule": "Host(`hidden.example.com`)",
	}},
	{Name: "who4", Labels: map[string]string{
		"traefik.enable": "true",
	}},
	{Name: "who5", Labels: map[string]string{
		"traefik.enable":                                      "true",
		"traefik.http.routers.r5.rule":                        "Host(`five.example.com`)",
		"traefik.http.routers.r5.service":                     "svc5",
		"traefik.http.routers.r5b.rule":                       "Host(`five-b.example.com`)",
		"traefik.http.services.svc5.loadbalancer.server.port": "80",
	}},
	{Name: "who6", Labels: map[string]string{
		"com.docker.compose.project": "shopstack",
		"com.docker.compose.service": "web_front",
		"traefik.enable":             "true",
	}},
	{Name: "who7", Labels: map[string]string{
		"traefik.enable":                                   "true",
		"traefik.http.routers.seven.rule":                  "Host(`seven.example.com`)",
		"traefik.http.services.a.loadbalancer.server.port": "80",
		"traefik.http.services.b.loadbalancer.server.port": "80",
	}},
}

// Measured: the routers /api/http/routers listed for measuredContainers,
// with their services and priorities: who3 has no traefik.enable and is not
// routed, who4 and the Compose container who6 get the default router named
// after their service, r5b links to the container's only service svc5, and
// who7's router, with two services to choose from, is dropped. Fails if any
// of these is read differently.
func TestDockerRoutersMeasured(t *testing.T) {
	want := map[string][]Router{
		"who1": {{Name: "who", Rule: "Host(`who.example.com`)", EntryPoints: []string{"web"}, Service: "who1", Priority: 23}},
		"who2": {{Name: "who2", Rule: "Host(`who2.example.com`) || Host(`www.who2.example.com`)", EntryPoints: []string{"websecure"}, Service: "custom", Priority: 56}},
		"who3": nil,
		"who4": {{Name: "who4", Rule: "Host(`who4`)", Service: "who4", Priority: 12}},
		"who5": {
			{Name: "r5", Rule: "Host(`five.example.com`)", Service: "svc5", Priority: 24},
			{Name: "r5b", Rule: "Host(`five-b.example.com`)", Service: "svc5", Priority: 26},
		},
		"who6": {{Name: "web-front-shopstack", Rule: "Host(`web-front-shopstack`)", Service: "web-front-shopstack", Priority: 27}},
		"who7": nil,
	}
	for _, c := range measuredContainers {
		assert.Equal(t, want[c.Name], DockerRouters(c, false, DefaultDockerRule), c.Name)
	}
}

// Synthetic: no target showed these. With exposedByDefault a container
// without traefik.enable is routed and traefik.enable=false still opts out;
// a defaultRule can use the container's name and labels; a template that
// does not render gives no router; a container with two services and no
// router gets no default one.
func TestDockerRoutersSynthetic(t *testing.T) {
	plain := Container{Name: "my_app.1", Labels: map[string]string{"env": "prod"}}
	assert.Equal(t, []Router{{Name: "my-app-1", Rule: "Host(`my-app-1`)", Service: "my-app-1", Priority: 16}},
		DockerRouters(plain, true, DefaultDockerRule))
	assert.Nil(t, DockerRouters(Container{Name: "off", Labels: map[string]string{"traefik.enable": "false"}}, true, DefaultDockerRule))

	rule := "Host(`{{ .ContainerName }}.{{ index .Labels \"env\" }}.example.com`)"
	assert.Equal(t, []Router{{Name: "my-app-1", Rule: "Host(`my_app.1.prod.example.com`)", Service: "my-app-1", Priority: 33}},
		DockerRouters(plain, true, rule))
	assert.Nil(t, DockerRouters(plain, true, "Host(`{{ .Missing }}`)"))
	assert.Nil(t, DockerRouters(plain, true, "Host(`{{ unknownFunc .Name }}`)"))
	assert.Nil(t, DockerRouters(plain, true, ""))

	two := Container{Name: "two", Labels: map[string]string{
		"traefik.http.services.a.loadbalancer.server.port": "80",
		"traefik.http.services.b.loadbalancer.server.port": "81",
	}}
	assert.Nil(t, DockerRouters(two, true, DefaultDockerRule))
}

// Measured: who6's service name web_front_shopstack became
// web-front-shopstack. Synthetic: the other separators.
func TestNormalize(t *testing.T) {
	assert.Equal(t, "web-front-shopstack", Normalize("web_front_shopstack"))
	assert.Equal(t, "my-app-1", Normalize("/my_app.1"))
	assert.Equal(t, "a-b", Normalize("--a__b--"))
	assert.Equal(t, "Über-2", Normalize("Über 2"))
	assert.Equal(t, "", Normalize("___"))
}
