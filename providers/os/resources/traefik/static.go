// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package traefik

import (
	"slices"
	"strconv"
	"strings"
)

// InternalEntryPoint is the entry point Traefik opens on :8080 for its API
// and dashboard when api.insecure is set and no entry point has the name.
const InternalEntryPoint = "traefik"

// DefaultDockerRule is the rule of the router Traefik's Docker provider makes
// for a container whose labels declare none.
const DefaultDockerRule = "Host(`{{ normalize .Name }}`)"

// Static is what websites reads from Traefik's static configuration.
type Static struct {
	// EntryPoints are the TCP entry points, sorted by name. Without any,
	// Traefik listens on :80 as `http`.
	EntryPoints []EntryPoint
	// FileFilename and FileDirectory are the file provider's settings.
	FileFilename  string
	FileDirectory string
	// Docker is set when the Docker provider is on.
	Docker bool
	// DockerExposedByDefault is whether a container without traefik.enable
	// is routed.
	DockerExposedByDefault bool
	// DockerDefaultRule is the rule of a container's default router.
	DockerDefaultRule string
	// ACMEStorage maps each certificate resolver to the file it stores its
	// certificates in.
	ACMEStorage map[string]string
	// APIInsecure is set when the API and dashboard are served on the
	// traefik entry point; APIDashboard when the dashboard is on.
	APIInsecure  bool
	APIDashboard bool
}

// EntryPoint is a TCP entry point.
type EntryPoint struct {
	// Name is the entry point's name, in lowercase.
	Name string
	// Address and Port are where it listens; Address is "" for every
	// address.
	Address string
	Port    int64
	// TLS is set when every router on the entry point uses TLS
	// (http.tls), CertResolver to the resolver it names there.
	TLS          bool
	CertResolver string
	// RedirectTo is the entry point every request is redirected to
	// (http.redirections.entryPoint.to).
	RedirectTo string
	// AsDefault marks an entry point routers without entryPoints use.
	AsDefault bool
}

// NewStatic reads the static configuration from its keys, filling in what
// Traefik fills in: the `http` entry point on :80 when none is configured,
// and the `traefik` one on :8080 for an insecure API.
func NewStatic(k Keys) Static {
	s := Static{
		FileFilename:           k["providers.file.filename"],
		FileDirectory:          k["providers.file.directory"],
		Docker:                 k.Enabled("providers.docker"),
		DockerExposedByDefault: k.Bool("providers.docker.exposedbydefault", true),
		DockerDefaultRule:      k["providers.docker.defaultrule"],
		ACMEStorage:            map[string]string{},
		APIInsecure:            k.Bool("api.insecure", false),
		APIDashboard:           k.Bool("api.dashboard", true),
	}
	if s.DockerDefaultRule == "" {
		s.DockerDefaultRule = DefaultDockerRule
	}
	for _, r := range k.Names("certificatesresolvers") {
		storage := k["certificatesresolvers."+r+".acme.storage"]
		if storage == "" {
			storage = "acme.json"
		}
		s.ACMEStorage[r] = storage
	}

	names := k.Names("entrypoints")
	if len(names) == 0 {
		s.EntryPoints = append(s.EntryPoints, EntryPoint{Name: "http", Port: 80})
	}
	for _, name := range names {
		p := "entrypoints." + name
		address, port, ok := ParseAddress(k[p+".address"])
		if !ok {
			continue
		}
		s.EntryPoints = append(s.EntryPoints, EntryPoint{
			Name:         name,
			Address:      address,
			Port:         port,
			TLS:          k.Enabled(p + ".http.tls"),
			CertResolver: k[p+".http.tls.certresolver"],
			RedirectTo:   strings.ToLower(k[p+".http.redirections.entrypoint.to"]),
			AsDefault:    k.Bool(p+".asdefault", false),
		})
	}
	if s.APIInsecure && !slices.Contains(names, InternalEntryPoint) {
		s.EntryPoints = append(s.EntryPoints, EntryPoint{Name: InternalEntryPoint, Port: 8080})
		slices.SortFunc(s.EntryPoints, func(a, b EntryPoint) int { return strings.Compare(a.Name, b.Name) })
	}
	return s
}

// DefaultEntryPoints are the entry points a router without entryPoints
// listens on: the ones marked asDefault, or else every TCP entry point but
// the internal one.
func (s Static) DefaultEntryPoints() []string {
	marked := slices.ContainsFunc(s.EntryPoints, func(ep EntryPoint) bool { return ep.AsDefault })
	var names []string
	for _, ep := range s.EntryPoints {
		if marked && !ep.AsDefault {
			continue
		}
		if ep.Name == InternalEntryPoint {
			continue
		}
		names = append(names, ep.Name)
	}
	return names
}

// ParseAddress reads an entry point address, `[host]:port[/tcp|/udp]`. It
// reports false for a UDP entry point and for an address without a port.
func ParseAddress(s string) (string, int64, bool) {
	s = strings.TrimSpace(s)
	switch {
	case strings.HasSuffix(strings.ToLower(s), "/udp"):
		return "", 0, false
	case strings.HasSuffix(strings.ToLower(s), "/tcp"):
		s = s[:len(s)-len("/tcp")]
	}
	i := strings.LastIndex(s, ":")
	if i < 0 {
		return "", 0, false
	}
	port, err := strconv.ParseInt(s[i+1:], 10, 64)
	if err != nil || port <= 0 || port > 65535 {
		return "", 0, false
	}
	host := strings.TrimSuffix(strings.TrimPrefix(s[:i], "["), "]")
	return host, port, true
}
