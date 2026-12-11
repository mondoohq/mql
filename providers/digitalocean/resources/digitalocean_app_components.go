// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/url"
	"regexp"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// ----- Credential redaction -----

// userinfoPassword matches the password half of a URL's userinfo, for input
// url.Parse rejects.
var userinfoPassword = regexp.MustCompile(`(://[^/@:]*):[^/@]*@`)

// redactURLPassword removes a password embedded in a URL's userinfo, keeping
// the username, host, port and path. Log-sink and clone URLs are routinely
// written as https://user:password@host, and the address is worth reporting
// while the password must never be.
func redactURLPassword(raw string) string {
	if raw == "" {
		return raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return userinfoPassword.ReplaceAllString(raw, "$1@")
	}
	if u.User == nil {
		return raw
	}
	if _, has := u.User.Password(); !has {
		return raw
	}
	u.User = url.User(u.User.Username())
	return u.String()
}

// ----- App Platform components -----

// appComponentSource is the source of a component's code, flattened across
// the Git providers and container images.
type appComponentSource struct {
	sourceType        string
	repository        string
	branch            string
	deployOnPush      bool
	imageRegistryType string
	imageRegistry     string
	imageTag          string
	imageDigest       string
	hasRegistryCreds  bool
}

// buildableSource is the part of a component spec that names where its code
// comes from. Every component type except databases implements it.
type buildableSource interface {
	GetGit() *godo.GitSourceSpec
	GetGitHub() *godo.GitHubSourceSpec
	GetGitLab() *godo.GitLabSourceSpec
	GetBitbucket() *godo.BitbucketSourceSpec
}

// componentSource reads the source a component builds or deploys from.
//
// The registry credentials of an image source are a secret: only whether
// they are set is reported. A clone URL may embed a token, so its password
// is removed.
func componentSource(c godo.AppComponentSpec) appComponentSource {
	var s appComponentSource
	if ic, ok := c.(interface{ GetImage() *godo.ImageSourceSpec }); ok {
		if img := ic.GetImage(); img != nil {
			s.sourceType = "image"
			s.repository = img.Repository
			s.imageRegistryType = string(img.RegistryType)
			s.imageRegistry = img.Registry
			s.imageTag = img.Tag
			s.imageDigest = img.Digest
			s.hasRegistryCreds = img.RegistryCredentials != ""
			if img.DeployOnPush != nil {
				s.deployOnPush = img.DeployOnPush.Enabled
			}
			return s
		}
	}
	b, ok := c.(buildableSource)
	if !ok {
		return s
	}
	switch {
	case b.GetGitHub() != nil:
		g := b.GetGitHub()
		s.sourceType, s.repository, s.branch, s.deployOnPush = "github", g.Repo, g.Branch, g.DeployOnPush
	case b.GetGitLab() != nil:
		g := b.GetGitLab()
		s.sourceType, s.repository, s.branch, s.deployOnPush = "gitlab", g.Repo, g.Branch, g.DeployOnPush
	case b.GetBitbucket() != nil:
		g := b.GetBitbucket()
		s.sourceType, s.repository, s.branch, s.deployOnPush = "bitbucket", g.Repo, g.Branch, g.DeployOnPush
	case b.GetGit() != nil:
		g := b.GetGit()
		s.sourceType, s.repository, s.branch = "git", redactURLPassword(g.RepoCloneURL), g.Branch
	}
	return s
}

// appComponentRuntime is the sizing and networking of a component.
type appComponentRuntime struct {
	instanceSizeSlug string
	instanceCount    int64
	autoscaleMin     *int64
	autoscaleMax     *int64
	httpPort         *int64
	internalPorts    []any
	routes           []any
}

func routePaths(routes []*godo.AppRouteSpec) []any {
	out := []any{}
	for _, rt := range routes {
		if rt == nil {
			continue
		}
		out = append(out, rt.Path)
	}
	return out
}

// componentRoutes returns the path prefixes the app's ingress routes to a
// component. The platform moves component routes into the app-level ingress
// rules, so the deprecated per-component routes are empty on a deployed app;
// they are used only for a spec that has no ingress rules.
func componentRoutes(spec *godo.AppSpec, name string, legacy []any) []any {
	if spec == nil || spec.Ingress == nil || len(spec.Ingress.Rules) == 0 {
		return legacy
	}
	out := []any{}
	for _, rule := range spec.Ingress.Rules {
		if rule == nil || rule.Component == nil || rule.Component.Name != name ||
			rule.Match == nil || rule.Match.Path == nil {
			continue
		}
		switch {
		case rule.Match.Path.Prefix != nil:
			out = append(out, *rule.Match.Path.Prefix)
		case rule.Match.Path.Exact != nil:
			out = append(out, *rule.Match.Path.Exact)
		}
	}
	return out
}

func autoscaleBounds(a *godo.AppAutoscalingSpec) (lo, hi *int64) {
	if a == nil {
		return nil, nil
	}
	mn, mx := a.MinInstanceCount, a.MaxInstanceCount
	return &mn, &mx
}

// componentRuntime reads sizing, autoscaling, ports and routes. Fields a
// component type does not have stay at their empty value, or null for the
// autoscaling bounds and the HTTP port.
func componentRuntime(c godo.AppComponentSpec) appComponentRuntime {
	rt := appComponentRuntime{internalPorts: []any{}, routes: []any{}}
	switch t := c.(type) {
	case *godo.AppServiceSpec:
		rt.instanceSizeSlug, rt.instanceCount = t.InstanceSizeSlug, t.InstanceCount
		rt.autoscaleMin, rt.autoscaleMax = autoscaleBounds(t.Autoscaling)
		// An unset port means the platform default applies, which the spec
		// does not name, so it is reported as unknown rather than zero.
		if t.HTTPPort != 0 {
			port := t.HTTPPort
			rt.httpPort = &port
		}
		for _, p := range t.InternalPorts {
			rt.internalPorts = append(rt.internalPorts, p)
		}
		rt.routes = routePaths(t.Routes)
	case *godo.AppWorkerSpec:
		rt.instanceSizeSlug, rt.instanceCount = t.InstanceSizeSlug, t.InstanceCount
		rt.autoscaleMin, rt.autoscaleMax = autoscaleBounds(t.Autoscaling)
	case *godo.AppJobSpec:
		rt.instanceSizeSlug, rt.instanceCount = t.InstanceSizeSlug, t.InstanceCount
	case *godo.AppStaticSiteSpec:
		rt.routes = routePaths(t.Routes)
	case *godo.AppFunctionsSpec:
		rt.routes = routePaths(t.Routes)
	}
	return rt
}

// appComponentOps is how a component is built, started, health checked,
// and stopped. Members a component type lacks, or its spec leaves unset, are
// null rather than an invented empty value.
type appComponentOps struct {
	protocol                    *llx.RawData
	healthCheckHTTPPath         *llx.RawData
	healthCheckPort             *llx.RawData
	livenessHealthCheckHTTPPath *llx.RawData
	terminationGracePeriod      *llx.RawData
	runCommand                  *llx.RawData
	buildCommand                *llx.RawData
	dockerfilePath              *llx.RawData
}

// componentOps reads the build, run, health check, and termination settings
// of a component.
func componentOps(c godo.AppComponentSpec) appComponentOps {
	ops := appComponentOps{
		protocol:                    llx.NilData,
		healthCheckHTTPPath:         llx.NilData,
		healthCheckPort:             llx.NilData,
		livenessHealthCheckHTTPPath: llx.NilData,
		terminationGracePeriod:      llx.NilData,
		runCommand:                  llx.NilData,
		buildCommand:                llx.NilData,
		dockerfilePath:              llx.NilData,
	}
	liveness := func(h *godo.HealthCheckSpec) {
		if h != nil {
			ops.livenessHealthCheckHTTPPath = stringOrNull(h.HTTPPath)
		}
	}
	switch t := c.(type) {
	case *godo.AppServiceSpec:
		ops.protocol = stringOrNull(string(t.Protocol))
		if t.HealthCheck != nil {
			// http_path replaced the deprecated path; a spec written before
			// the rename still carries only the old one.
			path := t.HealthCheck.HTTPPath
			if path == "" {
				path = t.HealthCheck.Path
			}
			ops.healthCheckHTTPPath = stringOrNull(path)
			ops.healthCheckPort = intOrNull(t.HealthCheck.Port)
		}
		liveness(t.LivenessHealthCheck)
		if t.Termination != nil {
			ops.terminationGracePeriod = intOrNull(int64(t.Termination.GracePeriodSeconds))
		}
		ops.runCommand = stringOrNull(t.RunCommand)
		ops.buildCommand = stringOrNull(t.BuildCommand)
		ops.dockerfilePath = stringOrNull(t.DockerfilePath)
	case *godo.AppWorkerSpec:
		liveness(t.LivenessHealthCheck)
		if t.Termination != nil {
			ops.terminationGracePeriod = intOrNull(int64(t.Termination.GracePeriodSeconds))
		}
		ops.runCommand = stringOrNull(t.RunCommand)
		ops.buildCommand = stringOrNull(t.BuildCommand)
		ops.dockerfilePath = stringOrNull(t.DockerfilePath)
	case *godo.AppJobSpec:
		if t.Termination != nil {
			ops.terminationGracePeriod = intOrNull(int64(t.Termination.GracePeriodSeconds))
		}
		ops.runCommand = stringOrNull(t.RunCommand)
		ops.buildCommand = stringOrNull(t.BuildCommand)
		ops.dockerfilePath = stringOrNull(t.DockerfilePath)
	case *godo.AppStaticSiteSpec:
		ops.buildCommand = stringOrNull(t.BuildCommand)
		ops.dockerfilePath = stringOrNull(t.DockerfilePath)
	}
	return ops
}

// appComponentSpecs returns the components of an app spec, leaving out
// database components, which have no source, sizing or routes.
func appComponentSpecs(spec *godo.AppSpec) []godo.AppComponentSpec {
	var out []godo.AppComponentSpec
	// ForEachAppComponentSpec never returns an error when the callback doesn't.
	_ = spec.ForEachAppComponentSpec(func(c godo.AppComponentSpec) error {
		if c == nil || c.GetType() == godo.AppComponentTypeDatabase {
			return nil
		}
		out = append(out, c)
		return nil
	})
	return out
}

func (r *mqlDigitaloceanApp) components() ([]any, error) {
	appID := r.Id.Data
	if appID == "" {
		return nil, errors.New("cannot list app components without an app id")
	}

	out := []any{}
	for _, c := range appComponentSpecs(r.cacheSpec) {
		// Component names are unique within an app across all component
		// types; the type is part of the key anyway so a spec that reused
		// a name could not alias two components.
		id, err := resourceID("digitalocean.app.component", appID, string(c.GetType()), c.GetName())
		if err != nil {
			return nil, err
		}
		src := componentSource(c)
		rt := componentRuntime(c)
		ops := componentOps(c)
		res, err := CreateResource(r.MqlRuntime, "digitalocean.app.component", map[string]*llx.RawData{
			"__id":                          llx.StringData(id),
			"appId":                         llx.StringData(appID),
			"name":                          llx.StringData(c.GetName()),
			"type":                          llx.StringData(string(c.GetType())),
			"sourceType":                    llx.StringData(src.sourceType),
			"repository":                    llx.StringData(src.repository),
			"branch":                        llx.StringData(src.branch),
			"deployOnPush":                  llx.BoolData(src.deployOnPush),
			"imageRegistryType":             llx.StringData(src.imageRegistryType),
			"imageRegistry":                 llx.StringData(src.imageRegistry),
			"imageTag":                      llx.StringData(src.imageTag),
			"imageDigest":                   llx.StringData(src.imageDigest),
			"registryCredentialsConfigured": llx.BoolData(src.hasRegistryCreds),
			"instanceSizeSlug":              llx.StringData(rt.instanceSizeSlug),
			"instanceCount":                 llx.IntData(rt.instanceCount),
			"autoscalingMinInstances":       llx.IntDataPtr(rt.autoscaleMin),
			"autoscalingMaxInstances":       llx.IntDataPtr(rt.autoscaleMax),
			"httpPort":                      llx.IntDataPtr(rt.httpPort),
			"internalPorts":                 llx.ArrayData(rt.internalPorts, types.Int),
			"routes":                        llx.ArrayData(componentRoutes(r.cacheSpec, c.GetName(), rt.routes), types.String),
			"protocol":                      ops.protocol,
			"healthCheckHttpPath":           ops.healthCheckHTTPPath,
			"healthCheckPort":               ops.healthCheckPort,
			"livenessHealthCheckHttpPath":   ops.livenessHealthCheckHTTPPath,
			"terminationGracePeriodSeconds": ops.terminationGracePeriod,
			"runCommand":                    ops.runCommand,
			"buildCommand":                  ops.buildCommand,
			"dockerfilePath":                ops.dockerfilePath,
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
