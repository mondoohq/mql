// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"helm.sh/helm/v3/pkg/strvals"
)

// Option keys carried on inventory.Config.Options. Scalars are stored
// verbatim; repeatable flags are JSON-encoded string arrays (Options is
// a map[string]string, so a list has to be serialized).
const (
	OptionPath        = "path"
	OptionValues      = "values"       // -f / --values, JSON []string
	OptionSet         = "set"          // --set, JSON []string of key=val
	OptionSetString   = "set-string"   // --set-string, JSON []string
	OptionSetJSON     = "set-json"     // --set-json, JSON []string
	OptionSetFile     = "set-file"     // --set-file, JSON []string
	OptionReleaseName = "release-name" // release name override
	OptionNamespace   = "namespace"    // release namespace override
	OptionKubeVersion = "kube-version" // target .Capabilities.KubeVersion
	OptionAPIVersions = "api-versions" // -a / --api-versions, JSON []string
	OptionIsUpgrade   = "is-upgrade"   // ".Release.IsUpgrade" toggle ("true")

	// remote-fetch options (workstream 3)
	OptionRepo             = "repo"              // chart repository URL for a named chart
	OptionVersion          = "version"           // chart version to pull
	OptionUsername         = "username"          // registry/repo basic-auth user
	OptionPassword         = "password"          // registry/repo basic-auth password
	OptionRepositoryConfig = "repository-config" // helm repositories.yaml path
	OptionRepositoryCache  = "repository-cache"  // helm repo cache dir
)

// RenderOptions is the parsed, typed view of the render-affecting
// connection options. It mirrors helm's own install/template inputs so
// the rendered manifests match what `helm install` would produce.
type RenderOptions struct {
	ValueFiles   []string
	Values       []string
	StringValues []string
	JSONValues   []string
	FileValues   []string
	ReleaseName  string
	Namespace    string
	KubeVersion  string
	APIVersions  []string
	IsUpgrade    bool
}

// RenderOptions returns the parsed render configuration for this
// connection. Namespace defaults to "default" to match helm.
func (c *HelmConnection) RenderOptions() RenderOptions {
	return c.renderOpts
}

func parseRenderOptions(opts map[string]string) RenderOptions {
	ro := RenderOptions{
		ValueFiles:   decodeStringList(opts[OptionValues]),
		Values:       decodeStringList(opts[OptionSet]),
		StringValues: decodeStringList(opts[OptionSetString]),
		JSONValues:   decodeStringList(opts[OptionSetJSON]),
		FileValues:   decodeStringList(opts[OptionSetFile]),
		ReleaseName:  opts[OptionReleaseName],
		Namespace:    opts[OptionNamespace],
		KubeVersion:  opts[OptionKubeVersion],
		APIVersions:  decodeStringList(opts[OptionAPIVersions]),
		IsUpgrade:    opts[OptionIsUpgrade] == "true",
	}
	if ro.Namespace == "" {
		ro.Namespace = "default"
	}
	return ro
}

// decodeStringList parses a JSON-encoded []string option. An empty or
// malformed value yields nil — render options are best-effort, never a
// hard connection failure.
func decodeStringList(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil
	}
	return out
}

// EncodeStringList serializes a []string for storage in
// inventory.Config.Options. Exposed so ParseCLI can encode list flags.
func EncodeStringList(vals []string) string {
	if len(vals) == 0 {
		return ""
	}
	b, err := json.Marshal(vals)
	if err != nil {
		return ""
	}
	return string(b)
}

// SetKeys returns the value paths that the --set, --set-string, --set-json
// and --set-file overrides assign, in the order the flags were given, each
// path listed once. Only the keys are returned, never the values, because an
// override often carries a secret. Each flag is parsed with helm's own parser,
// so `a.b=1,c={x,y}` yields `a.b` and `c`. A key that contains a dot is
// written with the dot escaped (`podAnnotations.example\.com/name`), as on
// the helm command line. A path stops at a list: `a[0].b=1` yields `a`.
// --set-file never reads the file it names.
func (ro RenderOptions) SetKeys() []string {
	var out []string
	add := func(m map[string]any) {
		for _, k := range valuePaths(m, "") {
			if !slices.Contains(out, k) {
				out = append(out, k)
			}
		}
	}
	parse := func(flag string, vals []string, fn func(string, map[string]any) error) {
		for _, v := range vals {
			m := map[string]any{}
			if err := fn(v, m); err != nil {
				log.Debug().Err(err).Str("flag", flag).Msg("helm: cannot read the keys of a value override")
				continue
			}
			add(m)
		}
	}
	parse("set", ro.Values, strvals.ParseInto)
	parse("set-string", ro.StringValues, strvals.ParseIntoString)
	parse("set-json", ro.JSONValues, strvals.ParseJSON)
	parse("set-file", ro.FileValues, func(s string, m map[string]any) error {
		return strvals.ParseIntoFile(s, m, func([]rune) (any, error) { return "", nil })
	})
	if out == nil {
		return []string{}
	}
	return out
}

// valuePaths lists the leaf paths of a values map, keys sorted at each level
// so the result is stable. A nested map is descended; any other value (a
// scalar, a list, null or an empty map) ends the path.
func valuePaths(m map[string]any, prefix string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var out []string
	for _, k := range keys {
		path := strings.ReplaceAll(k, ".", `\.`)
		if prefix != "" {
			path = prefix + "." + path
		}
		if sub, ok := m[k].(map[string]any); ok && len(sub) > 0 {
			out = append(out, valuePaths(sub, path)...)
			continue
		}
		out = append(out, path)
	}
	return out
}

// RedactLocation returns a path or URL safe to report: a URL loses its user
// name, password, query string and fragment (any of which can carry a
// credential, such as a signed download token). Anything that is not a URL
// with a scheme and a host is returned unchanged.
func RedactLocation(s string) string {
	u, err := url.Parse(s)
	if err != nil {
		// An unparsable URL may still carry user:password@ before the host.
		scheme, rest, ok := strings.Cut(s, "://")
		if !ok {
			return s
		}
		host, path, _ := strings.Cut(rest, "/")
		if _, after, found := strings.CutLast(host, "@"); found {
			host = after
		}
		path, _, _ = strings.Cut(path, "?")
		path, _, _ = strings.Cut(path, "#")
		if path == "" {
			return scheme + "://" + host
		}
		return scheme + "://" + host + "/" + path
	}
	if u.Scheme == "" || u.Host == "" {
		return s
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	return u.String()
}
