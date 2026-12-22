// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package manifest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/pkg/errors"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/k8s/connection/shared"
	"go.mondoo.com/mql/providers/k8s/connection/shared/distro"
	"go.mondoo.com/mql/providers/k8s/connection/shared/resources"
	"go.mondoo.com/mql/utils/urlx"
	admissionv1 "k8s.io/api/admission/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/version"
)

var _ plugin.Closer = (*Connection)(nil)

type Option func(*Connection)

func WithManifestFile(filename string) Option {
	return func(p *Connection) {
		p.manifestFile = filename
	}
}

func WithManifestContent(data []byte) Option {
	return func(p *Connection) {
		p.manifestContent = data
	}
}

func WithCloser(closer func()) Option {
	return func(p *Connection) {
		p.closer = closer
	}
}

// WithCache shares the read and parsed manifest with every other connection
// to the same manifest made through cache.
func WithCache(cache *Cache) Option {
	return func(p *Connection) {
		p.cache = cache
	}
}

type Connection struct {
	shared.ManifestParser
	plugin.Connection
	asset *inventory.Asset

	manifestFile    string
	manifestContent []byte
	closer          func()

	// The manifest as read and parsed, which may be shared with other
	// connections to it (see Cache). Kept separate from manifestContent, which
	// drives the stdin-vs-file platform-id hashing.
	cache    *Cache
	manifest *loaded
	release  func()
}

func NewGitConnection(id uint32, asset *inventory.Asset, opts ...Option) (shared.Connection, error) {
	path, closer, err := plugin.NewGitClone(asset)
	if err != nil {
		return nil, err
	}

	// After we have cloned the repo, we just work with the path. This makes sure consequent
	// connect calls will not trigger repo clone again.
	conf := asset.Connections[0]
	delete(conf.Options, shared.OPTION_GIT_HTTP)
	conf.Options[shared.OPTION_MANIFEST] = path

	opts = append(opts, WithCloser(closer), WithManifestFile(path))
	return NewConnection(id, asset, opts...)
}

func NewConnection(id uint32, asset *inventory.Asset, opts ...Option) (shared.Connection, error) {
	c := &Connection{
		Connection: plugin.NewConnection(id, asset),
		asset:      asset,
	}
	// --namespaces is a comma-separated list of globs and
	// --namespaces-exclude removes namespaces, as for a cluster connection.
	nsFilter, err := shared.NewNamespaceFilter(
		asset.Connections[0].Options[shared.OPTION_NAMESPACE],
		asset.Connections[0].Options[shared.OPTION_NAMESPACE_EXCLUDE],
	)
	if err != nil {
		return nil, err
	}

	for _, option := range opts {
		option(c)
	}

	clusterName := ""
	var key cacheKey
	var load func() (*loaded, error)
	if len(c.manifestContent) > 0 {
		clusterName = "K8s Manifest"
		digest := sha256.Sum256(c.manifestContent)
		key = cacheKey{digest: hex.EncodeToString(digest[:])}
		content := c.manifestContent
		load = func() (*loaded, error) {
			return parseManifest([]shared.ManifestFile{{Content: content}})
		}
	} else if c.manifestFile != "" {
		// Prefer the git repo (org/repo) for a stable, human-friendly name,
		// matching the Terraform static-analysis naming. The manifest path is a
		// temporary clone directory (e.g. mql-git-clone3841…) when discovered
		// from a git repository, so fall back to it only for local manifests.
		if url := asset.Connections[0].Options["ssh-url"]; url != "" {
			if _, org, repo, err := urlx.ParseGitSshUrl(url); err == nil {
				clusterName = "K8s Manifest " + org + "/" + repo
			}
		}
		if clusterName == "" {
			clusterName = "K8s Manifest " + shared.ProjectNameFromPath(c.manifestFile)
		}

		gitUrl := asset.Connections[0].Options[plugin.GitUrlOptionKey]
		absPath, err := filepath.Abs(c.manifestFile)
		if err != nil {
			absPath = c.manifestFile
		}
		key = cacheKey{path: absPath, gitUrl: gitUrl}
		manifestFile := c.manifestFile
		load = func() (*loaded, error) {
			sources, err := shared.LoadManifestFiles(manifestFile)
			if err != nil {
				return nil, err
			}
			if gitUrl != "" {
				// The clone is a temporary directory that is new on every scan,
				// so a file is reported by its path within the repository: the
				// path a user can open, and the same one on the next scan.
				for i, src := range sources {
					sources[i].Path = shared.RepositoryPath(manifestFile, src.Path)
				}
			}
			l, err := parseManifest(sources)
			if err != nil {
				return nil, err
			}
			if gc, found := plugin.ReadGitCheckout(manifestFile); found {
				l.checkout = &gc
			}
			return l, nil
		}
	} else {
		load = func() (*loaded, error) { return parseManifest(nil) }
	}

	c.manifest, c.release, err = c.cache.acquire(key, load)
	if err != nil {
		return nil, err
	}
	c.ManifestParser = c.manifest.parser.WithNamespaceFilter(nsFilter)

	// discovered assets pass by here
	// They already have a name, so do not override it here.
	if asset.Name == "" {
		asset.Name = clusterName
	}
	if gitPath := asset.Connections[0].Options[plugin.GitUrlOptionKey]; gitPath != "" {
		// if the GitUrlOptionKey is present, we want to sanitize the url and add it to the
		// asset labels so that we can later reference the git url where this object was found
		if asset.Labels == nil {
			asset.Labels = make(map[string]string)
		}
		asset.Labels[plugin.GitUrlOptionKey] = trimGitPath(gitPath)
	}
	// A manifest inside a git checkout carries the repository, branch and
	// commit as labels. Its identity stays the path, so assets keep their ids.
	if c.manifest.checkout != nil {
		c.manifest.checkout.SetLabels(asset)
	}

	// Zero objects means nothing Kubernetes was here, and connecting anyway
	// would pass every policy on a folder nothing was ever read from. For a
	// directory this is a count and not an error check, deliberately:
	// LoadManifestFile's walk already drops every file that does not decode as
	// a Kubernetes object, so plain config YAML, Helm templates full of Go
	// templating and policy bundles all arrive here as an empty set -- while a
	// single file the user named keeps reporting its own parse error.
	if len(c.ManifestParser.Objects) == 0 {
		c.release()
		return nil, fmt.Errorf("no Kubernetes objects found in %s: %w", c.manifestFile, plugin.ErrNoMatch)
	}

	return c, nil
}

// parseManifest parses the files in sources, as `kubectl apply` reads several
// files.
func parseManifest(sources []shared.ManifestFile) (*loaded, error) {
	parser, err := shared.NewManifestFilesParser(sources)
	if err != nil {
		return nil, err
	}
	return &loaded{sources: sources, parser: parser}, nil
}

// ManifestContents returns the text of each manifest file keyed by its path.
func (c *Connection) ManifestContents() map[string]string {
	contents, _ := c.manifest.source()
	return contents
}

// ObjectPosition returns where the manifest declares an object returned by
// Resources, with lines counted from the start of the file. It reports false
// for an object no file declares, such as a synthesized CRD, and for manifest
// content passed in directly, which has no file to point at.
func (c *Connection) ObjectPosition(obj any, objectID string) (shared.SourcePosition, bool) {
	path, key, ok := c.ObjectPositionKey(obj, objectID)
	if !ok || path == "" {
		return shared.SourcePosition{}, false
	}
	_, positions := c.manifest.source()
	pos, ok := positions[path][key]
	return pos, ok
}

func trimGitPath(gitPath string) string {
	return strings.TrimSuffix(gitPath, ".git")
}

func (c *Connection) Close() {
	if c.release != nil {
		c.release()
	}
	if c.closer != nil {
		c.closer()
	}
}

func (c *Connection) ServerVersion() *version.Info {
	return nil
}

// Distro is unknown: there is no API server.
func (c *Connection) Distro() *distro.Result {
	return &distro.Result{Name: distro.Unknown, Evidence: map[string]distro.Evidence{}}
}

func (c *Connection) SupportedResourceTypes() (*resources.ApiResourceIndex, error) {
	return c.ManifestParser.SupportedResourceTypes()
}

func (c *Connection) Name() string {
	return c.asset.Name
}

func (c *Connection) Runtime() string {
	return "k8s-manifest"
}

func (c *Connection) Platform() *inventory.Platform {
	return &inventory.Platform{
		Name:                  "k8s-manifest",
		Family:                []string{"k8s"},
		Kind:                  "code",
		Runtime:               c.Runtime(),
		Title:                 "Kubernetes Manifest",
		TechnologyUrlSegments: []string{"iac", "k8s-manifest"},
	}
}

func (c *Connection) Asset() *inventory.Asset {
	return c.asset
}

func (c *Connection) BasePlatformId() (string, error) {
	manifestHash, err := c.manifestHash()
	if err != nil {
		return "", err
	}
	return shared.IdPrefix + manifestHash, nil
}

func (c *Connection) AssetId() (string, error) {
	// If we are doing an admission control scan, we have 1 resource in the manifest and it has a UID.
	// Instead of using the file path to generate the ID, use the resource UID. We do this because for
	// CI/CD scans, the manifest is stored in a random file. This means we can potentially be scanning
	// the same resource multiple times but it will result in different assets because of the random
	// file name.

	if len(c.Objects) == 1 && c.asset.Platform.Runtime == "k8s-admission" {
		o, err := meta.Accessor(c.Objects[0])
		if err == nil {
			if o.GetUID() != "" {
				return shared.NewPlatformId(string(o.GetUID())), nil
			}
		}
	}

	manifestHash, err := c.manifestHash()
	if err != nil {
		return "", err
	}
	return shared.NewPlatformId(manifestHash), nil
}

func (c *Connection) manifestHash() (string, error) {
	h := sha256.New()

	// special handling for embedded content (e.g. piped in via stdin)
	if len(c.manifestContent) > 0 {
		h.Write([]byte("stdin"))
		return hex.EncodeToString(h.Sum(nil)), nil
	}

	// A git repository is cloned into a fresh temporary directory on every
	// scan, so its path would mint a new asset each time. Hash the repository
	// URL instead.
	if gitUrl := c.asset.Connections[0].Options[plugin.GitUrlOptionKey]; gitUrl != "" {
		h.Write([]byte(trimGitPath(gitUrl)))
		return hex.EncodeToString(h.Sum(nil)), nil
	}

	_, err := os.Stat(c.manifestFile)
	if err != nil {
		return "", errors.Wrap(err, "could not determine platform identifier for "+c.manifestFile)
	}

	absPath, err := filepath.Abs(c.manifestFile)
	if err != nil {
		return "", errors.Wrap(err, "could not determine platform identifier for "+c.manifestFile)
	}

	h.Write([]byte(absPath))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func (c *Connection) InventoryConfig() *inventory.Config {
	return c.asset.Connections[0]
}

func (p *Connection) AdmissionReviews() ([]admissionv1.AdmissionReview, error) {
	return []admissionv1.AdmissionReview{}, nil
}
