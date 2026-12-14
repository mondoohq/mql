// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"github.com/aws-cloudformation/rain/cft"
	"github.com/aws-cloudformation/rain/cft/parse"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"gopkg.in/yaml.v3"
)

// maxTemplateSize bounds the file this connection reads. CloudFormation
// accepts at most 1 MB through S3 (51,200 bytes inline), so a file ten times
// that size is not a template, and reading it whole into memory (twice, as
// bytes and as a string) would only cost the scan.
const maxTemplateSize = 10 << 20

var (
	_ plugin.Connection = (*CloudformationConnection)(nil)
	_ plugin.Closer     = (*CloudformationConnection)(nil)
)

type CloudformationConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset
	// Add custom connection fields here
	path        string
	content     string
	lines       []string
	linesOnce   sync.Once
	cftTemplate cft.Template
	closer      func()
	// cloneRoot is the directory a git connection cloned into, "" for a
	// path the user gave.
	cloneRoot string
}

func NewCloudformationConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*CloudformationConnection, error) {
	conn := &CloudformationConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}
	// initialize your connection here
	if len(asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}

	// If a git clone is performed below, clean up the temporary directory on any
	// error path. Close() is a no-op when nothing was cloned, and the guard is
	// disarmed once the connection is returned and takes ownership of cleanup.
	cleanupClone := true
	defer func() {
		if cleanupClone {
			conn.Close()
		}
	}()

	cc := asset.Connections[0]
	path := cc.Options["path"]
	// When discovered from a git repository (e.g. by the GitHub provider) the
	// asset carries the repo URL plus a repo-relative path to the template.
	// Clone the repo and resolve the template within the checkout. We keep the
	// repo-relative path in the options so the detector can build a stable,
	// human-friendly asset name and platform ID from the repo rather than the
	// temporary clone directory.
	if _, ok := cc.Options["http-url"]; ok {
		clonePath, closer, err := plugin.NewGitClone(asset)
		if err != nil {
			return nil, err
		}
		conn.closer = closer
		conn.cloneRoot = clonePath
		path = filepath.Join(clonePath, path)
	}
	conn.path = path

	// Read the raw bytes up front and parse from them, so we can later extract
	// the source text a resource/output/parameter spans for file-context.
	// The provider reads one template. A directory would otherwise fail in
	// ReadFile with a bare "read <dir>: is a directory".
	if fi, err := os.Stat(path); err == nil {
		if fi.IsDir() {
			return nil, fmt.Errorf("%s is a directory, the cloudformation provider reads a single template file: pass the path of the template", path)
		}
		if fi.Size() > maxTemplateSize {
			log.Debug().Str("path", path).Int64("size", fi.Size()).
				Msg("cloudformation: file is larger than any CloudFormation template, not reading it")
			return nil, fmt.Errorf("%s is %d bytes, larger than any CloudFormation template: %w", path, fi.Size(), plugin.ErrNoMatch)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	// Convert to a string once here; nodeContext extracts source ranges from it
	// for every resource/output/parameter, and a per-call []byte->string copy of
	// a large template would be wasteful.
	conn.content = string(data)

	// Look for a section key before parsing, not after. This opt-in matches every
	// .yaml, .yml, .json and .template in a tree, so most of what reaches here
	// is somebody else's file -- and a Helm template full of Go templating is
	// not valid YAML at all, so a parse-first gate would report "invalid YAML"
	// for every chart in a repository instead of simply not claiming it.
	//
	// With the marker present, a parse failure is what it looks like: a
	// CloudFormation template that is broken, which stays a reported error.
	if !hasTemplateMarker(data) {
		return nil, fmt.Errorf("%s is not a CloudFormation or SAM template, it declares no CloudFormation section: %w", path, plugin.ErrNoMatch)
	}

	cftTemplate, err := parseTemplate(data)
	if err != nil {
		return nil, err
	}
	conn.cftTemplate = *cftTemplate

	// The textual marker above can fire on a file that merely has one of the
	// words as a top-level key, so confirm it against the parsed document:
	// parse.Reader accepts any well-formed YAML or JSON, and a CodeDeploy
	// AppSpec or a CodePipeline template configuration would otherwise connect
	// as an empty stack that passes every policy.
	if !isTemplate(cftTemplate) {
		return nil, fmt.Errorf("%s is not a CloudFormation or SAM template, it declares no CloudFormation section: %w", path, plugin.ErrNoMatch)
	}

	cleanupClone = false
	return conn, nil
}

// templateSections is CloudFormation's top-level vocabulary.
//
// Deliberately the whole set rather than just Resources: a template fragment
// carrying only Parameters, Mappings or Outputs is a real thing to scan, and
// SAM templates lead with Transform. Some foreign documents share a word with
// it (a CodeDeploy AppSpec has Resources, a CodePipeline template
// configuration has Parameters), which isTemplate tells apart by shape.
var templateSections = []cft.Section{
	cft.AWSTemplateFormatVersion, cft.Resources, cft.Description, cft.Metadata,
	cft.Parameters, cft.Rules, cft.Mappings, cft.Conditions, cft.Transform,
	cft.Outputs,
	// SAM's Globals section, which cft has no constant for.
	"Globals",
}

// languageExtensionTags are the short forms of the intrinsic functions the
// AWS::LanguageExtensions transform adds that cft.Tags does not know. Left
// alone, `!Length [a, b]` would read as the plain list `[a, b]`.
var languageExtensionTags = map[string]string{
	"!Length":       "Fn::Length",
	"!ToJsonString": "Fn::ToJsonString",
}

// parseTemplate parses a template like parse.String, after first wrapping the
// short-form tags rain does not know into their `Fn::` mapping form, the same
// way rain wraps the ones it does know.
func parseTemplate(data []byte) (*cft.Template, error) {
	var n yaml.Node
	if err := yaml.Unmarshal(data, &n); err != nil {
		return nil, fmt.Errorf("invalid YAML: %s", err)
	}
	wrapLanguageExtensionTags(&n, 0)
	template, err := parse.Node(&n)
	if err != nil {
		return nil, err
	}
	if template == nil {
		return nil, errors.New("cftTemplate is nil")
	}
	return template, nil
}

func wrapLanguageExtensionTags(n *yaml.Node, depth int) {
	// yaml.v3 caps nesting depth while parsing; this matches it so a
	// hand-built tree cannot recurse without bound.
	if n == nil || depth > 10000 {
		return
	}
	if fn, ok := languageExtensionTags[n.Tag]; ok {
		body := *n
		body.Tag = ""
		if n.Kind == yaml.ScalarNode && n.Value == "" {
			body.Tag = "!!str"
		}
		*n = yaml.Node{
			Kind:   yaml.MappingNode,
			Tag:    "!!map",
			Line:   n.Line,
			Column: n.Column,
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: fn, Line: n.Line, Column: n.Column},
				&body,
			},
		}
	}
	for _, c := range n.Content {
		wrapLanguageExtensionTags(c, depth+1)
	}
}

// Top-level section keys. A YAML block key starts at column 0, quoted or
// not, or follows an explicit-key `? ` there, so the word in a comment, in a
// CRD description or in a nested key does not count. A flow document (JSON,
// or YAML written as `{Resources: ...}`) carries no layout, so it matches the
// key, quoted or not, anywhere. Both stay generous: isTemplate on the parsed
// document is the real gate.
var (
	yamlSectionKey = regexp.MustCompile(`(?m)^(["']?(` + sectionAlternation() + `)["']?[ \t]*:|\?[ \t]+["']?(` + sectionAlternation() + `)["']?[ \t]*(:|$))`)
	flowSectionKey = regexp.MustCompile(`["']?\b(` + sectionAlternation() + `)\b["']?\s*:`)
)

func sectionAlternation() string {
	names := make([]string, len(templateSections))
	for i, section := range templateSections {
		names[i] = regexp.QuoteMeta(string(section))
	}
	return strings.Join(names, "|")
}

// hasTemplateMarker reports whether the raw document has a CloudFormation
// section as a top-level key. Deliberately textual: it only decides whether
// the file is worth parsing, and isTemplate is what actually decides whether
// it is a template.
//
// It runs before the parse because this opt-in matches every .yaml, .yml,
// .json and .template in a tree, so most of what reaches here is somebody
// else's file -- and a Helm template full of Go templating is not valid YAML at
// all, so a parse-first gate would report "invalid YAML" for every chart in a
// repository rather than simply not claiming it.
func hasTemplateMarker(data []byte) bool {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if trimmed := bytes.TrimLeft(data, " \t\r\n"); len(trimmed) > 0 && trimmed[0] == '{' {
		return flowSectionKey.Match(data)
	}
	return yamlSectionKey.Match(data)
}

// awsResourceType matches the resource types AWS itself defines, the custom
// resources and the Alexa skill resource.
var awsResourceType = regexp.MustCompile(`^(AWS|Custom|Alexa)::`)

// isTemplate reports whether a parsed document is a CloudFormation or SAM
// template, or a fragment of one. Any one of these is enough:
//
//   - it names a format version or a Transform, which nothing else does
//   - its Resources section declares a resource of an AWS, Custom or Alexa type
//   - every top-level key is a CloudFormation section, and the sections that
//     have a known member shape have it: Resources a mapping, Parameters a
//     member with a Type. This keeps fragments (a Mappings or Outputs file,
//     a template using only third-party registry types) while turning away a
//     CodeDeploy AppSpec (`version`, `Hooks`) and a CodePipeline template
//     configuration (`Tags`, `StackPolicy`, or Parameters with plain values).
func isTemplate(template *cft.Template) bool {
	root := rootMapping(template)
	if root == nil {
		return false
	}
	if hasSection(template, cft.AWSTemplateFormatVersion) || hasSection(template, cft.Transform) {
		return true
	}

	onlySections := true
	for i := 0; i+1 < len(root.Content); i += 2 {
		if !isSectionName(root.Content[i].Value) {
			onlySections = false
		}
	}

	resources := sectionValue(root, cft.Resources)
	if resources != nil && resources.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(resources.Content); i += 2 {
			body := resolveAlias(resources.Content[i+1])
			if body == nil || body.Kind != yaml.MappingNode {
				continue
			}
			if t := typeOf(body); awsResourceType.MatchString(t) {
				return true
			}
		}
	}
	if !onlySections {
		return false
	}
	if resources != nil && resources.Kind != yaml.MappingNode && resources.ShortTag() != "!!null" {
		return false
	}
	if params := sectionValue(root, cft.Parameters); params != nil && params.Kind == yaml.MappingNode {
		typed := false
		for i := 0; i+1 < len(params.Content); i += 2 {
			body := resolveAlias(params.Content[i+1])
			if body != nil && body.Kind == yaml.MappingNode && typeOf(body) != "" {
				typed = true
				break
			}
		}
		if !typed && len(params.Content) > 0 {
			return false
		}
	}
	return true
}

func isSectionName(name string) bool {
	for _, section := range templateSections {
		if name == string(section) {
			return true
		}
	}
	return false
}

// typeOf returns the literal Type of a resource or parameter body, following
// a merge key one level the way most templates use one (`<<: *base`).
func typeOf(body *yaml.Node) string {
	var merges []*yaml.Node
	for i := 0; i+1 < len(body.Content); i += 2 {
		k, v := body.Content[i], resolveAlias(body.Content[i+1])
		if k.Value == "Type" && v != nil && v.Kind == yaml.ScalarNode {
			return v.Value
		}
		if k.Value == "<<" || k.Tag == "!!merge" {
			merges = append(merges, v)
		}
	}
	for _, m := range merges {
		if m == nil {
			continue
		}
		candidates := []*yaml.Node{m}
		if m.Kind == yaml.SequenceNode {
			candidates = m.Content
		}
		for _, c := range candidates {
			c = resolveAlias(c)
			if c == nil || c.Kind != yaml.MappingNode {
				continue
			}
			for i := 0; i+1 < len(c.Content); i += 2 {
				v := resolveAlias(c.Content[i+1])
				if c.Content[i].Value == "Type" && v != nil && v.Kind == yaml.ScalarNode {
					return v.Value
				}
			}
		}
	}
	return ""
}

func resolveAlias(n *yaml.Node) *yaml.Node {
	for i := 0; n != nil && n.Kind == yaml.AliasNode && i < 100; i++ {
		n = n.Alias
	}
	return n
}

func rootMapping(template *cft.Template) *yaml.Node {
	if template == nil || template.Node == nil || len(template.Node.Content) == 0 {
		return nil
	}
	root := template.Node.Content[0]
	if root == nil || root.Kind != yaml.MappingNode {
		return nil
	}
	return root
}

// sectionValue returns the value of a top-level section, nil when absent.
func sectionValue(root *yaml.Node, section cft.Section) *yaml.Node {
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == string(section) {
			return resolveAlias(root.Content[i+1])
		}
	}
	return nil
}

// hasSection reports whether the template's root mapping carries the named
// section.
//
// Written out rather than calling cft.Template.HasSection, which indexes
// Node.Content[0] unguarded: an empty file and one holding only comments both
// parse into a template with no content at all, and the iac walk offers every
// *.yaml in a tree to this connection.
func hasSection(template *cft.Template, section cft.Section) bool {
	root := rootMapping(template)
	if root == nil {
		return false
	}
	for i := 0; i+1 < len(root.Content); i += 2 {
		if root.Content[i].Value == string(section) {
			return true
		}
	}
	return false
}

// CloneRoot is the directory a git connection cloned into, or "" when the
// connection reads a path the user gave.
func (c *CloudformationConnection) CloneRoot() string {
	return c.cloneRoot
}

// Close cleans up any temporary directory created by a git clone.
func (c *CloudformationConnection) Close() {
	if c.closer != nil {
		c.closer()
	}
}

func (c *CloudformationConnection) Name() string {
	return "cloudformation"
}

func (c *CloudformationConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *CloudformationConnection) CftTemplate() cft.Template {
	return c.cftTemplate
}

// Path returns the template file path this connection was opened with.
func (c *CloudformationConnection) Path() string {
	return c.path
}

// DisplayPath is the template path as a user knows it: relative to the
// repository for a template read from a git clone, whose checkout sits in a
// temporary directory that changes on every scan, and as given otherwise.
func (c *CloudformationConnection) DisplayPath() string {
	if c.cloneRoot == "" {
		return c.path
	}
	rel, err := filepath.Rel(c.cloneRoot, c.path)
	if err != nil || rel == "." || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return c.path
	}
	return filepath.ToSlash(rel)
}

// Lines returns the template text split into lines, computed once.
func (c *CloudformationConnection) Lines() []string {
	c.linesOnce.Do(func() {
		c.lines = strings.Split(c.content, "\n")
	})
	return c.lines
}

// Content returns the raw text of the template file, used to extract the
// source text a resource/output/parameter spans for file-context. The string
// is converted once at connection time so repeated range extractions don't
// each re-copy the whole template.
func (c *CloudformationConnection) Content() string {
	return c.content
}
