// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"

	"github.com/aws-cloudformation/rain/cft"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/cloudformation/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/ranger-rpc/codes"
	"go.mondoo.com/ranger-rpc/status"
	"gopkg.in/yaml.v3"
)

// parseCfnBool interprets the boolean spellings CloudFormation accepts.
// CloudFormation parses templates as YAML 1.1, so `yes`/`on`/`1` are true in
// addition to `true` (any case). Anything else is false. This matters for
// NoEcho: a `NoEcho: yes` credential parameter must not read as unmasked.
func parseCfnBool(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "true", "yes", "on", "1":
		return true
	}
	return false
}

// isEvenMappingNode reports whether n is a YAML mapping with an even number of
// content nodes — i.e. safe to iterate two-at-a-time (key, value). A template
// section written as a sequence (or with odd content) would otherwise index
// out of range in the stride-2 loops below and panic the whole scan.
func isEvenMappingNode(n *yaml.Node) bool {
	return n != nil && n.Kind == yaml.MappingNode && len(n.Content)%2 == 0
}

func initCloudformationTemplate(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.CloudformationConnection)
	template := conn.CftTemplate()

	args["version"] = llx.StringData("")
	args["description"] = llx.StringData("")
	args["transform"] = llx.NilData

	// cft.Template.GetSection dereferences Node.Content[0] without a guard, so
	// short-circuit on a degenerate template (empty file, comments only).
	if template.Node == nil || len(template.Node.Content) == 0 {
		return args, nil, nil
	}

	version, err := template.GetSection(cft.AWSTemplateFormatVersion)
	if err == nil {
		args["version"] = llx.StringData(version.Value)
	}

	desc, err := template.GetSection(cft.Description)
	if err == nil {
		args["description"] = llx.StringData(desc.Value)
	}

	transform, err := template.GetSection(cft.Transform)
	if err == nil && transform != nil {
		entries := transformNames(transform)
		if len(entries) > 0 {
			args["transform"] = llx.ArrayData(convert.SliceAnyToInterface(entries), types.String)
		}
	}

	return args, nil, nil
}

// transformNames lists the macros a Transform section names. The section is a
// single name (`Transform: AWS::Serverless-2016-10-31`), a mapping that names
// one macro with parameters (`Transform: { Name: AWS::Include, Parameters:
// {...} }`), or a list mixing both shapes.
func transformNames(n *yaml.Node) []string {
	n = resolveAlias(n)
	if n == nil {
		return nil
	}
	var names []string
	add := func(entry *yaml.Node) {
		entry = resolveAlias(entry)
		if entry == nil {
			return
		}
		name := ""
		switch entry.Kind {
		case yaml.ScalarNode:
			name = entry.Value
		case yaml.MappingNode:
			if _, v, err := gatherMapValue(entry, "Name"); err == nil {
				name = renderIntrinsic(v)
			}
		}
		if name != "" {
			names = append(names, name)
		}
	}
	if n.Kind == yaml.SequenceNode {
		for _, entry := range n.Content {
			add(entry)
		}
	} else {
		add(n)
	}
	return names
}

func (r *mqlCloudformationTemplate) id() (string, error) {
	return "cloudformation", nil
}

func (r *mqlCloudformationTemplate) extractDict(section cft.Section) (map[string]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)
	template := conn.CftTemplate()

	if template.Node == nil || len(template.Node.Content) == 0 {
		return nil, nil
	}

	parameters, err := sectionBody(template, section)
	if err != nil || parameters == nil {
		return nil, err
	}

	result := make(map[string]any)
	for i := 0; i < len(parameters.Content); i += 2 {
		keyNode := parameters.Content[i]
		valueNode := parameters.Content[i+1]

		// A section member's value need not be a mapping — a Metadata entry
		// like `License: Apache-2.0` is a scalar, and Metadata is free-form.
		// convertYamlNodeToValue accepts scalars, sequences, and mappings, so
		// one scalar member no longer fails the whole section. A member we
		// still cannot read is dropped on its own rather than taking every
		// other member of the section with it.
		val, err := convertYamlNodeToValue(valueNode)
		if err != nil {
			log.Warn().Err(err).Str("section", string(section)).Str("member", keyNode.Value).
				Msg("cloudformation: unreadable section member; skipping it")
			continue
		}

		result[keyNode.Value] = val
	}

	return result, nil
}

func (r *mqlCloudformationTemplate) mappings() (map[string]any, error) {
	return r.extractDict(cft.Mappings)
}

var Globals cft.Section = "Globals"

// Reads the Globals section of the SAM template.
// see https://docs.aws.amazon.com/serverless-application-model/latest/developerguide/sam-specification-template-anatomy.html
func (r *mqlCloudformationTemplate) globals() (map[string]any, error) {
	return r.extractDict(Globals)
}

func (r *mqlCloudformationTemplate) parameters() (map[string]any, error) {
	return r.extractDict(cft.Parameters)
}

func (r *mqlCloudformationTemplate) metadata() (map[string]any, error) {
	return r.extractDict(cft.Metadata)
}

func (r *mqlCloudformationTemplate) conditions() (map[string]any, error) {
	return r.extractDict(cft.Conditions)
}

func (r *mqlCloudformationTemplate) rules() (map[string]any, error) {
	return r.extractDict(cft.Rules)
}

// sectionMemberID builds the cache key for a member of a template section.
// YAML preserves duplicate mapping keys, so a template can declare two
// resources (or outputs, or parameters) under the same logical ID. Keying the
// resource on the logical ID alone makes the second one collide with the first
// in the runtime cache, and the query then reports the first one's data twice
// while the second is invisible. `contentIndex` is the member's position in the
// section's Content slice, which is stable for a given template.
func sectionMemberID(name string, contentIndex int) string {
	return fmt.Sprintf("%s/%d", name, contentIndex/2)
}

// sectionBody returns the body of a top-level template section: nil for a
// section that is absent or declared empty (`Outputs:` with nothing under it),
// the mapping for a well-formed one, and a MalformedData error for a section
// written as anything other than a mapping (`Resources: []`). Reporting such a
// section as empty would pass every policy on a template CloudFormation itself
// rejects.
func sectionBody(template cft.Template, section cft.Section) (*yaml.Node, error) {
	if template.Node == nil || len(template.Node.Content) == 0 {
		return nil, nil
	}
	_, body, err := gatherMapValue(template.Node.Content[0], string(section))
	if err != nil && status.Code(err) == codes.NotFound {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	body = resolveAlias(body)
	if body == nil || (body.Kind == yaml.ScalarNode && body.ShortTag() == "!!null") {
		return nil, nil
	}
	if !isEvenMappingNode(body) {
		return nil, llx.MalformedData(fmt.Errorf("the %s section of the template is not a mapping (line %d)", section, body.Line))
	}
	return body, nil
}

// sectionMember is one entry of a Resources or Outputs section.
type sectionMember struct {
	key, value *yaml.Node
	// id is unique within the section, also for duplicate logical IDs and
	// for the entries of different Fn::ForEach loops.
	id string
}

const forEachPrefix = "Fn::ForEach::"

// maxForEachDepth bounds nested Fn::ForEach loops. CloudFormation allows five
// levels; the bound only keeps a hand-built tree from recursing without end.
const maxForEachDepth = 32

// maxSectionMembers bounds the entries one section lists. CloudFormation
// accepts at most 500 resources and 200 outputs, so a section past this is
// not a template CloudFormation would deploy.
const maxSectionMembers = 5000

// sectionMembers lists the entries of a Resources or Outputs section. An
// `Fn::ForEach::<Loop>` entry (AWS::LanguageExtensions) is a loop, not an
// entry: its third item is the template of the entries the loop creates, keyed
// by a logical ID that contains the loop variable (`Bucket${Name}`). Those
// template entries are listed in its place, with the logical ID as written, so
// policies see the resource type and properties every expanded copy shares. A
// loop that is not shaped like one (three items, a mapping last) is listed as
// an ordinary entry.
//
// A loop body reached a second time (through a YAML alias) is listed once:
// following it again would let nested loops of aliases multiply the list
// exponentially. A section with more than maxSectionMembers entries is a
// MalformedData error.
func sectionMembers(body *yaml.Node) ([]sectionMember, error) {
	var out []sectionMember
	visited := map[*yaml.Node]struct{}{}
	var walk func(n *yaml.Node, prefix string, depth int) error
	walk = func(n *yaml.Node, prefix string, depth int) error {
		for i := 0; i+1 < len(n.Content); i += 2 {
			key, value := n.Content[i], n.Content[i+1]
			id := prefix + sectionMemberID(key.Value, i)
			if strings.HasPrefix(key.Value, forEachPrefix) && depth < maxForEachDepth {
				if tmpl := forEachTemplate(value); tmpl != nil {
					if _, seen := visited[tmpl]; seen {
						continue
					}
					visited[tmpl] = struct{}{}
					if err := walk(tmpl, id+"/", depth+1); err != nil {
						return err
					}
					continue
				}
			}
			if len(out) >= maxSectionMembers {
				return llx.MalformedData(fmt.Errorf("the section declares more than %d entries", maxSectionMembers))
			}
			out = append(out, sectionMember{key: key, value: value, id: id})
		}
		return nil
	}
	if err := walk(body, "", 0); err != nil {
		return nil, err
	}
	return out, nil
}

// forEachTemplate returns the output template of an Fn::ForEach loop body
// `[Identifier, Collection, {OutputKey: OutputValue}]`, or nil when the body
// is not shaped like one.
func forEachTemplate(n *yaml.Node) *yaml.Node {
	n = resolveAlias(n)
	if n == nil || n.Kind != yaml.SequenceNode || len(n.Content) != 3 {
		return nil
	}
	tmpl := resolveAlias(n.Content[2])
	if !isEvenMappingNode(tmpl) {
		return nil
	}
	return tmpl
}

func (x *mqlCloudformationResource) id() (string, error) {
	return x.Name.Data, nil
}

func (r *mqlCloudformationTemplate) resources() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)
	resources, err := sectionBody(conn.CftTemplate(), cft.Resources)
	if err != nil || resources == nil {
		return nil, err
	}

	result := make([]any, 0)
	members, err := sectionMembers(resources)
	if err != nil {
		return nil, err
	}
	for _, member := range members {
		keyNode := member.key
		valueNode := member.value

		resourceType := ""
		resourceCondition := ""
		resourceDocumentation := ""

		_, val, err := gatherMapValue(valueNode, "Type")
		if err == nil {
			resourceType = scalarValue(val)
		}
		_, val, err = gatherMapValue(valueNode, "Condition")
		if err == nil {
			resourceCondition = scalarValue(val)
		}
		_, val, err = gatherMapValue(valueNode, "Documentation")
		if err == nil {
			resourceDocumentation = scalarValue(val)
		}

		// Attributes/Properties are objects in valid CloudFormation. A
		// malformed (scalar/sequence) body shouldn't sink every other resource
		// in the template — leave the field empty and keep going.
		attrs := make(map[string](any))
		if _, val, gerr := gatherMapValue(valueNode, "Attributes"); gerr == nil {
			if converted, cerr := convertYamlToDict(val); cerr == nil {
				attrs = converted
			} else {
				log.Warn().Err(cerr).Str("resource", keyNode.Value).Msg("cloudformation: Attributes is not an object; leaving empty")
			}
		}

		props := make(map[string](any))
		if _, val, gerr := gatherMapValue(valueNode, "Properties"); gerr == nil {
			if converted, cerr := convertYamlToDict(val); cerr == nil {
				props = converted
			} else {
				log.Warn().Err(cerr).Str("resource", keyNode.Value).Msg("cloudformation: Properties is not an object; leaving empty")
			}
		}

		// DependsOn is either one logical ID or a list of them. Only scalars
		// name a logical ID: a mapping or nested list entry has no Value, and
		// appending it would report a dependency on the empty logical ID "".
		var dependsOn []any
		_, val, err = gatherMapValue(valueNode, "DependsOn")
		if err == nil {
			val = resolveAlias(val)
			switch {
			case val == nil:
			case val.Kind == yaml.SequenceNode:
				for _, item := range val.Content {
					if entry := scalarValue(item); entry != "" {
						dependsOn = append(dependsOn, entry)
					}
				}
			default:
				if entry := scalarValue(val); entry != "" {
					dependsOn = []any{entry}
				}
			}
		}

		// Both policies accept an intrinsic function (`!If [IsProd, Retain,
		// Delete]`, `!Ref RetentionPolicy`); reading only scalars would report
		// such a policy as undeclared.
		deletionPolicy := ""
		_, val, err = gatherMapValue(valueNode, "DeletionPolicy")
		if err == nil {
			deletionPolicy = renderIntrinsic(val)
		}

		updateReplacePolicy := ""
		_, val, err = gatherMapValue(valueNode, "UpdateReplacePolicy")
		if err == nil {
			updateReplacePolicy = renderIntrinsic(val)
		}

		creationPolicy := optionalDict(valueNode, "CreationPolicy", keyNode.Value)
		updatePolicy := optionalDict(valueNode, "UpdatePolicy", keyNode.Value)
		resourceMetadata := optionalDict(valueNode, "Metadata", keyNode.Value)

		ctx, err := r.nodeContext(keyNode, valueNode)
		if err != nil {
			return nil, err
		}

		pkg, err := CreateResource(r.MqlRuntime, "cloudformation.resource", map[string]*llx.RawData{
			"__id":                llx.StringData(member.id),
			"name":                llx.StringData(keyNode.Value),
			"type":                llx.StringData(resourceType),
			"condition":           llx.StringData(resourceCondition),
			"documentation":       llx.StringData(resourceDocumentation),
			"attributes":          llx.MapData(attrs, types.Dict),
			"properties":          llx.MapData(props, types.Dict),
			"dependsOn":           llx.ArrayData(dependsOn, types.String),
			"deletionPolicy":      llx.StringData(deletionPolicy),
			"updateReplacePolicy": llx.StringData(updateReplacePolicy),
			"creationPolicy":      llx.DictData(creationPolicy),
			"updatePolicy":        llx.DictData(updatePolicy),
			"resourceMetadata":    llx.DictData(resourceMetadata),
			"context":             llx.ResourceData(ctx, "cloudformation.context"),
		})
		if err != nil {
			return nil, err
		}

		s := pkg.(*mqlCloudformationResource)
		result = append(result, s)
	}

	return result, nil
}

func (x *mqlCloudformationOutput) id() (string, error) {
	return x.Name.Data, nil
}

func (x *mqlCloudformationParameter) id() (string, error) {
	return x.Name.Data, nil
}

// nodeEndLine returns the last source line spanned by a YAML node. yaml.v3
// records only where each node starts, so the end is the largest end over the
// node and its descendants, with two kinds of node measured in the source text
// itself: a literal or folded block scalar (`ZipFile: |`) ends at its last
// indented line, and a flow collection (every mapping of a JSON template) ends
// at its closing bracket. indent is the indentation of the node's parent key,
// which a block scalar's lines are indented past.
func nodeEndLine(n *yaml.Node, lines []string, indent int) int {
	return nodeEndLineDepth(n, lines, indent, 0)
}

func nodeEndLineDepth(n *yaml.Node, lines []string, indent, depth int) int {
	if n == nil || depth > maxAliasDepth*100 {
		return 0
	}
	switch {
	case n.Kind == yaml.ScalarNode && n.Style&(yaml.LiteralStyle|yaml.FoldedStyle) != 0:
		return blockScalarEndLine(n, lines, indent)
	case (n.Kind == yaml.MappingNode || n.Kind == yaml.SequenceNode) && n.Style&yaml.FlowStyle != 0:
		if end := flowEndLine(n, lines); end > 0 {
			return end
		}
	}
	end := n.Line
	for i, c := range n.Content {
		childIndent := indent
		switch n.Kind {
		case yaml.MappingNode:
			if i%2 == 1 {
				childIndent = n.Content[i-1].Column - 1
			}
		case yaml.SequenceNode:
			// The item's dash starts the line it is on.
			if c.Line >= 1 && c.Line <= len(lines) {
				childIndent = leadingSpaces(lines[c.Line-1])
			}
		}
		if e := nodeEndLineDepth(c, lines, childIndent, depth+1); e > end {
			end = e
		}
	}
	return end
}

func leadingSpaces(line string) int {
	return len(line) - len(strings.TrimLeft(line, " "))
}

// blockScalarEndLine returns the last non-blank line after a block scalar's
// header that is indented past the parent key.
func blockScalarEndLine(n *yaml.Node, lines []string, indent int) int {
	end := n.Line
	for i := n.Line; i < len(lines); i++ {
		line := lines[i]
		if strings.TrimSpace(line) == "" {
			continue
		}
		if leadingSpaces(line) <= indent {
			break
		}
		end = i + 1
	}
	return end
}

// flowEndLine returns the line of the bracket that closes the flow collection
// starting at n, or 0 when it cannot be found.
func flowEndLine(n *yaml.Node, lines []string) int {
	if n.Line < 1 || n.Line > len(lines) || n.Column < 1 {
		return 0
	}
	depth := 0
	var quote rune
	escaped := false
	prev := ' '
	for li := n.Line - 1; li < len(lines); li++ {
		runes := []rune(lines[li])
		start := 0
		if li == n.Line-1 {
			start = n.Column - 1
			if start >= len(runes) || (runes[start] != '{' && runes[start] != '[') {
				return 0
			}
		}
		for ci := start; ci < len(runes); ci++ {
			c := runes[ci]
			switch quote {
			case '"':
				if escaped {
					escaped = false
				} else if c == '\\' {
					escaped = true
				} else if c == '"' {
					quote = 0
				}
				continue
			case '\'':
				// A doubled '' inside a single-quoted scalar is an escaped
				// quote, not the end of the scalar.
				if c == '\'' {
					if ci+1 < len(runes) && runes[ci+1] == '\'' {
						ci++
					} else {
						quote = 0
					}
				}
				continue
			}
			switch c {
			case '"', '\'':
				// A quote opens a quoted scalar only where a scalar starts;
				// inside a plain scalar (`{a: don't}`) it is text.
				if strings.ContainsRune("{[,:", prev) {
					quote = c
				}
			case '#':
				if ci == 0 || runes[ci-1] == ' ' || runes[ci-1] == '\t' {
					ci = len(runes)
					continue
				}
			case '{', '[':
				depth++
			case '}', ']':
				depth--
				if depth == 0 {
					return li + 1
				}
			}
			if c != ' ' && c != '\t' && c != '\r' {
				prev = c
			}
		}
	}
	return 0
}

// nodeContext builds a cloudformation.context spanning the source lines a
// template block occupies. keyNode is the block's logical-name key (its start
// line); valueNode is the block body (its end line is the deepest child).
func (r *mqlCloudformationTemplate) nodeContext(keyNode, valueNode *yaml.Node) (*mqlCloudformationContext, error) {
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)

	start := uint32(keyNode.Line)
	end := max(uint32(nodeEndLine(valueNode, conn.Lines(), keyNode.Column-1)), start)
	rnge := llx.NewRange().AddLineRange(start, end)
	content := rnge.ExtractString(conn.Content(), llx.DefaultExtractConfig)

	cobj, err := CreateResource(r.MqlRuntime, "cloudformation.context", map[string]*llx.RawData{
		"path":    llx.StringData(conn.DisplayPath()),
		"range":   llx.RangeData(rnge),
		"content": llx.StringData(content),
	})
	if err != nil {
		return nil, err
	}
	return cobj.(*mqlCloudformationContext), nil
}

func (r *mqlCloudformationContext) id() (string, error) {
	if r.Path.Data == "" {
		return "", errors.New("need path to exist for cloudformation.context ID")
	}
	return r.Path.Data + ":" + r.Range.Data.String(), nil
}

func (r *mqlCloudformationContext) content(path string, rnge llx.Range) (string, error) {
	if path == "" {
		return "", errors.New("no path information for cloudformation.context")
	}
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)
	return rnge.ExtractString(conn.Content(), llx.DefaultExtractConfig), nil
}

// context is populated at creation for each block, so these fallback resolvers
// only run if a resource was built without one.
func (x *mqlCloudformationResource) context() (*mqlCloudformationContext, error) {
	return nil, errors.New("context was not provided for cloudformation.resource")
}

func (x *mqlCloudformationOutput) context() (*mqlCloudformationContext, error) {
	return nil, errors.New("context was not provided for cloudformation.output")
}

func (x *mqlCloudformationParameter) context() (*mqlCloudformationContext, error) {
	return nil, errors.New("context was not provided for cloudformation.parameter")
}

func (r *mqlCloudformationTemplate) outputs() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)
	outputs, err := sectionBody(conn.CftTemplate(), cft.Outputs)
	if err != nil || outputs == nil {
		return nil, err
	}

	result := make([]any, 0)
	members, err := sectionMembers(outputs)
	if err != nil {
		return nil, err
	}
	for _, member := range members {
		keyNode := member.key
		valueNode := member.value

		// An output body is an object in valid CloudFormation; degrade rather
		// than fail every output if one is malformed.
		dict := map[string]any{}
		if converted, cerr := convertYamlToDict(valueNode); cerr == nil {
			dict = converted
		} else {
			log.Warn().Err(cerr).Str("output", keyNode.Value).Msg("cloudformation: output body is not an object; leaving empty")
		}

		value := optionalDict(valueNode, "Value", keyNode.Value)

		description := ""
		if _, n, err := gatherMapValue(valueNode, "Description"); err == nil {
			description = scalarValue(n)
		}

		condition := ""
		if _, n, err := gatherMapValue(valueNode, "Condition"); err == nil {
			condition = scalarValue(n)
		}

		exportName := ""
		if _, exportNode, err := gatherMapValue(valueNode, "Export"); err == nil {
			if _, n, err := gatherMapValue(exportNode, "Name"); err == nil {
				exportName = renderIntrinsic(n)
			}
		}

		ctx, err := r.nodeContext(keyNode, valueNode)
		if err != nil {
			return nil, err
		}

		pkg, err := CreateResource(r.MqlRuntime, "cloudformation.output", map[string]*llx.RawData{
			"__id":        llx.StringData(member.id),
			"name":        llx.StringData(keyNode.Value),
			"properties":  llx.DictData(dict),
			"value":       llx.DictData(value),
			"description": llx.StringData(description),
			"exportName":  llx.StringData(exportName),
			"condition":   llx.StringData(condition),
			"context":     llx.ResourceData(ctx, "cloudformation.context"),
		})
		if err != nil {
			return nil, err
		}

		s := pkg.(*mqlCloudformationOutput)
		result = append(result, s)
	}

	return result, nil
}

func (r *mqlCloudformationTemplate) parameterList() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)
	params, err := sectionBody(conn.CftTemplate(), cft.Parameters)
	if err != nil || params == nil {
		return nil, err
	}

	result := make([]any, 0)
	for i := 0; i < len(params.Content); i += 2 {
		keyNode := params.Content[i]
		valueNode := params.Content[i+1]

		paramType := ""
		if _, n, err := gatherMapValue(valueNode, "Type"); err == nil {
			paramType = scalarValue(n)
		}

		description := ""
		if _, n, err := gatherMapValue(valueNode, "Description"); err == nil {
			description = scalarValue(n)
		}

		allowedPattern := ""
		if _, n, err := gatherMapValue(valueNode, "AllowedPattern"); err == nil {
			allowedPattern = scalarValue(n)
		}

		constraintDescription := ""
		if _, n, err := gatherMapValue(valueNode, "ConstraintDescription"); err == nil {
			constraintDescription = scalarValue(n)
		}

		noEcho := false
		if _, n, err := gatherMapValue(valueNode, "NoEcho"); err == nil {
			noEcho = parseCfnBool(scalarValue(n))
		}

		// A constraint we can't represent degrades that single field to null.
		// Propagating the error would erase EVERY parameter in the template —
		// including the unrelated NoEcho credential parameters a policy is
		// looking for — over one bound on one parameter.
		minLength := optionalIntConstraint(valueNode, "MinLength", keyNode.Value)
		maxLength := optionalIntConstraint(valueNode, "MaxLength", keyNode.Value)
		minValue := optionalIntConstraint(valueNode, "MinValue", keyNode.Value)
		maxValue := optionalIntConstraint(valueNode, "MaxValue", keyNode.Value)

		defaultDict := optionalDict(valueNode, "Default", keyNode.Value)
		allowedValues := optionalDictList(valueNode, "AllowedValues", keyNode.Value)

		ctx, err := r.nodeContext(keyNode, valueNode)
		if err != nil {
			return nil, err
		}

		pkg, err := CreateResource(r.MqlRuntime, "cloudformation.parameter", map[string]*llx.RawData{
			"__id":                  llx.StringData(sectionMemberID(keyNode.Value, i)),
			"name":                  llx.StringData(keyNode.Value),
			"type":                  llx.StringData(paramType),
			"default":               llx.DictData(defaultDict),
			"description":           llx.StringData(description),
			"allowedValues":         llx.ArrayData(allowedValues, types.Dict),
			"allowedPattern":        llx.StringData(allowedPattern),
			"noEcho":                llx.BoolData(noEcho),
			"minLength":             llx.IntDataPtr(minLength),
			"maxLength":             llx.IntDataPtr(maxLength),
			"minValue":              llx.IntDataPtr(minValue),
			"maxValue":              llx.IntDataPtr(maxValue),
			"constraintDescription": llx.StringData(constraintDescription),
			"context":               llx.ResourceData(ctx, "cloudformation.context"),
		})
		if err != nil {
			return nil, err
		}
		result = append(result, pkg)
	}

	return result, nil
}

func (r *mqlCloudformationTemplate) types() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.CloudformationConnection)
	body, err := sectionBody(conn.CftTemplate(), cft.Resources)
	if err != nil || body == nil {
		return nil, err
	}

	// Collect the types locally rather than through cft.GetTypes, which fails
	// the whole call on the first resource without a literal Type (a
	// work-in-progress entry, or one whose Type arrives through a merge key
	// it does not resolve), and does not look inside Fn::ForEach loops. One
	// such entry must not empty the list.
	members, err := sectionMembers(body)
	if err != nil {
		return nil, err
	}
	result := make([]any, 0, len(members))
	seen := make(map[string]struct{}, len(members))
	for _, member := range members {
		_, typeNode, err := gatherMapValue(member.value, "Type")
		if err != nil {
			continue
		}
		resourceType := scalarValue(typeNode)
		if resourceType == "" {
			continue
		}
		if _, ok := seen[resourceType]; ok {
			continue
		}
		seen[resourceType] = struct{}{}
		result = append(result, resourceType)
	}

	return result, nil
}
