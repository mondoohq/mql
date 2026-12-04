// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cmd

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/template"

	"github.com/olekukonko/tablewriter"
	"github.com/olekukonko/tablewriter/renderer"
	"github.com/olekukonko/tablewriter/tw"
	"github.com/rs/zerolog/log"
	"github.com/spf13/cobra"
	"go.mondoo.com/mql/providers-sdk/v1/mqlr/lrcore"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
)

func init() {
	markdownCmd.Flags().String("pack-name", "", "name of the resource pack")
	markdownCmd.Flags().String("description", "", "description of the resource pack")
	markdownCmd.Flags().StringP("output", "o", ".build", "local path to the resource pack in the docs repo")
	rootCmd.AddCommand(markdownCmd)
}

const frontMatterTemplate = `---
title: {{ .PackName }} Resource Pack - MQL Resources
id: {{ .ID }}.pack
sidebar_label: {{ .PackName }} Resource Pack
displayed_sidebar: MQL
description: {{ .Description }}
---
`

var markdownCmd = &cobra.Command{
	Use:   "markdown",
	Short: "generates markdown files",
	Long:  `parse an LR file and generates a markdown file`,
	Args:  cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		raw, err := os.ReadFile(args[0])
		if err != nil {
			log.Error().Msg(err.Error())
			return
		}

		outputDir, err := cmd.Flags().GetString("output")
		if err != nil {
			log.Fatal().Err(err).Msg("no output directory provided")
		}

		res, err := lrcore.Parse(string(raw))
		if err != nil {
			log.Error().Msg(err.Error())
			return
		}

		schema, err := lrcore.Schema(res)
		if err != nil {
			log.Error().Err(err).Msg("failed to generate schema")
		}

		// to ensure we generate the same markdown, we sort the resources first
		sort.SliceStable(res.Resources, func(i, j int) bool {
			return res.Resources[i].ID < res.Resources[j].ID
		})

		// generate resource map for hyperlink generation and table of content
		resourceHrefMap := map[string]bool{}
		for i := range res.Resources {
			resource := res.Resources[i]
			resourceHrefMap[resource.ID] = true
		}

		// render all resources incl. fields and examples
		r := &lrSchemaRenderer{
			resourceHrefMap: resourceHrefMap,
			names:           newQueryNames(res.Resources, res.Aliases),
		}

		// render readme
		packName, _ := cmd.Flags().GetString("pack-name")
		err = os.MkdirAll(outputDir, 0o755)
		if err != nil {
			log.Fatal().Err(err).Msg("could not create directory: " + outputDir)
		}
		description, _ := cmd.Flags().GetString("description")
		err = os.MkdirAll(outputDir, 0o755)
		if err != nil {
			log.Fatal().Err(err).Msg("could not create directory: " + outputDir)
		}
		err = os.WriteFile(filepath.Join(outputDir, "README.md"), []byte(r.renderToc(packName, description, res.Resources, schema)), 0o600)
		if err != nil {
			log.Fatal().Err(err).Msg("could not write file")
		}

		for i := range res.Resources {
			resource := res.Resources[i]
			err = os.WriteFile(filepath.Join(outputDir, strings.ToLower(resource.ID+".md")), []byte(r.renderResourcePage(resource, schema)), 0o600)
			if err != nil {
				log.Fatal().Err(err).Msg("could not write file")
			}
		}
	},
}

var reNonID = regexp.MustCompile(`[^A-Za-z0-9-]+`)

type lrSchemaRenderer struct {
	resourceHrefMap map[string]bool
	names           *queryNames
}

func toID(s string) string {
	s = reNonID.ReplaceAllString(s, ".")
	s = strings.ToLower(s)
	return strings.Trim(s, ".")
}

func (l *lrSchemaRenderer) renderToc(packName string, description string, resources []*lrcore.Resource, schema *resources.Schema) string {
	builder := &strings.Builder{}

	// render front matter
	tpl, _ := template.New("frontmatter").Parse(frontMatterTemplate)
	var buf bytes.Buffer
	writer := bufio.NewWriter(&buf)
	err := tpl.Execute(writer, struct {
		PackName    string
		Description string
		ID          string
	}{
		PackName:    packName,
		Description: description,
		ID:          toID(packName),
	})
	if err != nil {
		panic(err)
	}
	writer.Flush()
	builder.WriteString(buf.String())
	builder.WriteString("\n")

	// render content
	builder.WriteString("# " + packName + " MQL Resource Pack Reference\n\n")
	builder.WriteString(description + "\n\n")
	builder.WriteString("Resources included in this pack:\n\n")
	rows := [][]string{}

	type tocEntry struct{ name, id string }
	var entries []tocEntry
	for _, resource := range resources {
		for _, name := range l.names.tocNames(resource) {
			entries = append(entries, tocEntry{name, resource.ID})
		}
	}
	sort.SliceStable(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	for _, e := range entries {
		rows = append(rows, []string{"[" + e.name + "](" + mdRef(e.id) + ")", sanitizeMarkdownText(schema.Resources[e.id].Title)})
	}

	table := tablewriter.NewTable(builder,
		tablewriter.WithRenderer(renderer.NewBlueprint(tw.Rendition{
			Borders: tw.Border{Left: tw.On, Top: tw.Off, Right: tw.On, Bottom: tw.Off},
			Symbols: tw.NewSymbolCustom("mql").
				WithCenter("|").
				WithMidLeft("|").
				WithMidRight("|"),
		})),
		tablewriter.WithConfig(tablewriter.Config{
			Header: tw.CellConfig{
				Alignment: tw.CellAlignment{Global: tw.AlignLeft}, // Left-align rows
			},
			Row: tw.CellConfig{
				Alignment: tw.CellAlignment{Global: tw.AlignLeft}, // Left-align rows
				Formatting: tw.CellFormatting{
					AutoWrap: tw.WrapNone,
				},
			},
			Footer: tw.CellConfig{
				Alignment: tw.CellAlignment{Global: tw.AlignRight},
			},
		}),
	)
	table.Header([]string{"ID", "Description"})
	err = table.Bulk(rows)
	if err != nil {
		panic(err)
	}
	err = table.Render()
	if err != nil {
		panic(err)
	}
	builder.WriteString("\n")

	return builder.String()
}

// trimColon removes any : from the string since colons are not allowed in markdown front matter
func trimColon(s string) string {
	return strings.ReplaceAll(s, ":", "")
}

func (l *lrSchemaRenderer) renderResourcePage(resource *lrcore.Resource, schema *resources.Schema) string {
	builder := &strings.Builder{}

	displayName := l.names.displayName(resource.ID)

	builder.WriteString("---\n")
	builder.WriteString("title: " + trimColon(displayName) + "\n")
	builder.WriteString("id: " + resource.ID + "\n")
	builder.WriteString("sidebar_label: " + trimColon(displayName) + "\n")
	builder.WriteString("displayed_sidebar: MQL\n")

	headerDesc := sanitizeMarkdownText(schema.Resources[resource.ID].Title)
	if headerDesc != "" {
		builder.WriteString("description: " + trimColon(headerDesc) + "\n")
	}
	builder.WriteString("---\n")
	builder.WriteString("\n")

	builder.WriteString("# ")
	builder.WriteString(displayName)
	builder.WriteString("\n\n")

	l.renderAccess(builder, resource)

	if label := resources.MaturityLabel(schema.Resources[resource.ID].Maturity); label != "" {
		builder.WriteString("**Maturity**: " + label + "\n\n")
	}

	if schema.Resources[resource.ID].Title != "" {
		builder.WriteString("**Description**\n\n")
		builder.WriteString(sanitizeMarkdownText(schema.Resources[resource.ID].Title))
		builder.WriteString("\n\n")
	}

	inits := resource.GetInitFields()
	// generate the constructor
	if len(inits) > 0 {
		builder.WriteString("**Init**\n\n")
		for j := range inits {
			init := inits[j]

			for a := range init.Args {
				arg := init.Args[a]
				builder.WriteString(resource.ID + "(" + arg.ID + " " + renderLrType(arg.Type, l.resourceHrefMap) + ")")
				builder.WriteString("\n")
			}
		}
		builder.WriteString("\n")
	}

	if resource.ListType != nil {
		builder.WriteString("**List**\n\n")
		builder.WriteString("[]" + resource.ListType.Type.Type)
		builder.WriteString("\n\n")
	}

	basicFields := []*lrcore.BasicField{}
	comments := [][]lrcore.CommentToken{}
	for _, f := range resource.Body.Fields {
		if f.BasicField != nil {
			basicFields = append(basicFields, f.BasicField)
			comments = append(comments, f.Comments)
		}
	}
	// generate the fields markdown table
	// NOTE: list types may not have any fields
	if len(basicFields) > 0 {
		builder.WriteString("**Fields**\n\n")
		rows := [][]string{}

		resourceInfo := schema.Resources[resource.ID]
		for k := range basicFields {
			field := basicFields[k]
			row := []string{
				field.ID, renderLrType(field.Type, l.resourceHrefMap),
				strings.Join(sanitizeComments(comments[k]), ", "),
			}
			maturityLabel := ""
			if resourceInfo != nil {
				if fieldInfo, ok := resourceInfo.Fields[field.ID]; ok {
					maturityLabel = resources.MaturityLabel(resources.EffectiveFieldMaturity(resourceInfo, fieldInfo))
				}
			}
			row = append(row, maturityLabel)
			rows = append(rows, row)
		}

		table := tablewriter.NewTable(builder,
			tablewriter.WithRenderer(renderer.NewBlueprint(tw.Rendition{
				Borders: tw.Border{Left: tw.On, Top: tw.Off, Right: tw.On, Bottom: tw.Off},
				Symbols: tw.NewSymbolCustom("mql").
					WithCenter("|").
					WithMidLeft("|").
					WithMidRight("|"),
			})),
			tablewriter.WithConfig(tablewriter.Config{
				Header: tw.CellConfig{
					Alignment: tw.CellAlignment{Global: tw.AlignLeft}, // Left-align rows
				},
				Row: tw.CellConfig{
					Alignment: tw.CellAlignment{Global: tw.AlignLeft}, // Left-align rows
					Formatting: tw.CellFormatting{
						AutoWrap: tw.WrapNone,
					},
				},
				Footer: tw.CellConfig{
					Alignment: tw.CellAlignment{Global: tw.AlignRight},
				},
			}),
		)
		table.Header([]string{"ID", "Type", "Description", "Maturity"})
		err := table.Bulk(rows)
		if err != nil {
			panic(err)
		}
		err = table.Render()
		if err != nil {
			panic(err)
		}
		builder.WriteString("\n")
	}

	return builder.String()
}

func mdRef(name string) string {
	return strings.ToLower(name) + ".md"
}

func renderLrType(t lrcore.Type, resourceHrefMap map[string]bool) string {
	switch {
	case t.SimpleType != nil:
		_, ok := resourceHrefMap[t.SimpleType.Type]
		if ok {
			return "[" + t.SimpleType.Type + "](" + mdRef(t.SimpleType.Type) + ")"
		}
		return t.SimpleType.Type
	case t.ListType != nil:
		// we need a space between [] and the link, otherwise some markdown link parsers do not render the links properly
		// related to https://github.com/facebook/docusaurus/issues/4801
		return "&#91;&#93;" + renderLrType(t.ListType.Type, resourceHrefMap)
	case t.MapType != nil:
		return "map[" + t.MapType.Key.Type + "]" + renderLrType(t.MapType.Value, resourceHrefMap)
	default:
		return "?"
	}
}

func sanitizeMarkdownText(s string) string {
	s = strings.TrimPrefix(s, "// ")
	// Unescape pre-escaped pipes so all | are uniform, then re-escape them.
	// Doing it in two passes avoids double-escaping (\\|).
	s = strings.ReplaceAll(s, `\|`, `|`)
	s = strings.ReplaceAll(s, `|`, `\|`)
	return s
}

func sanitizeComments(comments []lrcore.CommentToken) []string {
	sanitizedComments := []string{}
	for _, c := range comments {
		sanitizedComments = append(sanitizedComments, sanitizeMarkdownText(c.Text))
	}
	return sanitizedComments
}

// resourceRef is a field that returns a resource, either as a single value or
// as the elements of a list.
type resourceRef struct {
	owner string
	field string
	list  bool
}

// queryNames records the names a user writes in MQL to reach each resource.
//
// A public resource is queried by its ID and by every alias declared for it. A
// private resource cannot be queried by its ID: it is reached through a field
// of another resource, such as azure.subscription.keyVault, which returns the
// private azure.subscription.keyVaultService. The docs list resources under
// these names, so that what a policy writes is what the docs show.
type queryNames struct {
	// names maps a resource ID to the names it can be queried as. The first
	// entry is the name the docs show for the resource.
	names map[string][]string
	// refs maps a resource ID to the fields that return it.
	refs map[string][]resourceRef
}

func newQueryNames(resources []*lrcore.Resource, aliases []lrcore.Alias) *queryNames {
	q := &queryNames{
		names: map[string][]string{},
		refs:  map[string][]resourceRef{},
	}

	// An `extend` block repeats a resource ID, so fields are collected from
	// every block and privacy is taken from the declaration.
	byID := make(map[string]*lrcore.Resource, len(resources))
	fields := map[string][]*lrcore.BasicField{}
	var ids []string
	for _, r := range resources {
		if prev, ok := byID[r.ID]; !ok {
			ids = append(ids, r.ID)
			byID[r.ID] = r
		} else if prev.IsExtension && !r.IsExtension {
			byID[r.ID] = r
		}
		if r.Body == nil {
			continue
		}
		for _, f := range r.Body.Fields {
			if f.BasicField != nil {
				fields[r.ID] = append(fields[r.ID], f.BasicField)
			}
		}
	}
	sort.Strings(ids)

	for _, id := range ids {
		for _, f := range fields[id] {
			target, list := referencedResource(f.Type)
			if _, ok := byID[target]; !ok || target == id {
				continue
			}
			q.refs[target] = append(q.refs[target], resourceRef{owner: id, field: f.ID, list: list})
		}
	}

	aliasNames := map[string][]string{}
	for _, a := range aliases {
		if _, ok := byID[a.Type.Type]; ok {
			aliasNames[a.Type.Type] = append(aliasNames[a.Type.Type], a.Definition.Type)
		}
	}

	// A private resource that some field returns as a list element is a row
	// type: there are many of it, and a single-valued field that also returns
	// one (a vault referenced by some other service) does not name it.
	unnamed := map[string]bool{}
	for target, refs := range q.refs {
		for _, ref := range refs {
			if ref.list {
				unnamed[target] = true
			}
		}
	}

	// A private resource that several queryable resources return as a single
	// value is a shared type, such as azure.subscription.systemData, and no
	// one of those fields names it either. Dropping a shared type can drop the
	// names derived through it, so walk again until nothing changes.
	var primary map[string]string
	for {
		primary = walkQueryNames(byID, fields, ids, aliasNames, unnamed)
		changed := false
		for _, id := range ids {
			if _, ok := primary[id]; !ok || !byID[id].IsPrivate || unnamed[id] {
				continue
			}
			owners := 0
			for _, ref := range q.refs[id] {
				if _, ok := primary[ref.owner]; ok {
					owners++
				}
			}
			if owners > 1 {
				unnamed[id] = true
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	for _, id := range ids {
		p, ok := primary[id]
		if !ok {
			continue
		}
		names := []string{p}
		if !byID[id].IsPrivate && p != id {
			names = append(names, id)
		}
		for _, a := range aliasNames[id] {
			if a != p {
				names = append(names, a)
			}
		}
		q.names[id] = names
	}

	return q
}

// walkQueryNames returns the shortest name that reaches each resource.
// Public resources are reached by their ID, and a private alias target by its
// alias. These seed a breadth-first walk over the fields that return a single
// private resource, skipping those in unnamed.
func walkQueryNames(byID map[string]*lrcore.Resource, fields map[string][]*lrcore.BasicField, ids []string, aliasNames map[string][]string, unnamed map[string]bool) map[string]string {
	primary := map[string]string{}
	var queue []string
	for _, id := range ids {
		if !byID[id].IsPrivate {
			primary[id] = id
			queue = append(queue, id)
		}
	}
	for _, id := range ids {
		if _, ok := primary[id]; !ok && len(aliasNames[id]) > 0 {
			primary[id] = aliasNames[id][0]
			queue = append(queue, id)
		}
	}
	for len(queue) > 0 {
		owner := queue[0]
		queue = queue[1:]
		for _, f := range fields[owner] {
			target, list := referencedResource(f.Type)
			r, ok := byID[target]
			if !ok || list || !r.IsPrivate || unnamed[target] {
				continue
			}
			if _, ok := primary[target]; ok {
				continue
			}
			primary[target] = primary[owner] + "." + f.ID
			queue = append(queue, target)
		}
	}
	return primary
}

// referencedResource returns the type a field holds, unwrapping one list level,
// and whether it was a list.
func referencedResource(t lrcore.Type) (string, bool) {
	switch {
	case t.SimpleType != nil:
		return t.SimpleType.Type, false
	case t.ListType != nil && t.ListType.Type.SimpleType != nil:
		return t.ListType.Type.SimpleType.Type, true
	default:
		return "", false
	}
}

// displayName is the name the docs show for a resource: the shortest name it
// can be queried as, or its ID for a row type or a shared type.
func (q *queryNames) displayName(id string) string {
	if names := q.names[id]; len(names) > 0 {
		return names[0]
	}
	return id
}

// tocNames are the names a resource is listed under in the table of contents.
// A public resource is listed under its ID and its aliases, a private one under
// the field path that reaches it. Row types and shared types keep their ID:
// that is the name field types and query results show for them.
func (q *queryNames) tocNames(r *lrcore.Resource) []string {
	if names := q.names[r.ID]; len(names) > 0 {
		return names
	}
	return []string{r.ID}
}

// renderAccess writes how a resource is reached: the other names a public
// resource answers to, or for a private resource the names and fields that
// return it.
func (l *lrSchemaRenderer) renderAccess(builder *strings.Builder, r *lrcore.Resource) {
	names := l.names.names[r.ID]
	if !r.IsPrivate {
		if len(names) > 1 {
			builder.WriteString("**Also available as**: " + codeList(names[1:]) + "\n\n")
		}
		return
	}

	builder.WriteString("**Private**: `" + r.ID + "` cannot be queried by this name.\n\n")
	if len(names) > 0 {
		builder.WriteString("**Query as**: " + codeList(names) + "\n\n")
	}
	var returnedBy []string
	seen := map[string]bool{}
	for _, name := range names {
		seen[name] = true
	}
	for _, ref := range l.names.refs[r.ID] {
		path := l.names.displayName(ref.owner) + "." + ref.field
		if !seen[path] {
			seen[path] = true
			returnedBy = append(returnedBy, path)
		}
	}
	sort.Strings(returnedBy)
	if len(returnedBy) > 0 {
		builder.WriteString("**Returned by**: " + codeList(returnedBy) + "\n\n")
	}
}

func codeList(names []string) string {
	quoted := make([]string, len(names))
	for i, n := range names {
		quoted[i] = "`" + n + "`"
	}
	return strings.Join(quoted, ", ")
}
