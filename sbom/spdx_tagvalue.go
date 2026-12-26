// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"net/url"
	"strings"
	"unicode"

	"github.com/spdx/tools-golang/spdx"
)

// The tag-value writer of tools-golang writes every value as it is. In that
// format a line break ends a single-line value, and <text> and </text> mark
// where a value of several lines starts and ends. A value that holds one of
// them does not read back as one value.

// spdxFitTagValue changes the free-form values of doc so that each of them
// reads back from the tag-value format as one value. JSON needs none of this.
func spdxFitTagValue(doc *spdx.Document) {
	doc.DocumentName = spdxTagValueLine(doc.DocumentName)
	doc.DocumentComment = spdxTagValueText(doc.DocumentComment)
	if doc.CreationInfo != nil {
		for i := range doc.CreationInfo.Creators {
			c := &doc.CreationInfo.Creators[i]
			c.Creator = spdxTagValueLine(c.Creator)
		}
	}

	for _, pkg := range doc.Packages {
		pkg.PackageName = spdxTagValueLine(pkg.PackageName)
		pkg.PackageVersion = spdxTagValueLine(pkg.PackageVersion)
		pkg.PackageFileName = spdxTagValueLine(pkg.PackageFileName)
		if pkg.PackageSupplier != nil {
			pkg.PackageSupplier.Supplier = spdxTagValueLine(pkg.PackageSupplier.Supplier)
		}
		for i := range pkg.PackageChecksums {
			c := &pkg.PackageChecksums[i]
			c.Value = spdxTagValueLine(c.Value)
		}
		pkg.PackageLicenseDeclared = spdxTagValueLine(pkg.PackageLicenseDeclared)
		pkg.PackageLicenseConcluded = spdxTagValueLine(pkg.PackageLicenseConcluded)
		pkg.PackageLicenseComments = spdxTagValueText(pkg.PackageLicenseComments)
		pkg.PackageCopyrightText = spdxTagValueText(pkg.PackageCopyrightText)
		pkg.PackageDescription = spdxTagValueText(pkg.PackageDescription)
		pkg.PackageComment = spdxTagValueText(pkg.PackageComment)
		for _, ref := range pkg.PackageExternalReferences {
			ref.Locator = spdxTagValueLocator(ref.Locator)
		}
	}

	for _, l := range doc.OtherLicenses {
		l.LicenseIdentifier = spdxTagValueLine(l.LicenseIdentifier)
		l.LicenseName = spdxTagValueLine(l.LicenseName)
	}
}

var (
	spdxTextTags   = strings.NewReplacer("<text>", "&lt;text>", "</text>", "&lt;/text>")
	spdxLineBreaks = strings.NewReplacer("\r\n", "\n", "\r", "\n")
)

// spdxTagValueLine returns s as a value of one line.
func spdxTagValueLine(s string) string {
	return spdxTextTags.Replace(spdxOneLine(s))
}

// spdxTagValueText returns s as a value of one or more lines. A line break is
// always a newline, because that is what makes the writer add the text tags.
func spdxTagValueText(s string) string {
	lines := strings.Split(spdxLineBreaks.Replace(s), "\n")
	for i := range lines {
		lines[i] = spdxTagValueLine(lines[i])
	}
	return strings.Join(lines, "\n")
}

// spdxTagValueLocator returns the locator of an external reference without
// white space, which separates the parts of a reference in this format.
func spdxTagValueLocator(s string) string {
	var res strings.Builder
	for _, r := range spdxTextTags.Replace(s) {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			res.WriteString(url.PathEscape(string(r)))
		} else {
			res.WriteRune(r)
		}
	}
	return res.String()
}

// spdxOneLine replaces every run of line breaks and other control characters
// in s with a space. Tabs stay.
func spdxOneLine(s string) string {
	breaks := func(r rune) bool {
		return r != '\t' && (unicode.IsControl(r) || r == '\u2028' || r == '\u2029')
	}
	if strings.IndexFunc(s, breaks) < 0 {
		return s
	}
	return strings.Join(strings.FieldsFunc(s, breaks), " ")
}
