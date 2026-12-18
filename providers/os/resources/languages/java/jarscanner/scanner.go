// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package jarscanner

import (
	"archive/zip"
	"bytes"
	"io"
	"path"
	"path/filepath"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers/os/resources/languages"
	"go.mondoo.com/mql/providers/os/resources/languages/java"
	"go.mondoo.com/mql/providers/os/resources/languages/java/manifestmf"
	"go.mondoo.com/mql/providers/os/resources/languages/java/pomproperties"
)

// MaxArchiveSize is the maximum size of a JAR/WAR/EAR file to scan (100MB).
const MaxArchiveSize = 100 * 1024 * 1024

// maxNestingDepth limits how deeply nested JARs are scanned to prevent zip bombs.
const maxNestingDepth = 3

// maxScanBytes is how many bytes one scan may read out of nested archives,
// across all nesting levels together. A single archive can hold many nested
// archives each under MaxArchiveSize; this bounds their sum.
const maxScanBytes = 4 * MaxArchiveSize

// NestedLibDirs are directories inside archives that contain nested archives.
var NestedLibDirs = []string{
	"WEB-INF/lib/",  // WAR files
	"BOOT-INF/lib/", // Spring Boot fat JARs
	"APP-INF/lib/",  // WebLogic EAR libraries
	"lib/",          // Generic nested libs, EAR libraries
}

// IsNestedLibEntry reports whether the archive entry name is inside one of
// the NestedLibDirs.
func IsNestedLibEntry(name string) bool {
	for _, dir := range NestedLibDirs {
		if strings.HasPrefix(name, dir) {
			return true
		}
	}
	return false
}

// ScanOptions tune a scan. The zero value scans like ScanArchive does.
type ScanOptions struct {
	// OnEntry is called for every entry of every archive the scan walks,
	// before the scanner looks at it, with the archive being walked and the
	// entry's index in it. Returning false skips the entry: it is neither
	// read for metadata nor opened as a nested archive. The archive passed in
	// is still being filled.
	OnEntry func(a *Archive, index int, f *zip.File) bool

	// OpenNested decides whether the entry name of archive a is opened and
	// scanned as a nested archive. When nil, DefaultOpenNested decides. The
	// depth and size limits apply either way.
	OpenNested func(a *Archive, name string) bool

	// MaxDepth is how many levels of nested archives are opened below the
	// scanned one. Zero or less means the default, 3.
	MaxDepth int

	// MaxEntrySize is the largest nested archive that is read, in bytes. Zero
	// or less means MaxArchiveSize.
	MaxEntrySize int64

	// MaxBytes is how many bytes the scan may read out of nested archives,
	// across all levels together. Zero or less means 4 * MaxArchiveSize.
	MaxBytes int64

	// MaxEntries is how many zip entries the scan may walk, across all
	// levels together. When it is used up the walk stops and the archives
	// it stopped in are marked Truncated. Zero or less means no limit.
	MaxEntries int
}

// Metadata sources an archive's Self can come from, the base names of the
// entries in SelfFrom.
const (
	SourcePomProperties = "pom.properties"
	SourceManifest      = "MANIFEST.MF"
)

// Archive is what a scan found in one archive.
type Archive struct {
	// Evidence names the archive: the path given to the scan, and for a
	// nested archive the path of its parent, "!", and its entry name, as in
	// /app/app.war!WEB-INF/lib/guava.jar. Every package found in the archive
	// carries it as its evidence.
	Evidence string

	// Depth is 0 for the scanned archive and one more for each nesting level.
	Depth int

	// Packages are the packages the archive's own metadata names, in entry
	// order: one per META-INF/maven/**/pom.properties (a shaded jar has
	// several), or, when there is none, the one MANIFEST.MF names. Packages
	// of nested archives are in Nested.
	Packages []*languages.Package

	// Self is the package of the archive itself, one of Packages: the only
	// pom.properties, or the one whose artifactId the file is named after,
	// or the MANIFEST.MF fallback. It is nil when the archive could not be
	// identified. The other Packages are bundled into the archive.
	Self *languages.Package

	// SelfFrom is the entry Self was read from, for example
	// META-INF/maven/com.google.guava/guava/pom.properties or
	// META-INF/MANIFEST.MF. Its base name is SourcePomProperties or
	// SourceManifest. Empty when Self is nil.
	SelfFrom string

	// Nested are the nested archives that were opened and scanned, in entry
	// order.
	Nested []*Archive

	// Skipped lists, as evidence paths, the nested archives of this archive
	// that were to be opened but were not: over a size or depth limit, or
	// not a readable zip.
	Skipped []string

	// Truncated is set when the walk of this archive, or of one nested in
	// it, stopped early because the entry budget was used up.
	Truncated bool
}

// AllPackages returns the packages of the archive and, after them, those of
// its nested archives, depth first in entry order.
func (a *Archive) AllPackages() []*languages.Package {
	if a == nil {
		return nil
	}
	pkgs := append([]*languages.Package(nil), a.Packages...)
	for _, n := range a.Nested {
		pkgs = append(pkgs, n.AllPackages()...)
	}
	return pkgs
}

// AllSkipped returns Skipped of the archive and of every nested archive.
func (a *Archive) AllSkipped() []string {
	if a == nil {
		return nil
	}
	skipped := append([]string(nil), a.Skipped...)
	for _, n := range a.Nested {
		skipped = append(skipped, n.AllSkipped()...)
	}
	return skipped
}

// DefaultOpenNested is the rule the scan opens nested archives by when
// ScanOptions.OpenNested is nil: a Java archive or a zip in one of the
// NestedLibDirs, or, inside a plain .zip, a Java archive at any path.
func DefaultOpenNested(a *Archive, name string) bool {
	isZip := a != nil && strings.EqualFold(path.Ext(lastLevel(a.Evidence)), ".zip")
	return isNestedArchive(name, isZip)
}

// scanState is shared by every nesting level of one scan.
type scanState struct {
	opts ScanOptions
	// maxDepth is the deepest nesting level that is opened.
	maxDepth int
	// remaining is how many bytes may still be read from nested archives.
	remaining int64
	// maxEntry is the largest nested archive that is read.
	maxEntry int64
	// entriesLeft is how many entries may still be walked; negative means
	// no limit.
	entriesLeft int
	// skipped lists the nested archives that were not read, as evidence paths.
	skipped []string
}

func newScanState() *scanState {
	return newScanStateWith(ScanOptions{})
}

func newScanStateWith(opts ScanOptions) *scanState {
	st := &scanState{
		opts:        opts,
		maxDepth:    maxNestingDepth,
		remaining:   maxScanBytes,
		maxEntry:    MaxArchiveSize,
		entriesLeft: -1,
	}
	if opts.MaxDepth > 0 {
		st.maxDepth = opts.MaxDepth
	}
	if opts.MaxBytes > 0 {
		st.remaining = opts.MaxBytes
	}
	if opts.MaxEntrySize > 0 {
		st.maxEntry = opts.MaxEntrySize
	}
	if opts.MaxEntries > 0 {
		st.entriesLeft = opts.MaxEntries
	}
	return st
}

// ScanBytes scans a JAR/WAR/EAR/zip that is already in memory. evidencePath
// names it in the result and in the evidence of its packages; it is not read.
// The limits of opts apply to the nested archives; data itself is scanned
// whatever its size. It returns an error only when data is not a zip.
func ScanBytes(data []byte, evidencePath string, opts ScanOptions) (*Archive, error) {
	return scanArchive(data, evidencePath, 0, newScanStateWith(opts))
}

// ScanArchive extracts package metadata from a single JAR/WAR/EAR file.
// It reads the file via afero.Fs into memory, then scans the ZIP contents
// for pom.properties and MANIFEST.MF.
func ScanArchive(afs *afero.Afero, archivePath string) ([]*languages.Package, error) {
	// Check file size first
	info, err := afs.Stat(archivePath)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxArchiveSize {
		log.Warn().Str("path", archivePath).Int64("size", info.Size()).Msg("skipping oversized archive")
		return nil, nil
	}

	// Read the entire file into memory for ZIP processing.
	// This is required because archive/zip needs io.ReaderAt, which may not
	// be available over remote filesystems (SSH, WinRM).
	data, err := afs.ReadFile(archivePath)
	if err != nil {
		return nil, err
	}

	st := newScanState()
	pkgs, err := scanZipData(data, archivePath, 0, st)
	if len(st.skipped) > 0 {
		log.Warn().Str("path", archivePath).Strs("skipped", st.skipped).Msg("skipped nested archives over the scan limits")
	}
	return pkgs, err
}

// scanZipData scans ZIP data and returns every package found in it, nested
// archives included.
func scanZipData(data []byte, evidencePath string, depth int, st *scanState) ([]*languages.Package, error) {
	a, err := scanArchive(data, evidencePath, depth, st)
	if err != nil {
		return nil, err
	}
	return a.AllPackages(), nil
}

// scanArchive scans ZIP data for Java package metadata.
// depth tracks nesting level to prevent zip bomb attacks; st is shared by all
// levels of the scan.
func scanArchive(data []byte, evidencePath string, depth int, st *scanState) (*Archive, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}

	a := &Archive{Evidence: evidencePath, Depth: depth}
	var manifestPkg *languages.Package
	var pomFrom []string

	for i, file := range reader.File {
		if st.entriesLeft == 0 {
			a.Truncated = true
			break
		}
		if st.entriesLeft > 0 {
			st.entriesLeft--
		}

		if st.opts.OnEntry != nil && !st.opts.OnEntry(a, i, file) {
			continue
		}

		name := file.Name

		// Extract pom.properties (preferred source of Maven coordinates)
		if strings.HasSuffix(name, "/pom.properties") && strings.HasPrefix(name, "META-INF/maven/") {
			pkg, err := extractPomProperties(file, evidencePath)
			if err != nil {
				log.Debug().Err(err).Str("entry", name).Msg("failed to parse pom.properties in archive")
				continue
			}
			if pkg != nil {
				a.Packages = append(a.Packages, pkg)
				pomFrom = append(pomFrom, name)
			}
		}

		// Always parse MANIFEST.MF as a fallback candidate
		if name == "META-INF/MANIFEST.MF" {
			pkg, err := extractManifest(file, evidencePath)
			if err != nil {
				log.Debug().Err(err).Msg("failed to parse MANIFEST.MF in archive")
			} else {
				manifestPkg = pkg
			}
		}

		// Scan nested archives (WAR, EAR, fat JARs) if within depth limit
		if !st.openNested(a, name) {
			continue
		}
		nestedPath := evidencePath + "!" + name
		if depth >= st.maxDepth {
			st.skip(a, nestedPath)
			continue
		}
		n, err := extractNestedArchive(file, nestedPath, depth+1, st)
		if err != nil {
			log.Debug().Err(err).Str("entry", name).Msg("failed to scan nested archive")
			st.skip(a, nestedPath)
			continue
		}
		if n == nil {
			st.skip(a, nestedPath)
			continue
		}
		a.Nested = append(a.Nested, n)
		if n.Truncated {
			a.Truncated = true
		}
	}

	// If this archive has no pom.properties of its own, use MANIFEST.MF as
	// fallback. Packages found in nested archives do not count.
	switch {
	case len(a.Packages) == 0 && manifestPkg != nil:
		a.Packages = append(a.Packages, manifestPkg)
		a.Self, a.SelfFrom = manifestPkg, "META-INF/MANIFEST.MF"
	case len(a.Packages) == 1:
		a.Self, a.SelfFrom = a.Packages[0], pomFrom[0]
	case len(a.Packages) > 1:
		if i := selfIndex(a.Packages, lastLevel(evidencePath)); i >= 0 {
			a.Self, a.SelfFrom = a.Packages[i], pomFrom[i]
		}
	}

	return a, nil
}

func (st *scanState) openNested(a *Archive, name string) bool {
	if st.opts.OpenNested != nil {
		return st.opts.OpenNested(a, name)
	}
	return DefaultOpenNested(a, name)
}

func (st *scanState) skip(a *Archive, evidencePath string) {
	a.Skipped = append(a.Skipped, evidencePath)
	st.skipped = append(st.skipped, evidencePath)
}

// selfIndex picks, among the pom.properties packages of an archive, the one
// the archive file is named after: its base name is <artifactId>.<ext> or
// starts with <artifactId>-. The longest such artifactId wins; -1 if none.
func selfIndex(pkgs []*languages.Package, archiveName string) int {
	base := path.Base(archiveName)
	stem := strings.TrimSuffix(base, path.Ext(base))
	best, bestLen := -1, 0
	for i, p := range pkgs {
		artifact := p.Name[strings.LastIndex(p.Name, ":")+1:]
		if artifact == "" || len(artifact) <= bestLen {
			continue
		}
		if stem == artifact || strings.HasPrefix(stem, artifact+"-") {
			best, bestLen = i, len(artifact)
		}
	}
	return best
}

func extractNestedArchive(file *zip.File, evidencePath string, depth int, st *scanState) (*Archive, error) {
	// The header's size is checked first so a large entry is not read at
	// all, but it is not trusted: the read below enforces the same limits.
	if size := file.UncompressedSize64; size > uint64(st.maxEntry) || size > uint64(st.remaining) {
		return nil, nil
	}

	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	// Read one byte more than allowed, to tell an entry that fits from one
	// that was cut off.
	limit := min(st.maxEntry, st.remaining)
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	st.remaining -= min(int64(len(data)), st.remaining)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, nil
	}

	return scanArchive(data, evidencePath, depth, st)
}

func extractPomProperties(file *zip.File, evidencePath string) (*languages.Package, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	extractor := &pomproperties.Extractor{EntryPath: file.Name}
	bom, err := extractor.Parse(rc, evidencePath)
	if err != nil {
		return nil, err
	}

	return bom.Root(), nil
}

func extractManifest(file *zip.File, evidencePath string) (*languages.Package, error) {
	rc, err := file.Open()
	if err != nil {
		return nil, err
	}
	defer rc.Close()

	extractor := &manifestmf.Extractor{}
	bom, err := extractor.Parse(rc, evidencePath)
	if err != nil {
		return nil, err
	}

	return bom.Root(), nil
}

// isNestedArchive reports whether the zip entry is an archive to scan: a Java
// archive or a zip in one of the NestedLibDirs, or, inside a plain zip, a Java
// archive at any path.
func isNestedArchive(name string, inZip bool) bool {
	ext := path.Ext(name)
	if inZip {
		return java.IsArchiveExtension(ext)
	}
	if !java.IsArchiveExtension(ext) && !strings.EqualFold(ext, ".zip") {
		return false
	}
	return IsNestedLibEntry(name)
}

// lastLevel is the innermost archive of an evidence path ("a.jar!lib/b.jar").
func lastLevel(evidencePath string) string {
	return evidencePath[strings.LastIndex(evidencePath, "!")+1:]
}

// IsArchive returns true if the file has a Java archive extension.
func IsArchive(p string) bool {
	return java.IsArchiveExtension(filepath.Ext(p))
}
