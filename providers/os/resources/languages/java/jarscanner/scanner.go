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

// scanState is shared by every nesting level of one scan.
type scanState struct {
	// remaining is how many bytes may still be read from nested archives.
	remaining int64
	// maxEntry is the largest nested archive that is read.
	maxEntry int64
	// skipped lists the nested archives that were not read, as evidence paths.
	skipped []string
}

func newScanState() *scanState {
	return &scanState{remaining: maxScanBytes, maxEntry: MaxArchiveSize}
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
		log.Warn().Str("path", archivePath).Strs("skipped", st.skipped).Msg("skipped nested archives over the size limit")
	}
	return pkgs, err
}

// scanZipData scans ZIP data for Java package metadata.
// depth tracks nesting level to prevent zip bomb attacks; st is shared by all
// levels of the scan.
func scanZipData(data []byte, evidencePath string, depth int, st *scanState) ([]*languages.Package, error) {
	reader, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}

	// A plain zip is only a container for archives, at any path; Java
	// archives keep theirs in the lib directories.
	isZip := strings.EqualFold(path.Ext(lastLevel(evidencePath)), ".zip")

	var packages, nested []*languages.Package
	var manifestPkg *languages.Package
	hasPom := false

	for _, file := range reader.File {
		name := file.Name

		// Extract pom.properties (preferred source of Maven coordinates)
		if strings.HasSuffix(name, "/pom.properties") && strings.HasPrefix(name, "META-INF/maven/") {
			pkg, err := extractPomProperties(file, evidencePath)
			if err != nil {
				log.Debug().Err(err).Str("entry", name).Msg("failed to parse pom.properties in archive")
				continue
			}
			if pkg != nil {
				packages = append(packages, pkg)
				hasPom = true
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
		if isNestedArchive(name, isZip) && depth < maxNestingDepth {
			nestedPkgs, err := extractNestedArchive(file, evidencePath+"!"+name, depth+1, st)
			if err != nil {
				log.Debug().Err(err).Str("entry", name).Msg("failed to scan nested archive")
				continue
			}
			nested = append(nested, nestedPkgs...)
		}
	}

	// If this archive has no pom.properties of its own, use MANIFEST.MF as
	// fallback. Packages found in nested archives do not count.
	if !hasPom && manifestPkg != nil {
		packages = append(packages, manifestPkg)
	}

	return append(packages, nested...), nil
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

func extractNestedArchive(file *zip.File, evidencePath string, depth int, st *scanState) ([]*languages.Package, error) {
	// The header's size is checked first so a large entry is not read at
	// all, but it is not trusted: the read below enforces the same limits.
	if size := file.UncompressedSize64; size > uint64(st.maxEntry) || size > uint64(st.remaining) {
		st.skipped = append(st.skipped, evidencePath)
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
		st.skipped = append(st.skipped, evidencePath)
		return nil, nil
	}

	return scanZipData(data, evidencePath, depth, st)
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
