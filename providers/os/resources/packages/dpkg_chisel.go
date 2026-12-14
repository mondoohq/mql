// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bufio"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"strings"

	"github.com/klauspost/compress/zstd"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/resources/cpe"
	"go.mondoo.com/mql/providers/os/resources/purl"
)

// chiselManifestPath is where Canonical's Chisel records what it installed.
// Chiseled Ubuntu images (the ubuntu/* images on Docker Hub, and anything
// built with chisel) cut slices out of .deb packages and write no dpkg
// database, so this manifest is their only package list.
const chiselManifestPath = "/var/lib/chisel/manifest.wall"

// chiselMaxManifest bounds the decompressed manifest. A manifest lists every
// path an image's slices place: the one of a Python image is 70 KB
// compressed and a few hundred KB decompressed. The cap stops a crafted image
// from expanding a small file into gigabytes during a scan.
const chiselMaxManifest = 64 << 20

// chiselMaxLine bounds one manifest record. Records are short JSON objects; a
// path record with many slices is the longest.
const chiselMaxLine = 1 << 20

// chiselRecord is one line of the manifest. The manifest is a zstd-compressed
// jsonwall: a header line, then one JSON object per line, each with a kind.
// Only package and path records are read here.
type chiselRecord struct {
	Kind    string   `json:"kind"`
	Name    string   `json:"name"`
	Version string   `json:"version"`
	Arch    string   `json:"arch"`
	Path    string   `json:"path"`
	Slices  []string `json:"slices"`
}

// parseChiselManifest reads the packages of a chisel manifest, with the files
// each one placed. A slice is named <package>_<slice>, and Debian package
// names cannot contain an underscore, so a path's package is its slice name up
// to the first underscore. A manifest with no package record is an error: the
// tool writes one for every package it cut slices from.
func parseChiselManifest(pf *inventory.Platform, r io.Reader) ([]Package, error) {
	zr, err := zstd.NewReader(r, zstd.WithDecoderMaxMemory(chiselMaxManifest), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	limited := &io.LimitedReader{R: zr, N: chiselMaxManifest + 1}

	var pkgs []Package
	files := map[string][]FileRecord{}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(nil, chiselMaxLine)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var rec chiselRecord
		if err := json.Unmarshal(line, &rec); err != nil {
			return nil, errors.New("could not parse " + chiselManifestPath + ": " + err.Error())
		}
		switch rec.Kind {
		case "package":
			if rec.Name == "" || rec.Version == "" {
				continue
			}
			pkgs = append(pkgs, newChiselPackage(pf, rec.Name, rec.Version, rec.Arch))
		case "path":
			// A directory is shared by many packages and owned by none.
			if rec.Path == "" || strings.HasSuffix(rec.Path, "/") {
				continue
			}
			owners := map[string]bool{}
			for _, slice := range rec.Slices {
				name, _, ok := strings.Cut(slice, "_")
				if !ok || owners[name] {
					continue
				}
				owners[name] = true
				files[name] = append(files[name], FileRecord{Path: rec.Path})
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, errors.New("could not read " + chiselManifestPath + ": " + err.Error())
	}
	if limited.N <= 0 {
		return nil, errors.New(chiselManifestPath + " is larger than the size limit")
	}
	if len(pkgs) == 0 {
		return nil, errors.New("could not find any package in " + chiselManifestPath)
	}

	for i := range pkgs {
		fs := files[pkgs[i].Name]
		sort.Slice(fs, func(a, b int) bool { return fs[a].Path < fs[b].Path })
		pkgs[i].Files = fs
	}
	return pkgs, nil
}

// newChiselPackage builds a deb package the way the dpkg status parser does,
// so a chiseled image's packages match those of a full Ubuntu image.
func newChiselPackage(pf *inventory.Platform, name, version, arch string) Package {
	pkg := Package{
		Name:           name,
		Version:        version,
		Arch:           arch,
		Format:         DpkgPkgFormat,
		FilesAvailable: PkgFilesIncluded,
	}
	pkg.pythonCandidate = dpkgNameIsPythonRelated(name)
	pkg.Epoch = epochFromVersion(version)
	pkg.PUrl = purl.NewPackageURL(pf, purl.TypeDebian, name, version,
		purl.WithArch(arch),
		purl.WithEpoch(pkg.Epoch),
	).String()
	cpes, _ := cpe.NewPackage2Cpe(name, name, version, pkg.Epoch, arch)
	cpesWithoutArch, _ := cpe.NewPackage2Cpe(name, name, version, pkg.Epoch, "")
	pkg.CPEs = append(cpes, cpesWithoutArch...)
	return pkg
}
