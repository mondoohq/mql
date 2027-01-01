// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package selfupdate

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/rs/zerolog/log"
)

// maxExtractedSize bounds one extracted file, so a small archive cannot expand
// until the disk is full. It is several times the size of a release binary. A
// variable so that a test can lower it.
var maxExtractedSize int64 = 2 << 30

// writeExtracted writes r to destFile by way of a temporary file in the same
// directory and a rename, so destFile is always either the old file or the
// complete new one.
//
// Writing in place does not work for a process that already runs from the bin
// path, such as a service on its second update: Linux refuses to open a running
// executable for writing (ETXTBSY). An interrupted write would also leave a
// truncated binary for the next start to run.
func writeExtracted(destFile string, r io.Reader) (err error) {
	f, err := os.CreateTemp(filepath.Dir(destFile), ".extract-*")
	if err != nil {
		return errors.Wrap(err, "failed to create destination file")
	}
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(f.Name())
		}
	}()

	// One byte more than allowed, to tell a file of exactly the limit from a
	// larger one.
	n, err := io.Copy(f, io.LimitReader(r, maxExtractedSize+1))
	if err != nil {
		return errors.Wrap(err, "failed to extract file contents")
	}
	if n > maxExtractedSize {
		return errors.Newf("file in archive is larger than %d bytes", maxExtractedSize)
	}
	// CreateTemp makes the file private; the binaries are for every user.
	if err = f.Chmod(0o755); err != nil && runtime.GOOS != "windows" {
		return errors.Wrap(err, "failed to set executable permissions")
	}
	// On disk before the rename, so a power loss cannot leave the new name with
	// no content behind it.
	if err = f.Sync(); err != nil {
		return errors.Wrap(err, "failed to write destination file")
	}
	if err = f.Close(); err != nil {
		return errors.Wrap(err, "failed to write destination file")
	}
	if err = os.Rename(f.Name(), destFile); err != nil {
		return errors.Wrap(err, "failed to replace destination file")
	}
	return nil
}

// writeInPlace writes r over destFile. It is how CheckAndUpdate installs unless
// strict installs are on.
func writeInPlace(destFile string, r io.Reader) error {
	f, err := os.Create(destFile)
	if err != nil {
		return errors.Wrap(err, "failed to create destination file")
	}
	if _, err := io.Copy(f, r); err != nil {
		f.Close()
		return errors.Wrap(err, "failed to extract file contents")
	}
	f.Close()
	return nil
}

// extractWriter returns the function that writes an extracted file.
func extractWriter(strict bool) func(destFile string, r io.Reader) error {
	if strict {
		return writeExtracted
	}
	return writeInPlace
}

// extractTarGz extracts a tar.gz archive and returns the name of the target binary.
// The targetBinary parameter is the base name without extension (e.g., "cnspec", "mql").
func extractTarGz(reader io.Reader, destPath string, targetBinary string, strict bool) (string, error) {
	gzReader, err := gzip.NewReader(reader)
	if err != nil {
		return "", errors.Wrap(err, "failed to create gzip reader")
	}
	defer gzReader.Close()

	tarReader := tar.NewReader(gzReader)
	var binaryName string

	for {
		header, err := tarReader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", errors.Wrap(err, "failed to read tar entry")
		}

		// Only extract regular files
		if header.Typeflag != tar.TypeReg {
			continue
		}

		// Security: prevent path traversal
		name := filepath.Clean(header.Name)
		if strings.Contains(name, "..") {
			log.Warn().Str("name", header.Name).Msg("self-update: skipping suspicious path in archive")
			continue
		}

		// Only extract files matching the target binary
		baseName := filepath.Base(name)
		if !strings.HasPrefix(baseName, targetBinary) {
			log.Debug().Str("name", name).Msgf("self-update: skipping non-%s file", targetBinary)
			continue
		}

		destFile := filepath.Join(destPath, baseName)
		log.Debug().Str("name", baseName).Str("dest", destFile).Msg("self-update: extracting file")

		if err := extractWriter(strict)(destFile, tarReader); err != nil {
			return "", err
		}

		// Track the binary name (without .exe for consistency)
		if baseName == targetBinary || baseName == targetBinary+".exe" {
			binaryName = baseName
		}
	}

	if binaryName == "" {
		return "", errors.Newf("%s binary not found in archive", targetBinary)
	}

	return binaryName, nil
}

// extractZip extracts a zip archive and returns the name of the target binary.
// The targetBinary parameter is the base name without extension (e.g., "cnspec", "mql").
// Note: zip requires random access, so we need the file path, not just a reader.
func extractZip(reader io.Reader, destPath string, archivePath string, targetBinary string, strict bool) (string, error) {
	// For zip, we need to use the file path because zip requires random access
	zipReader, err := zip.OpenReader(archivePath)
	if err != nil {
		return "", errors.Wrap(err, "failed to open zip archive")
	}
	defer zipReader.Close()

	var binaryName string

	for _, file := range zipReader.File {
		// Only extract regular files
		if file.FileInfo().IsDir() {
			continue
		}

		// Security: prevent path traversal
		name := filepath.Clean(file.Name)
		if strings.Contains(name, "..") {
			log.Warn().Str("name", file.Name).Msg("self-update: skipping suspicious path in archive")
			continue
		}

		// Only extract files matching the target binary
		baseName := filepath.Base(name)
		if !strings.HasPrefix(baseName, targetBinary) {
			log.Debug().Str("name", name).Msgf("self-update: skipping non-%s file", targetBinary)
			continue
		}

		destFile := filepath.Join(destPath, baseName)
		log.Debug().Str("name", baseName).Str("dest", destFile).Msg("self-update: extracting file")

		// Open the file in the archive
		rc, err := file.Open()
		if err != nil {
			return "", errors.Wrap(err, "failed to open file in archive")
		}

		err = extractWriter(strict)(destFile, rc)
		rc.Close()
		if err != nil {
			return "", err
		}

		// Track the binary name
		if baseName == targetBinary || baseName == targetBinary+".exe" {
			binaryName = baseName
		}
	}

	if binaryName == "" {
		return "", errors.Newf("%s binary not found in archive", targetBinary)
	}

	return binaryName, nil
}
