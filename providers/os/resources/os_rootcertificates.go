// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/spf13/afero"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/powershell"
	"go.mondoo.com/mql/providers/os/resources/windows"
	"go.mondoo.com/mql/types"
)

var BsdCertFiles = []string{
	"/usr/local/etc/ssl/cert.pem",            // FreeBSD
	"/etc/ssl/cert.pem",                      // OpenBSD
	"/usr/local/share/certs/ca-root-nss.crt", // DragonFly
	"/etc/openssl/certs/ca-certificates.crt", // NetBSD
}

// The bundle paths Go's crypto/x509 reads on Solaris and illumos.
var SolarisCertFiles = []string{
	"/etc/certs/ca-certificates.crt",     // Solaris 11.2+
	"/etc/ssl/certs/ca-certificates.crt", // Joyent SmartOS
	"/etc/ssl/cacert.pem",                // OmniOS
}

// The bundle Go's crypto/x509 reads on AIX. AIX installs every root as a
// file of its own next to it in /var/ssl/certs, with hash links to each.
var AixCertFiles = []string{
	"/var/ssl/certs/ca-bundle.crt",
}

// AixCertDirectory holds a file per root on AIX. AIX 7.1 ships no bundle,
// only one .crt per root, itself a link into /opt/freeware/etc/ssl/certs,
// and an OpenSSL hash link to each (02265526.0 -> Entrust_...crt), so it is
// read when the bundle is missing, as Go's crypto/x509 does.
const AixCertDirectory = "/var/ssl/certs"

// opensslHashLink matches the subject-hash names c_rehash links certificates
// under, such as 02265526.0.
var opensslHashLink = regexp.MustCompile(`^[0-9a-f]{8}\.[0-9]+$`)

var LinuxCertFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",                // Debian/Ubuntu/Gentoo etc.
	"/etc/pki/tls/certs/ca-bundle.crt",                  // Fedora/RHEL 6
	"/etc/ssl/ca-bundle.pem",                            // OpenSUSE
	"/etc/pki/tls/cacert.pem",                           // OpenELEC
	"/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem", // CentOS/RHEL 7
	"/etc/ssl/cert.pem",                                 // Alpine Linux
}

var LinuxCertDirectories = []string{
	"/etc/ssl/certs",               // SLES10/SLES11, https://go.dev/issue/12139
	"/system/etc/security/cacerts", // Android
	"/usr/local/share/certs",       // FreeBSD
	"/etc/pki/tls/certs",           // Fedora/RHEL
	"/etc/openssl/certs",           // NetBSD
	"/var/ssl/certs",               // AIX
}

func (s *mqlOsRootCertificates) id() (string, error) {
	return "osrootcertificates", nil
}

func initOsRootCertificates(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(shared.Connection)
	platform := conn.Asset().Platform

	// Windows keeps its roots in a certificate store, not in a file, so there
	// are no files and the content comes straight from the store. macOS is in
	// the bsd family and reads /etc/ssl/cert.pem below.
	if platform.IsFamily("windows") {
		bundle, err := windowsRootCertificates(conn)
		if err != nil {
			return nil, nil, err
		}
		content := []any{}
		if strings.TrimSpace(bundle) != "" {
			content = append(content, bundle)
		}
		args["files"] = llx.ArrayData([]any{}, types.Resource("file"))
		args["content"] = llx.ArrayData(content, types.String)
		return args, nil, nil
	}

	var paths []string
	// Solaris keeps its bundle under /etc/certs, which no other path names.
	if platform.Name == "solaris" {
		paths = SolarisCertFiles
	} else if platform.IsFamily("linux") {
		paths = LinuxCertFiles
	} else if platform.IsFamily("bsd") {
		paths = BsdCertFiles
	} else if platform.Name == "aix" {
		paths = AixCertFiles
	} else {
		return nil, nil, errors.New("root certificates are not supported on this platform: " + platform.Name + " " + platform.Version)
	}

	// Take the first bundle that exists, which is what Go's own root pool does.
	// Collecting every path that exists instead would count one bundle several
	// times over: on RHEL 9 all three of /etc/pki/tls/certs/ca-bundle.crt,
	// /etc/ssl/cert.pem and /etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem
	// are the same 146 certificates, two of them by symlink.
	files := []any{}
	for i := range paths {
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(paths[i]),
		})
		if err != nil {
			return nil, nil, err
		}

		file := f.(*mqlFile)
		if !file.GetExists().Data {
			log.Trace().Str("path", paths[i]).Msg("os.rootcertificates> file does not exist")
			continue
		}
		perm := file.GetPermissions()
		if perm.Error != nil {
			log.Trace().Err(perm.Error).Str("path", paths[i]).Msg("os.rootcertificates> failed to get permissions")
			continue
		}
		// A directory is not a bundle. Anything else is: the permissions come
		// from an lstat, so the canonical bundle path being a symlink -- which
		// it is on every SUSE, where /etc/ssl/ca-bundle.pem points into
		// /var/lib/ca-certificates -- must not be mistaken for "not a file".
		// Requiring isFile reported zero trusted roots on all of SLES 12, 15
		// and 16 and openSUSE Leap, which reads as a host that trusts nothing.
		if perm.Data.GetIsDirectory().Data {
			continue
		}

		files = append(files, file)
		break
	}

	if len(files) == 0 && platform.Name == "aix" {
		dirFiles, err := aixCertDirectoryFiles(runtime, conn)
		if err != nil {
			return nil, nil, err
		}
		files = dirFiles
	}

	args["files"] = llx.ArrayData(files, types.Resource("file"))

	return args, nil, nil
}

// windowsRootCertificates reads the LocalMachine\Root store and returns it as
// one PEM bundle, empty when the store holds nothing.
func windowsRootCertificates(conn shared.Connection) (string, error) {
	cmd, err := conn.RunCommand(powershell.Encode(windows.RootCertificatesScript))
	if err != nil {
		return "", err
	}
	if cmd.ExitStatus != 0 {
		stderr, err := io.ReadAll(cmd.Stderr)
		if err != nil {
			return "", err
		}
		return "", errors.New("failed to read the Windows Root certificate store: " + strings.TrimSpace(string(stderr)))
	}

	certs, err := windows.ParseCertificates(cmd.Stdout)
	if err != nil {
		return "", err
	}
	return windows.PemBundle(certs), nil
}

func (s *mqlOsRootCertificates) content(files []any) ([]any, error) {
	contents := []any{}
	var readErr error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			// a bundle we cannot read is one bundle's worth of certificates
			// missing, not a reason to report none at all
			log.Warn().Err(content.Error).Str("path", file.Path.Data).
				Msg("os.rootcertificates> could not read certificate bundle")
			readErr = content.Error
			continue
		}
		contents = append(contents, content.Data)
	}

	// With no bundle read at all, an empty list reads as a host that trusts
	// no CA, and passes a check that a distrusted CA is absent.
	if len(contents) == 0 {
		if err := certificateReadError(readErr); err != nil {
			return nil, err
		}
	}

	return contents, nil
}

// certificatesField creates the shared certificates resource for one trust-store
// file and reads a single field off it.
func (p *mqlOsRootCertificates) certificatesField(content string, field string) (*llx.RawData, error) {
	certificates, err := p.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(content),
	})
	if err != nil {
		return nil, err
	}

	data, err := p.MqlRuntime.GetSharedData("certificates", certificates.MqlID(), field)
	if err != nil {
		return nil, err
	}
	if data.Error != nil {
		return nil, data.Error
	}

	return data, nil
}

// unparseable reports how many certificate blocks across all trust-store files
// could not be decoded. The blocks are skipped so the rest of the store still
// resolves, and this count is what tells a policy the list is incomplete.
func (p *mqlOsRootCertificates) unparseable(contents []any) (int64, error) {
	var total int64
	for i := range contents {
		content, ok := contents[i].(string)
		if !ok {
			continue
		}

		data, err := p.certificatesField(content, "unparseable")
		if err != nil {
			return 0, err
		}

		skipped, ok := data.Value.(int64)
		if !ok {
			continue
		}
		total += skipped
	}

	return total, nil
}

func (p *mqlOsRootCertificates) list(contents []any) ([]any, error) {
	var res []any
	for i := range contents {
		content, ok := contents[i].(string)
		if !ok {
			continue
		}

		list, err := p.certificatesField(content, "list")
		if err != nil {
			return nil, err
		}

		certs, ok := list.Value.([]any)
		if !ok {
			continue
		}
		res = append(res, certs...)
	}

	return res, nil
}

// aixCertDirectoryFiles returns the certificate files of AixCertDirectory.
// A .crt may be a link itself (on AIX 7.1 every one is), which the file
// resource follows; the hash links point at the .crt files and are left
// out, so each root counts once. The files are read with one command where
// the connection runs commands: AIX 7.1 has about 170 of them, and reading
// each over SSH took close to two minutes.
func aixCertDirectoryFiles(runtime *plugin.Runtime, conn shared.Connection) ([]any, error) {
	entries, err := afero.ReadDir(conn.FileSystem(), AixCertDirectory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []any{}, nil
		}
		return nil, err
	}
	paths := []string{}
	for _, e := range entries {
		if e.IsDir() || opensslHashLink.MatchString(e.Name()) || !strings.HasSuffix(e.Name(), ".crt") {
			continue
		}
		paths = append(paths, path.Join(AixCertDirectory, e.Name()))
	}

	contents := readCertFilesAtOnce(conn, paths)
	files := []any{}
	for _, p := range paths {
		args := map[string]*llx.RawData{"path": llx.StringData(p)}
		if content, ok := contents[p]; ok {
			args["content"] = llx.StringData(content)
		}
		f, err := CreateResource(runtime, "file", args)
		if err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, nil
}

// certFileMarker starts each file in the output of readCertFilesAtOnce. It
// follows a newline the command prints, so a file without a trailing newline
// can't run into it.
const certFileMarker = "==> mql certificate file: "

// readCertFilesAtOnce reads the readable files among paths with one command.
// A file it did not read is missing from the result, and the file resource
// reads it, and reports its error, itself.
func readCertFilesAtOnce(conn shared.Connection, paths []string) map[string]string {
	if len(paths) == 0 || !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil
	}
	quoted := make([]string, len(paths))
	for i, p := range paths {
		quoted[i] = shared.ShellEscape(p)
	}
	cmd, err := conn.RunCommand("for f in " + strings.Join(quoted, " ") +
		`; do if [ -f "$f" ] && [ -r "$f" ]; then printf '\n` + certFileMarker + `%s\n' "$f"; cat "$f"; fi; done`)
	if err != nil || cmd.ExitStatus != 0 {
		log.Debug().Err(err).Msg("os.rootcertificates> could not read the certificate files at once")
		return nil
	}
	out, err := io.ReadAll(cmd.Stdout)
	if err != nil {
		return nil
	}
	return parseCertFilesAtOnce(string(out), paths)
}

// parseCertFilesAtOnce splits the output of readCertFilesAtOnce into the
// content of each file, keyed by path. Only the paths asked for are kept.
func parseCertFilesAtOnce(out string, paths []string) map[string]string {
	want := make(map[string]bool, len(paths))
	for _, p := range paths {
		want[p] = true
	}
	res := map[string]string{}
	chunks := strings.Split(out, "\n"+certFileMarker)
	for _, chunk := range chunks[1:] {
		p, content, ok := strings.Cut(chunk, "\n")
		if !ok || !want[p] {
			continue
		}
		res[p] = content
	}
	return res
}
