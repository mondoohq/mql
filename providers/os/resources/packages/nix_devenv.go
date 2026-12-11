// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package packages

import (
	"bufio"
	"fmt"
	"io"
	"sort"
	"strings"

	packageurl "github.com/package-url/packageurl-go"
)

const (
	// PurlQualifierDevenvRoot names the devenv project whose shell holds a
	// package: the directory that has the project's .devenv.
	PurlQualifierDevenvRoot = "devenv-root"

	// nixDevenvShellRoot is the GC root devenv keeps for a project's shell,
	// relative to the project directory. devenv replaces it each time the
	// shell is built, so it always holds that project's latest build.
	nixDevenvShellRoot = "/.devenv/gc/shell"

	// nixDevenvRootsCommand prints the closure of every devenv shell on the
	// host, each one after a "devenv<TAB>owner<TAB>project" header.
	//
	// It finds the projects without searching the filesystem. nix registers
	// each indirect GC root, which devenv makes of .devenv/gc/shell, as a
	// symlink in one directory, so reading that directory lists every project
	// whose shell has been built and not collected. A root whose project was
	// deleted dangles until the next garbage collection and is skipped.
	//
	// The owner is that of the shell link, which is the account that built
	// the shell. ls prints the owner as the third field on every platform nix
	// runs on, where stat takes a different flag on macOS and on Linux.
	nixDevenvRootsCommand = `for l in /nix/var/nix/gcroots/auto/*; do ` +
		`t=$(readlink "$l") || continue; ` +
		`case "$t" in *` + nixDevenvShellRoot + `) ;; *) continue ;; esac; ` +
		`[ -e "$t" ] || continue; ` +
		`printf 'devenv\t%s\t%s\n' "$(ls -ld "$t" | awk '{print $3}')" "${t%` + nixDevenvShellRoot + `}"; ` +
		`nix-store --query --requisites "$t" | while IFS= read -r p; do [ -d "$p" ] && printf '%s\n' "$p"; done; ` +
		`done; true`
)

// listFromDevenvRoots reports the packages of every devenv shell on the host.
func (npm *NixPkgManager) listFromDevenvRoots() ([]Package, error) {
	cmd, err := npm.conn.RunCommand(nixDevenvRootsCommand)
	if err != nil {
		return nil, err
	}
	if cmd.ExitStatus != 0 {
		return nil, fmt.Errorf("listing devenv shells failed with exit code %d", cmd.ExitStatus)
	}
	return ParseNixDevenvRoots(cmd.Stdout)
}

type nixDevenvProject struct {
	root, owner string
	pkgs        []Package
}

// ParseNixDevenvRoots reads the output of nixDevenvRootsCommand. Every package
// is the user's who built the shell, and its purl names the project.
//
// A package's identity in MQL is its name, version, scope and user, not its
// purl. Each user who has a package therefore gets an entry of their own, and
// a package two projects of one user share is reported once, for the project
// whose path sorts first: a second entry would be the same package.
func ParseNixDevenvRoots(r io.Reader) ([]Package, error) {
	var projects []*nixDevenvProject
	var cur *nixDevenvProject

	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()

		if rest, ok := strings.CutPrefix(line, "devenv\t"); ok {
			owner, root, ok := strings.Cut(rest, "\t")
			if !ok || root == "" {
				cur = nil
				continue
			}
			cur = &nixDevenvProject{root: root, owner: owner}
			projects = append(projects, cur)
			continue
		}

		// A store path before any header belongs to no project.
		if cur == nil {
			continue
		}
		if pkg := nixPackageFromStorePathLine(line); pkg != nil {
			cur.pkgs = append(cur.pkgs, *pkg)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("could not read devenv shells: %w", err)
	}

	sort.SliceStable(projects, func(i, j int) bool { return projects[i].root < projects[j].root })

	seen := map[string]struct{}{}
	var res []Package
	for _, proj := range projects {
		for _, p := range proj.pkgs {
			key := p.Name + "@" + p.Version + "\x00" + proj.owner
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}

			p.InstallScope = InstallScopeUser
			p.InstallUser = proj.owner
			p.PUrl = packageurl.NewPackageURL(packageurl.TypeNix, "", p.Name, p.Version,
				packageurl.QualifiersFromMap(map[string]string{
					PurlQualifierInstallScope: InstallScopeUser,
					PurlQualifierDevenvRoot:   proj.root,
				}), "").String()
			res = append(res, p)
		}
	}
	return res, nil
}
