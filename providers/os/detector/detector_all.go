// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package detector

import (
	"bytes"
	"io"
	"regexp"
	"runtime"
	"slices"
	"strings"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

const (
	LabelDistroID = "distro-id"
	// LabelHarvesterVersion is the Harvester release a SUSE Linux Micro node
	// runs, from /etc/harvester-release.yaml.
	LabelHarvesterVersion = "harvester/version"
	// LabelSuseLibertyLinux is "true" on SUSE Liberty Linux hosts, which are
	// otherwise reported as redhat. It is absent everywhere else.
	LabelSuseLibertyLinux = "suse/liberty-linux"
)

// Operating Systems
var macOS = &PlatformResolver{
	Name:     "macos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// When we reach here, we know it is darwin, and macOS is the only
		// operating system built on it that mql can connect to. Darwin is the
		// kernel, not a product, so the system is reported as macOS even when
		// neither sw_vers nor the system version property list can be read.
		pf.Name = "macos"
		if pf.Title == "" || strings.EqualFold(pf.Title, "darwin") {
			// uname reports the kernel name, which is not the product name
			pf.Title = "macOS"
		}

		// sw_vers, which the darwin family reads, carries the same product name,
		// version and build. It is a command though, so it is unavailable on a
		// scan with no command capability (a mounted disk image, for example),
		// where the property list is the only source left. Read it whenever it
		// is readable and let it override.
		f, err := conn.FileSystem().Open("/System/Library/CoreServices/SystemVersion.plist")
		if err != nil {
			log.Debug().Err(err).Msg("platform> could not read the macOS system version property list")
			return true, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			log.Debug().Err(err).Msg("platform> macOS system version property list is empty")
			return true, nil
		}

		sv, err := ParseMacOSSystemVersion(string(c))
		if err != nil {
			log.Debug().Err(err).Msg("platform> could not parse the macOS system version property list")
			return true, nil
		}

		if len(sv["ProductName"]) > 0 {
			pf.Title = sv["ProductName"]
		}
		if len(sv["ProductVersion"]) > 0 {
			pf.Version = sv["ProductVersion"]
		}
		if len(sv["ProductBuildVersion"]) > 0 {
			pf.Build = sv["ProductBuildVersion"]
		}

		return true, nil
	},
}

var alpine = &PlatformResolver{
	Name:     "alpine",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// check if we are on edge
		osrd := NewOSReleaseDetector(conn)
		osr, err := osrd.osrelease()
		if err != nil {
			return false, nil
		}

		if osr["PRETTY_NAME"] == "Alpine Linux edge" {
			pf.Name = "alpine"
			pf.Version = "edge"
			pf.Build = osr["VERSION_ID"]
		}

		// if we are on alpine, the release was detected properly from parent check
		if pf.Name == "alpine" {
			return true, nil
		}

		f, err := conn.FileSystem().Open("/etc/alpine-release")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			return false, nil
		}

		pf.Name = "alpine"
		return true, nil
	},
}

var wolfi = &PlatformResolver{
	Name:     "wolfi",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "wolfi" {
			return true, nil
		}
		return false, nil
	},
}

// BellSoft Alpaquita is an Alpine-lineage distro (ID_LIKE=alpine) that ships
// its own ID=alpaquita in /etc/os-release and uses apk. It ships
// /etc/alpaquita-release rather than /etc/alpine-release, so alpine's fallback
// never claims it, and it is resolved before alpine regardless so that its
// exact-name match wins.
//
// VERSION_ID is the release line rather than a dotted version: "stream" on the
// rolling line, "23" and "25" on the LTS lines.
var alpaquita = &PlatformResolver{
	Name:     "alpaquita",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "alpaquita", nil
	},
}

// BellSoft Hardened Containers are built on Alpaquita and declare
// ID_LIKE=alpine, but they are a product of their own with
// ID=bellsoft-hardened-containers in /etc/os-release, their own release line
// and their own advisory feed, so they resolve as their own platform rather
// than as Alpaquita.
//
// The images carry no package manager and no release marker file: the apk
// database is left in place but the apk binary is removed. That makes
// /etc/os-release the only evidence detection has, and it is why the resolver
// matches on the name alone with no file probe to fall back on.
var bellsoftHardenedContainers = &PlatformResolver{
	Name:     "bellsoft-hardened-containers",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "bellsoft-hardened-containers", nil
	},
}

// Chainguard OS is the distribution behind Chainguard's production container
// images. It is not Wolfi: the free-tier images report ID=wolfi and resolve as
// wolfi, while the production images set ID=chainguard, declare no ID_LIKE and
// carry their own release line and advisory feed.
//
// VERSION_ID is a date stamp rather than a dotted version ("20230214"), which is
// how a rolling distribution spells a release.
//
// The images ship an apk database but no apk binary, so /etc/os-release is the
// only evidence detection has, and there is no /etc/alpine-release for alpine's
// fallback to find either. The package inventory still reads: the database apk
// wrote is left in place.
var chainguard = &PlatformResolver{
	Name:     "chainguard",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "chainguard", nil
	},
}

// MinimOS is the distribution behind the Minimus hardened container images. It
// sets ID=minimos with no ID_LIKE, and VERSION_ID is a date stamp
// ("20241031") rather than a dotted version.
//
// The images ship an apk database but no apk binary, the same shape as
// Chainguard OS and BellSoft Hardened Containers, so os-release is the only
// evidence detection has and the package inventory reads from the database apk
// left behind.
//
// Minimus announced it is ceasing operations on 2026-10-22 and handing its
// technology to Echo, and reg.mini.dev goes dark with it. Images pulled before
// then keep running, and keep needing to be scanned, which is why this stays.
var minimos = &PlatformResolver{
	Name:     "minimos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "minimos", nil
	},
}

// Echo builds hardened container images and is where Minimus technology landed
// when Minimus wound down, so its images are expected to carry the same
// Alpine-lineage shape.
//
// UNVERIFIED: the id here is Echo's published platform identifier. Every Echo
// registry host requires an account, so no image has been pulled to confirm the
// os-release contents, and there is deliberately no fixture rather than one
// written from values nobody checked. What is covered is that the name is
// registered and catalogued; the detector test arrives with the first image
// someone can pull.
var echo = &PlatformResolver{
	Name:     "echo",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "echo", nil
	},
}

// CleanStart OS is the distribution behind the CleanStart hardened container
// images. It sets ID=cleanstart with no ID_LIKE, and VERSION_ID is a date
// stamp ("20241216") that stays fixed while the images are rebuilt daily.
//
// The images are glibc-based and ship an apk database but no apk binary, the
// same shape as Chainguard OS and MinimOS, so os-release is the only evidence
// detection has and the package inventory reads from the database apk left
// behind.
var cleanstart = &PlatformResolver{
	Name:     "cleanstart",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "cleanstart", nil
	},
}

// Docker Hardened Images (DHI) are Docker's minimal container images, built on
// either Debian or Alpine from packages Docker rebuilds and signs itself
// (Debian versions carry a "+dhi" suffix, Alpine packages come from
// dhi.io/apk). Both bases are the same product and report as one platform,
// "dhi"; the family tells the bases apart, and so does the version (13 for
// Debian trixie, 3.24 for Alpine 3.24).
//
// Current images set ID=dhi with ID_LIKE=debian or ID_LIKE=alpine. The Alpine
// 3.23 images still set ID=alpine, and only NAME says what they are ("Docker
// Hardened Images (Alpine)"), so the name is checked as well as the ID.
// Neither base ships /etc/alpine-release, and the Debian images keep Debian's
// own /usr/lib/os-release behind theirs in /etc.
func isDockerHardenedImage(osr map[string]string) bool {
	return osr["ID"] == "dhi" || strings.HasPrefix(osr["NAME"], "Docker Hardened Images")
}

// dhiBase reports whether os-release names base as the distribution the image
// is built on, through ID or ID_LIKE.
func dhiBase(osr map[string]string, base string) bool {
	if osr["ID"] == base {
		return true
	}
	return slices.Contains(strings.Fields(osr["ID_LIKE"]), base)
}

// dhiDebian claims the Debian-based Docker Hardened Images. It sits first in
// the debian family, ahead of the debian resolver, so the images keep the
// debian family (and with it the dpkg package manager) under their own name.
var dhiDebian = &PlatformResolver{
	Name:     "dhi",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osr, err := NewOSReleaseDetector(conn).osrelease()
		if err != nil || !isDockerHardenedImage(osr) || !dhiBase(osr, "debian") {
			return false, nil
		}
		pf.Name = "dhi"
		return true, nil
	},
}

// dhiAlpine claims the Alpine-based Docker Hardened Images. It runs before the
// alpine resolver, which would otherwise take the 3.23 images that still say
// ID=alpine.
//
// It emits the same name as dhiDebian. The catalog has one entry per name, and
// this resolver comes later in the tree, so the catalog lists dhi under the
// linux family the two bases share, not under debian.
var dhiAlpine = &PlatformResolver{
	Name:     "dhi-alpine",
	IsFamily: false,
	Emits:    []string{"dhi"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osr, err := NewOSReleaseDetector(conn).osrelease()
		if err != nil || !isDockerHardenedImage(osr) || !dhiBase(osr, "alpine") {
			return false, nil
		}
		pf.Name = "dhi"
		return true, nil
	},
}

// WizOS is an Alpine-lineage distro (ID_LIKE=alpine) that ships its own
// ID=wizos in /etc/os-release and uses apk. It is resolved before alpine so
// its exact-name match wins over alpine's /etc/alpine-release fallback.
var wizos = &PlatformResolver{
	Name:     "wizos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "wizos" {
			return true, nil
		}
		return false, nil
	},
}

var arch = &PlatformResolver{
	Name:     "arch",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// Arch Linux ARM ships ID=archarm. It is the same distribution built for
		// ARM, so it reports as arch rather than as a platform of its own.
		if pf.Name == "archarm" {
			pf.Name = "arch"
			return true, nil
		}
		return pf.Name == "arch", nil
	},
}

var manjaro = &PlatformResolver{
	Name:     "manjaro",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// Manjaro ARM ships ID=manjaro-arm. It is the same distribution built for
		// ARM, so it reports as manjaro rather than as a platform of its own.
		if pf.Name == "manjaro-arm" {
			pf.Name = "manjaro"
			return true, nil
		}
		return pf.Name == "manjaro", nil
	},
}

// Azure Linux, and CBL-Mariner before it. Microsoft renamed the distribution
// from CBL-Mariner to Azure Linux with the 3.0 release, so 2.x systems still
// ship ID=mariner in /etc/os-release while 3.0 and later ship ID=azurelinux.
// Both IDs resolve here and keep their own platform name: mariner stays
// mariner so existing filters on it keep working. Emits registers both names
// in the platform tree, which is what the platform catalog is derived from.
var azurelinux = &PlatformResolver{
	Name:     "azurelinux",
	IsFamily: false,
	Emits:    []string{"azurelinux", "mariner"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "azurelinux" || pf.Name == "mariner" {
			osrd := NewOSReleaseDetector(conn)
			osr, err := osrd.osrelease()
			if err == nil {
				pf.Title = osr["NAME"]
				pf.Build = osr["VERSION"]
			}
			return true, nil
		}
		return false, nil
	},
}

// Container-Optimized OS ships only /etc/os-release, with ID=cos. It has no
// package manager, so this is detection only.
var cos = &PlatformResolver{
	Name:     "cos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "cos", nil
	},
}

// OpenCloudOS is the Tencent-backed CentOS successor. It is rpm based, but it
// ships /etc/system-release ("OpenCloudOS release 9.0") and no
// /etc/redhat-release, so the redhat family declines it before any of that
// family's children get a look. It resolves here instead, the way amazonlinux
// and azurelinux do, and packages.go names it alongside them so it still gets
// the rpm package manager.
var opencloudos = &PlatformResolver{
	Name:     "opencloudos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "opencloudos", nil
	},
}

// Talos is an API-managed Kubernetes host: it ships no shell, no /bin or
// /sbin, and no package database, so nothing here can be derived from a
// command. /etc/os-release is the whole of what detection can read.
//
// Talos writes VERSION_ID with its own "v" prefix ("v1.13.9"). The prefix is
// stripped so the field holds a bare version like every other platform reports:
// pf.Version is what version comparisons in policies run against, and a leading
// "v" makes Talos the one platform those comparisons have to special-case. The
// prefixed string is still visible in Title, which keeps PRETTY_NAME verbatim.
var talos = &PlatformResolver{
	Name:     "talos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name != "talos" {
			return false, nil
		}
		pf.Version = strings.TrimPrefix(pf.Version, "v")
		return true, nil
	},
}

var flatcar = &PlatformResolver{
	Name:     "flatcar",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "flatcar" {
			osrd := NewOSReleaseDetector(conn)
			osr, err := osrd.osrelease()
			if err == nil {
				pf.Title = osr["NAME"]
			}
			return true, nil
		}
		return false, nil
	},
}

var debian = &PlatformResolver{
	Name:     "debian",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)

		f, err := conn.FileSystem().Open("/etc/debian_version")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			return false, nil
		}

		debianVersion := strings.TrimSpace(string(c))
		osr, err := osrd.osrelease()
		if err != nil {
			// Debian 6 and older ship no os-release; /etc/debian_version is
			// the release. Only a numeric one is taken as Debian's own.
			if pf.Name != "" || !startsWithDigit(debianVersion) {
				return false, nil
			}
			pf.Name = "debian"
			pf.Title = "Debian GNU/Linux " + debianVersion
			pf.Version = debianVersion
		} else {
			if osr["ID"] != "debian" {
				return false, nil
			}

			// gardenlinux identifies itself as debian, but we want to set the proper name / version
			if osr["GARDENLINUX_VERSION"] != "" {
				pf.Name = "gardenlinux"
				pf.Version = osr["GARDENLINUX_VERSION"]
			} else {
				pf.Version = debianVersion
				// testing and sid carry "<codename>/sid" rather than a
				// number. The codename names the release being built.
				if !startsWithDigit(debianVersion) && osr["VERSION_CODENAME"] != "" {
					pf.Build = osr["VERSION_CODENAME"]
				}
			}
		}

		unamem, err := osrd.unamem()
		if err == nil {
			pf.Arch = unamem
		}

		return true, nil
	},
}

// startsWithDigit reports whether a release string is a numbered release
// ("12.15") rather than a codename ("forky/sid").
func startsWithDigit(v string) bool {
	return v != "" && v[0] >= '0' && v[0] <= '9'
}

// debianLike claims a Debian derivative no resolver above names, by the
// ID_LIKE its os-release declares (ID_LIKE=debian, or "ubuntu debian"). The
// name, version and title come from its own os-release, read by the linux
// family; this only keeps it in the debian family, whose package manager,
// services and policies apply to it.
var debianLike = &PlatformResolver{
	Name:     "debian-like",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "" {
			return false, nil
		}
		osr, err := NewOSReleaseDetector(conn).osrelease()
		if err != nil {
			return false, nil
		}
		for like := range strings.FieldsSeq(osr["ID_LIKE"]) {
			if like == "debian" || like == "ubuntu" {
				return true, nil
			}
		}
		return false, nil
	},
}

var gardenlinux = &PlatformResolver{
	Name:     "gardenlinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name != "gardenlinux" {
			return false, nil
		}
		osrd := NewOSReleaseDetector(conn)

		osr, err := osrd.osrelease()
		if err != nil {
			return false, nil
		}

		pf.Version = osr["GARDENLINUX_VERSION"]

		return true, nil
	},
}

var ubuntu = &PlatformResolver{
	Name:     "ubuntu",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name != "ubuntu" {
			return false, nil
		}

		afs := &afero.Afero{Fs: conn.FileSystem()}

		// Prefer non-root detection via ESM apt source files. ubuntu-pro-client
		// writes one-line .list files up to 22.04 and deb822 .sources files
		// from 24.04 on.
		esmFiles := []string{
			"/etc/apt/sources.list.d/ubuntu-esm-infra.list",
			"/etc/apt/sources.list.d/ubuntu-esm-apps.list",
			"/etc/apt/sources.list.d/ubuntu-esm-infra.sources",
			"/etc/apt/sources.list.d/ubuntu-esm-apps.sources",
			"/etc/apt/sources.list.d/ubuntu-pro-client.list",
		}
		for _, p := range esmFiles {
			if ok, err := afs.Exists(p); err == nil && ok {
				pf.Metadata["ubuntu/pro"] = "enabled"
				return true, nil
			}
		}

		pf.Metadata["ubuntu/pro"] = "disabled"
		return true, nil
	},
}

var zorin = &PlatformResolver{
	Name:     "zorin",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "zorin" {
			return true, nil
		}
		return false, nil
	},
}

var cumulus = &PlatformResolver{
	Name:     "cumulus-linux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name != "cumulus-linux" {
			return false, nil
		}

		osrd := NewOSReleaseDetector(conn)

		image, err := osrd.imagerelease()
		if err != nil {
			return false, nil
		}

		// Notice from the docs:
		// The /etc/image-release file updates only when you run a Cumulus Linux image install.
		// Therefore, if you run a Cumulus Linux image install of Cumulus Linux 5.13, followed by a package upgrade to 5.15, the /etc/image-release file continues to display Cumulus Linux 5.13, which is the originally installed base image.
		pf.Build = image["IMAGE_BUILD_SERIAL_ID"]

		return true, nil
	},
}

var parrot = &PlatformResolver{
	Name:     "parrot",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "parrot" {
			return true, nil
		}
		return false, nil
	},
}

var raspbian = &PlatformResolver{
	Name:     "raspbian",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "raspbian" {
			return true, nil
		}
		return false, nil
	},
}

var kali = &PlatformResolver{
	Name:     "kali",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "kali" {
			return true, nil
		}
		return false, nil
	},
}

var linuxmint = &PlatformResolver{
	Name:     "linuxmint",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "linuxmint" {
			return true, nil
		}
		return false, nil
	},
}

var popos = &PlatformResolver{
	Name:     "pop",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "pop" {
			return true, nil
		}
		return false, nil
	},
}

var endeavouros = &PlatformResolver{
	Name:     "endeavouros",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "endeavouros" {
			return true, nil
		}
		return false, nil
	},
}

var elementary = &PlatformResolver{
	Name:     "elementary",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "elementary" {
			return true, nil
		}
		return false, nil
	},
}

var steamos = &PlatformResolver{
	Name:     "steamos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "steamos" {
			return true, nil
		}
		return false, nil
	},
}

var cachyos = &PlatformResolver{
	Name:     "cachyos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "cachyos" {
			return true, nil
		}
		return false, nil
	},
}

var nobara = &PlatformResolver{
	Name:     "nobara",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "nobara" {
			return true, nil
		}
		return false, nil
	},
}

// hasRedhatLineage reports whether os-release declares a Red Hat lineage
// through ID_LIKE.
func hasRedhatLineage(osr map[string]string) bool {
	for like := range strings.FieldsSeq(osr["ID_LIKE"]) {
		switch like {
		case "rhel", "fedora", "centos":
			return true
		}
	}
	return false
}

// Hummingbird OS is the distribution behind Red Hat's Project Hummingbird
// hardened container images (quay.io/hummingbird). os-release sets
// ID=hummingbird, ID_LIKE="fedora rhel" and a date stamp as VERSION_ID
// ("20251124"). /etc/redhat-release links to /etc/hummingbird-release, which
// reads "Hummingbird OS release" with no number, so the family takes the
// system by its ID_LIKE. The packages are in an rpm database at
// /usr/lib/sysimage/rpm.
var hummingbird = &PlatformResolver{
	Name:     "hummingbird",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "hummingbird", nil
	},
}

var qubes = &PlatformResolver{
	Name:     "qubes",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "qubes" {
			return true, nil
		}
		return false, nil
	},
}

var netscoutHardenedOS = &PlatformResolver{
	Name:     "netscout-hardened-os",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "NetScout Hardened OS" {
			pf.Name = "netscout-hardened-os"
			return true, nil
		}
		return false, nil
	},
}

var tails = &PlatformResolver{
	Name:     "tails",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "tails" {
			return true, nil
		}
		return false, nil
	},
}

var kdeneon = &PlatformResolver{
	Name:     "neon",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "neon" {
			return true, nil
		}
		return false, nil
	},
}

// deepin ships dpkg/apt and /etc/debian_version, but its os-release carries
// ID=deepin and no ID_LIKE, so the debian resolver, which requires ID=debian,
// never claims it. It resolves inside the debian family for the package
// manager and the debian-specific resources to be selected.
var deepin = &PlatformResolver{
	Name:     "deepin",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "deepin", nil
	},
}

// openKylin ships dpkg/apt but no /etc/debian_version at all, so it cannot be
// reached through the debian resolver, which opens that file first. The
// debian family itself claims every linux host, so matching on the name here
// is what puts it in the family and selects dpkg.
var openkylin = &PlatformResolver{
	Name:     "openkylin",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "openkylin", nil
	},
}

// elxr is a Debian derivative (os-release carries ID=elxr, ID_LIKE=debian).
// It ships dpkg/apt, so it has to resolve inside the debian family for the
// package manager and the debian-specific resources to be selected.
var elxr = &PlatformResolver{
	Name:     "elxr",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "elxr" {
			return true, nil
		}
		return false, nil
	},
}

// rhcos is Red Hat Enterprise Linux CoreOS, the immutable rpm-ostree based RHEL
// variant that OpenShift runs its nodes on. /etc/redhat-release reads like
// stock RHEL ("Red Hat Enterprise Linux release 9.6 (Plow)"), so os-release is
// the only thing that tells the two apart. Up to OpenShift 4.18 it carries
// ID="rhcos". From 4.19 on RHCOS is layered on RHEL image mode and keeps
// ID="rhel" and the RHEL VERSION_ID, leaving VARIANT_ID=coreos as the marker.
// Fedora CoreOS shares that VARIANT_ID, so it only counts next to ID="rhel".
// It has to be resolved before rhel: the RHCOS PRETTY_NAME starts with
// "Red Hat", which is enough for the rhel resolver to claim the host and
// report it as plain redhat.
var rhcos = &PlatformResolver{
	Name:     "rhcos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name != "rhcos" && pf.Name != "rhel" {
			return false, nil
		}

		osrd := NewOSReleaseDetector(conn)
		osr, err := osrd.osrelease()
		if err != nil {
			log.Debug().Err(err).Msg("platform> cannot parse os-release on this rhcos system")
			return pf.Name == "rhcos", nil
		}

		if pf.Name == "rhel" {
			if osr["VARIANT_ID"] != "coreos" {
				return false, nil
			}
			pf.Name = "rhcos"
		}

		if len(osr["NAME"]) > 0 {
			// PRETTY_NAME carries the build string too, e.g.
			// "Red Hat Enterprise Linux CoreOS 9.6.20250523-0"
			pf.Title = osr["NAME"]
		}

		// VERSION_ID is the RHCOS image build, not the RHEL release the packages
		// are cut from. RHEL_VERSION is what package versions and advisories line
		// up with, so it wins where the image ships it. Without it we keep what
		// the family already read out of /etc/redhat-release, which is the same
		// RHEL release.
		if len(osr["RHEL_VERSION"]) > 0 {
			pf.Version = osr["RHEL_VERSION"]
		}

		// the image build is still worth keeping, RHCOS does not ship BUILD_ID
		if len(osr["OSTREE_VERSION"]) > 0 {
			pf.Build = osr["OSTREE_VERSION"]
		}

		// RHCOS follows the OpenShift lifecycle, and the RHEL release can't stand
		// in for it: RHEL 9.6 underlies OpenShift 4.19, 4.20 and 4.21
		if len(osr["OPENSHIFT_VERSION"]) > 0 {
			pf.Metadata["openshift/version"] = osr["OPENSHIFT_VERSION"]
			pf.Labels["openshift-version"] = osr["OPENSHIFT_VERSION"]
		}

		return true, nil
	},
}

// rhel PlatformResolver only detects redhat and no derivatives
var rhel = &PlatformResolver{
	Name:     "redhat",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// etc redhat release was parsed by the family already,
		// we reuse that information here
		// e.g. Red Hat Linux, Red Hat Enterprise Linux Server
		if strings.Contains(pf.Title, "Red Hat") || pf.Name == "redhat" {
			pf.Name = "redhat"
			return true, nil
		}

		// fallback to /etc/redhat-release file
		f, err := conn.FileSystem().Open("/etc/redhat-release")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			return false, nil
		}

		if strings.Contains(string(c), "Red Hat") {
			pf.Name = "redhat"
			return true, nil
		}

		return false, nil
	},
}

var eurolinux = &PlatformResolver{
	Name:     "eurolinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "eurolinux" {
			return true, nil
		}
		return false, nil
	},
}

// CloudLinux OS is a RHEL rebuild (os-release carries ID=cloudlinux,
// ID_LIKE="rhel fedora centos"). Without a resolver here no child of the redhat
// family claims it, the family gate is abandoned, and everything keyed on
// IsFamily("redhat") goes dead: packages, updates, yum and services among them.
var cloudlinux = &PlatformResolver{
	Name:     "cloudlinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "cloudlinux" {
			return true, nil
		}

		// fallback for images that ship no os-release, only /etc/redhat-release
		if strings.Contains(pf.Title, "CloudLinux") {
			pf.Name = "cloudlinux"
			return true, nil
		}

		return false, nil
	},
}

// centosStreamTitle is how CentOS Stream spells itself out, in the PRETTY_NAME
// of os-release and in its release file both.
const centosStreamTitle = "CentOS Stream"

// centosName is the platform name for a system that resolved as CentOS.
//
// Stream kept ID=centos, so the id cannot tell it apart from CentOS Linux, and
// the title is what says which one this is. By the time this runs the redhat
// family resolver has filled the title in, either from the PRETTY_NAME of
// os-release or, on a system that ships no os-release at all, by parsing it out
// of /etc/redhat-release ("CentOS Stream release 9"), so the title carries the
// answer on every Stream release.
//
// The two are worth telling apart because Stream is upstream of RHEL rather
// than a rebuild of it: a fix reaches Stream before the RHEL minor it feeds, so
// matching a Stream host against CentOS advisories reports packages as
// vulnerable that Stream shipped the fix for weeks earlier.
func centosName(pf *inventory.Platform) string {
	if strings.Contains(pf.Title, centosStreamTitle) {
		return "centos-stream"
	}
	return "centos"
}

// The centos platform resolver finds CentOS and CentOS-like platforms like alma and rocky
var centos = &PlatformResolver{
	Name:     "centos",
	IsFamily: false,
	Emits:    []string{"centos", "centos-stream", "rockylinux", "almalinux"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// works for centos 5+
		if strings.Contains(pf.Title, "CentOS") || pf.Name == "centos" {
			pf.Name = centosName(pf)
			return true, nil
		}

		// adapt the name for rocky to align it with amazonlinux, almalinux etc.
		if pf.Name == "rocky" {
			pf.Name = "rockylinux"
		}

		// newer alma linux do not have /etc/centos-release, check for alma linux
		afs := &afero.Afero{Fs: conn.FileSystem()}
		if pf.Name == "almalinux" {
			if ok, err := afs.Exists("/etc/almalinux-release"); err == nil && ok {
				return true, nil
			}
		}

		// newer rockylinux do not have /etc/centos-release
		if pf.Name == "rockylinux" {
			if ok, err := afs.Exists("/etc/rocky-release"); err == nil && ok {
				return true, nil
			}
		}

		// NOTE: CentOS 5 does not have /etc/centos-release
		// fallback to /etc/centos-release file
		if ok, err := afs.Exists("/etc/centos-release"); err != nil || !ok {
			return false, nil
		}

		if len(pf.Name) == 0 {
			pf.Name = centosName(pf)
		}

		return true, nil
	},
}

// Anolis OS is the Alibaba-backed CentOS successor. It ships
// /etc/redhat-release ("Anolis OS release 8.8") and an rpm database, so it
// resolves inside the redhat family and picks up the rpm package manager.
// It declares ID_LIKE="rhel fedora centos", so it is resolved before centos,
// whose last resort is the mere existence of /etc/centos-release.
var anolis = &PlatformResolver{
	Name:     "anolis",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "anolis", nil
	},
}

// Alibaba Cloud Linux (os-release ID=alinux, ID_LIKE="rhel fedora centos
// anolis") is the distribution Alibaba Cloud ships on ECS. It links
// /etc/redhat-release, /etc/centos-release and /etc/anolis-release to
// /etc/alinux-release, so it resolves inside the redhat family. Without a
// resolver of its own the centos resolver claimed it through
// /etc/centos-release and emitted "alinux", a name the tree does not know. It
// is resolved before centos for that reason.
//
// Its releases are numbered 2 and 3, not after the RHEL release they track
// (3 is built on Anolis OS 8), so anything that reads a redhat version number
// as a RHEL major has to treat it separately.
// Sangoma Linux is the CentOS 7 rebuild under the FreePBX 15 and 16
// distribution. os-release sets ID=sangoma and ID_LIKE="centos rhel fedora";
// /etc/redhat-release links to /etc/sangoma-release ("Sangoma Linux release
// 7.8.2003 (Core)"), which the family reads the version from. It runs before
// centos, which a rebuild can otherwise fall to.
var sangoma = &PlatformResolver{
	Name:     "sangoma",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "sangoma", nil
	},
}

var alinux = &PlatformResolver{
	Name:     "alinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "alinux" {
			return true, nil
		}

		// fallback for systems that ship no os-release, only
		// /etc/redhat-release ("Alibaba Cloud Linux release 3 (OpenAnolis Edition)")
		if strings.HasPrefix(pf.Title, "Alibaba Cloud Linux") {
			pf.Name = "alinux"
			return true, nil
		}

		return false, nil
	},
}

var fedora = &PlatformResolver{
	Name:     "fedora",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if strings.Contains(pf.Title, "Fedora") || pf.Name == "fedora" {
			pf.Name = "fedora"
			return true, nil
		}

		// fallback to /etc/fedora-release file
		f, err := conn.FileSystem().Open("/etc/fedora-release")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			return false, nil
		}

		if len(pf.Name) == 0 {
			pf.Name = "fedora"
		}

		return true, nil
	},
}

var oracle = &PlatformResolver{
	Name:     "oracle",
	IsFamily: false,
	Emits:    []string{"oraclelinux"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// works for oracle 7+
		if pf.Name == "ol" {
			pf.Name = "oraclelinux"
			if hasOracleELSEnabled(conn) {
				pf.Metadata["oracle/support-type"] = "els"
			}
			return true, nil
		}

		// check if we have /etc/oracle-release file
		f, err := conn.FileSystem().Open("/etc/oracle-release")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			return false, nil
		}

		if len(pf.Name) == 0 {
			pf.Name = "oraclelinux"
		}

		if hasOracleELSEnabled(conn) {
			pf.Metadata["oracle/support-type"] = "els"
		}
		return true, nil
	},
}

var scientific = &PlatformResolver{
	Name:     "scientific",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// works for oracle 7+
		if pf.Name == "scientific" {
			return true, nil
		}

		// we only get here if this is a rhel distribution
		if strings.Contains(pf.Title, "Scientific Linux") {
			pf.Name = "scientific"
			return true, nil
		}

		return false, nil
	},
}

var amazonlinux = &PlatformResolver{
	Name:     "amazonlinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "amzn" {
			pf.Name = "amazonlinux"
			return true, nil
		}
		return false, nil
	},
}

// Bottlerocket carries /etc/bottlerocket-release on older versions, but newer
// ones dropped it, and on a raw root-partition scan (an EBS volume snapshot)
// /etc is an overlay whose upper layer lives on the data partition, so neither
// that file nor /etc/os-release is present. The canonical /usr/lib/os-release
// always is, and the linux family detection already reads it, so the release
// file is only an enrichment source here and the claim falls back to the name
// os-release yielded. Gating the claim on opening the file left those systems
// to the generic linux fallback, and a container or container image claimed by
// that fallback is reported as "scratch".
var bottlerocket = &PlatformResolver{
	Name:     "bottlerocket",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		enrichFromBottlerocketRelease(pf, conn)
		return pf.Name == "bottlerocket", nil
	},
}

// enrichFromBottlerocketRelease overlays /etc/bottlerocket-release onto pf when
// that file is present. Every field it sets is best-effort: a missing or
// unreadable file leaves pf as the os-release detection left it.
func enrichFromBottlerocketRelease(pf *inventory.Platform, conn shared.Connection) {
	f, err := conn.FileSystem().Open("/etc/bottlerocket-release")
	if err != nil {
		return
	}
	defer f.Close()

	c, err := io.ReadAll(f)
	if err != nil || len(c) == 0 {
		log.Debug().Err(err).Msg("platform> cannot read /etc/bottlerocket-release")
		return
	}

	osr, err := ParseOsRelease(strings.TrimSpace(string(c)))
	if err != nil {
		log.Debug().Err(err).Msg("platform> cannot parse /etc/bottlerocket-release")
		return
	}

	if len(osr["ID"]) > 0 {
		pf.Name = osr["ID"]
	}
	if len(osr["PRETTY_NAME"]) > 0 {
		pf.Title = osr["PRETTY_NAME"]
	}
	if len(osr["VERSION_ID"]) > 0 {
		pf.Version = osr["VERSION_ID"]
	}
	if len(osr["BUILD_ID"]) > 0 {
		pf.Build = osr["BUILD_ID"]
	}
}

// BottlerocketHostContainerPlatform returns the distribution a Bottlerocket
// host container is built from, or nil when conn is not such a container.
//
// Bottlerocket has no package manager on the host. Users reach it through host
// containers (control, admin), whose image is an ordinary distribution such as
// Amazon Linux 2023. Bottlerocket's host-ctr bind-mounts the host's os-release
// at /etc/bottlerocket-release in every host container, so a scan from inside
// one detects the platform as the host (bottlerocket), while the packages it
// can read are the container's own. The caller uses the platform returned here
// to name those packages.
// https://github.com/bottlerocket-os/bottlerocket-core-kit/blob/develop/sources/host-ctr/cmd/host-ctr/main.go
//
// It returns nil on the host itself (its os-release says bottlerocket), when
// /etc/bottlerocket-release is missing, and when the container's os-release ID
// maps to no known platform; callers then keep the platform they have.
func BottlerocketHostContainerPlatform(conn shared.Connection) *inventory.Platform {
	f, err := conn.FileSystem().Open("/etc/bottlerocket-release")
	if err != nil {
		return nil
	}
	f.Close()

	osr, err := NewOSReleaseDetector(conn).osrelease()
	if err != nil || osr["ID"] == "" || osr["ID"] == "bottlerocket" {
		return nil
	}

	// Resolve the container's os-release the way a real host of that
	// distribution is resolved, minus the bottlerocket overlay.
	children := make([]*PlatformResolver, 0, len(linuxFamily.Children))
	for _, c := range linuxFamily.Children {
		if c != bottlerocket {
			children = append(children, c)
		}
	}
	linux := &PlatformResolver{
		Name:     linuxFamily.Name,
		IsFamily: true,
		Detect:   linuxFamily.Detect,
		Children: children,
	}
	pf, leaf, resolved := linux.resolvePlatform(&inventory.Platform{}, conn)
	// the generic fallback names no distribution we could attribute packages to
	if !resolved || leaf == defaultLinux || pf.Name == "" || pf.Name == "bottlerocket" {
		return nil
	}
	return pf
}

var windriver = &PlatformResolver{
	Name:     "wrlinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "wrlinux" {
			return true, nil
		}
		return false, nil
	},
}

var opensuse = &PlatformResolver{
	Name:     "opensuse",
	IsFamily: false,
	Emits:    []string{"opensuse", "opensuse-leap", "opensuse-tumbleweed"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "opensuse" || pf.Name == "opensuse-leap" || pf.Name == "opensuse-tumbleweed" {
			return true, nil
		}

		return false, nil
	},
}

var sles = &PlatformResolver{
	Name:     "sles",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "sles" {
			// SLES can have various modules/repos activated, identify them via filesystem
			modules := getActivatedSlesModules(conn)
			pf.Metadata["suse/modules"] = strings.Join(modules, ",")

			baseproduct := getSlesBaseProduct(conn)
			if len(baseproduct) > 0 {
				pf.Metadata["suse/baseproduct"] = baseproduct
			}
			return true, nil
		}
		return false, nil
	},
}

// suseMicroOs claims the transactional SUSE systems: SUSE Linux Enterprise
// Micro 5 and SUSE Linux Micro 6, both reported as suse-microos, openSUSE
// MicroOS, which sets ID=opensuse-microos, and openSUSE Leap Micro, the
// community build of SUSE Linux Micro, which sets ID=opensuse-leap-micro. The
// openSUSE variants are distributions of their own and keep their names, as
// openSUSE Leap does beside SLES. They share a read-only root,
// transactional-update and zypper, so every consumer in the provider treats
// them alike, and the services manager dispatches on both names.
//
// The os-release ID moved between releases. SUSE Linux Enterprise Micro 5.1
// and 5.2 set ID=suse-microos, 5.3 to 5.5 set ID=sle-micro, and SLE Micro for
// Rancher 5.2 to 5.5 sets ID=sle-micro-rancher. SUSE Linux Micro 6.0 and 6.1
// set ID=sl-micro. 6.2 sets ID=sles and VERSION_ID=16.0, the SLES 16 code base
// it is built from, and names itself only in SUSE_SUPPORT_PRODUCT and
// SUSE_SUPPORT_PRODUCT_VERSION. Left to the sles resolver it reported as SLES
// 16.0, so this runs before sles. Every release of the product is reported as
// suse-microos, so one platform name finds all of them; the version tells 5.x
// from 6.x. Harvester nodes run SUSE Linux Micro 6.2 and only replace
// PRETTY_NAME, so they resolve here too.
var suseMicroOs = &PlatformResolver{
	Name:     "suse-microos",
	IsFamily: false,
	Emits:    []string{"suse-microos", "opensuse-microos", "opensuse-leap-micro"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		switch pf.Name {
		case "suse-microos", "opensuse-microos", "opensuse-leap-micro":
		case "sl-micro", "sle-micro", "sle-micro-rancher":
			pf.Name = "suse-microos"
		case "sles":
			osr, err := NewOSReleaseDetector(conn).osrelease()
			if err != nil || !isSlMicro(osr) {
				return false, nil
			}
			renameSlMicro(pf, osr)
			if baseproduct := getSlesBaseProduct(conn); baseproduct != "" {
				pf.Metadata["suse/baseproduct"] = baseproduct
			}
		default:
			return false, nil
		}

		if pf.Name == "suse-microos" {
			if version := harvesterVersion(conn); version != "" {
				pf.Metadata[LabelHarvesterVersion] = version
			}
		}
		return true, nil
	},
}

var nixos = &PlatformResolver{
	Name:     "nixos",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// NixOS sets ID=nixos in /etc/os-release
		if pf.Name == "nixos" {
			return true, nil
		}

		// Nix container images (e.g., nixos/nix) may lack /etc/os-release entirely.
		// Detect them by the presence of /nix/store.
		nixStoreExists, err := afero.Exists(conn.FileSystem(), "/nix/store")
		if err != nil {
			return false, nil
		}
		if nixStoreExists {
			pf.Name = "nixos"
			pf.Title = "NixOS"
			if pf.Version == "" {
				pf.Version, pf.Build = nixpkgsChannelRelease(conn)
			}
			return true, nil
		}

		return false, nil
	},
}

// nixpkgsChannelPath is the nixpkgs source of root's default channel. The
// nixos/nix image links /nix/var/nix/profiles/per-user/root/channels to a
// channel-nixos store path whose nixpkgs entry links to the nixpkgs source.
const nixpkgsChannelPath = "/nix/var/nix/profiles/per-user/root/channels/nixpkgs"

// nixpkgsChannelRelease returns the nixpkgs release of an image's default
// channel, in the shape NixOS's own os-release gives VERSION_ID and BUILD_ID:
// lib/.version is the release ("26.11"), and .version-suffix the channel
// build (".2320.ff8c1669a92f"). An image without the channel, such as one
// built with dockerTools, has no release to read and keeps an empty version.
func nixpkgsChannelRelease(conn shared.Connection) (version, build string) {
	fs := conn.FileSystem()
	raw, err := afero.ReadFile(fs, nixpkgsChannelPath+"/lib/.version")
	if err != nil {
		return "", ""
	}
	version = strings.TrimSpace(string(raw))
	if version == "" {
		return "", ""
	}
	if suffix, err := afero.ReadFile(fs, nixpkgsChannelPath+"/.version-suffix"); err == nil {
		if s := strings.TrimSpace(string(suffix)); s != "" {
			build = version + s
		}
	}
	return version, build
}

var gentoo = &PlatformResolver{
	Name:     "gentoo",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "gentoo" {
			return true, nil
		}
		return false, nil
	},
}

var busybox = &PlatformResolver{
	Name:     "busybox",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		busyboxExists, err := afero.Exists(conn.FileSystem(), "/bin/busybox")
		if !busyboxExists || err != nil {
			return false, nil
		}

		// we need to read this file because all others show up as zero size
		// This file seems to be the "original"
		// all others are hardlinks
		f, err := conn.FileSystem().Open("/bin/[")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		content, err := io.ReadAll(f)
		if err != nil {
			return false, err
		}

		// strings are \0 terminated
		rodataByteStrings := bytes.Split(content, []byte("\x00"))
		if rodataByteStrings == nil {
			return false, nil
		}

		// busybox prints its version as "BusyBox v1.34.1 (...)"; the v is part of
		// its banner, not the version, and every other platform reports a bare one.
		releaseRegex := regexp.MustCompile(`^(.+)\sv([\d\.]+)\s*\((.*)\).*$`)
		for _, rodataByteString := range rodataByteStrings {
			rodataString := string(rodataByteString)
			m := releaseRegex.FindStringSubmatch(rodataString)
			if len(m) >= 2 {
				title := m[1]
				release := m[2]

				if strings.ToLower(title) == "busybox" {
					pf.Name = "busybox"
					pf.Title = title
					pf.Version = release
					return true, nil
				}
			}
		}

		return false, nil
	},
}

var photon = &PlatformResolver{
	Name:     "photon",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "photon" {
			return true, nil
		}
		return false, nil
	},
}

// ALT Linux (BaseALT) sets ID=altlinux in os-release. It also ships
// /etc/redhat-release, /etc/fedora-release and /etc/system-release for
// compatibility, each carrying only "ALT Container" with no distro name and no
// version, so nothing in the redhat family can identify it from those. Without
// a resolver of its own the generic linux fallback claimed it, and a container
// image claimed by that fallback is reported as "scratch".
var altlinux = &PlatformResolver{
	Name:     "altlinux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "altlinux", nil
	},
}

// Void Linux ships only /etc/os-release, carrying ID=void and no version of any
// kind because it is a rolling release. Without a resolver of its own the
// generic linux fallback claimed it, and a container image claimed by that
// fallback is reported as "scratch" — discarding the identity the image states
// outright. Note the os provider has no xbps support, so packages are not
// available on this platform; detection only.
// Clear Linux OS ships only /etc/os-release, as a symlink to the copy in
// /usr/lib, carrying ID=clear-linux-os. Without a resolver of its own the
// generic linux fallback claimed it, and a container image claimed by that
// fallback is reported as "scratch". Detection only: the os provider has no
// swupd support, so packages are not available on this platform.
var clearlinux = &PlatformResolver{
	Name:     "clear-linux-os",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "clear-linux-os", nil
	},
}

var voidlinux = &PlatformResolver{
	Name:     "void",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return pf.Name == "void", nil
	},
}

var mageia = &PlatformResolver{
	Name:     "mageia",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "mageia" {
			return true, nil
		}
		return false, nil
	},
}

var mxlinux = &PlatformResolver{
	Name:     "mxlinux",
	IsFamily: false,
	Emits:    []string{"mx"},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)
		lsb, err := osrd.lsbconfig()
		// we're not on mx if we can't read lsb
		if err != nil {
			return false, nil
		}

		if len(lsb["DISTRIB_ID"]) > 0 && strings.ToLower(lsb["DISTRIB_ID"]) == "mx" {
			pf.Name = "mx"
			pf.Version = lsb["DISTRIB_RELEASE"]
			pf.Title = lsb["DISTRIB_DESCRIPTION"]
			return true, nil
		}

		return false, nil
	},
}

var lede = &PlatformResolver{
	Name:     "lede",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "lede" {
			return true, nil
		}
		return false, nil
	},
}

var openwrt = &PlatformResolver{
	Name:     "openwrt",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// modern releases of openwrt include /etc/os-release but legacy versions do not
		f, err := conn.FileSystem().Open("/etc/openwrt_release")
		if err != nil {
			return false, err
		}
		defer f.Close()

		content, err := io.ReadAll(f)
		if err != nil {
			return false, err
		}

		lsb, err := ParseLsbRelease(string(content))
		if err == nil {
			if len(lsb["DISTRIB_ID"]) > 0 {
				pf.Name = strings.ToLower(lsb["DISTRIB_ID"])
				pf.Title = lsb["DISTRIB_ID"]
			}
			if len(lsb["DISTRIB_RELEASE"]) > 0 {
				pf.Version = lsb["DISTRIB_RELEASE"]
			}

			return true, nil
		}

		return false, nil
	},
}

var (
	plcnextVersion      = regexp.MustCompile(`(?m)^Arpversion:\s+(.*)$`)
	plcnextBuildVersion = regexp.MustCompile(`(?m)^GIT Commit Hash:\s+(.*)$`)
)

var plcnext = &PlatformResolver{
	Name:     "plcnext",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// No clue why they are not using either lsb-release or os-release
		f, err := conn.FileSystem().Open("/etc/plcnext/arpversion")
		if err != nil {
			return false, err
		}
		defer f.Close()

		content, err := io.ReadAll(f)
		if err != nil {
			return false, err
		}

		m := plcnextVersion.FindStringSubmatch(string(content))
		if len(m) >= 2 {
			pf.Name = "plcnext"
			pf.Title = "PLCnext"
			pf.Version = m[1]

			bm := plcnextBuildVersion.FindStringSubmatch(string(content))
			if len(bm) >= 2 {
				pf.Build = bm[1]
			}

			return true, err
		}

		return false, nil
	},
}

var openeuler = &PlatformResolver{
	Name:     "openeuler",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "openEuler" {
			pf.Name = "openeuler"
			return true, nil
		}
		return false, nil
	},
}

var hce = &PlatformResolver{
	Name:     "hce",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "hce" {
			return true, nil
		}
		return false, nil
	},
}

var euleros = &PlatformResolver{
	Name:     "euleros",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// EulerOS includes /etc/os-release file, but version information in this file is not reliable
		// So, we need to check whether /etc/euleros-release file exists
		f, err := conn.FileSystem().Open("/etc/euleros-release")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		content, err := io.ReadAll(f)
		if err != nil {
			return false, err
		}
		prettyName := strings.Trim(string(content), "\n")
		if len(prettyName) > 0 {
			// align with title from /etc/os-release
			// EulerOS release 2.0 (SP9x86_64) => EulerOS 2.0 (SP9x86_64)
			prettyName = strings.Replace(prettyName, " release", "", 1)
			pf.Title = prettyName
		}

		if pf.Name == "euleros" {
			return true, nil
		}
		return false, nil
	},
}

// CirrOS is a minimal Buildroot-based cloud test image; it self-identifies via
// /etc/os-release (ID=cirros), populated by the generic linux family detection.
var cirros = &PlatformResolver{
	Name:     "cirros",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if pf.Name == "cirros" {
			return true, nil
		}
		return false, nil
	},
}

// fallback linux detection, since we do not know the system, the family detection may not be correct
var defaultLinux = &PlatformResolver{
	Name:     "generic-linux",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// if we reach here, we know that we detected linux already
		log.Debug().Msg("platform> we do not know the linux system, but we do our best in guessing")
		// the system carries no name we could derive from lsb or os-release, so
		// fall back to this resolver's own name. Without it the platform stays
		// unnamed and gets reported as "unknown" (see addTechnologyUrl).
		if pf.Name == "" {
			pf.Name = r.Name
		}
		return true, nil
	},
}

var netbsd = &PlatformResolver{
	Name:     "netbsd",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if !strings.Contains(strings.ToLower(pf.Name), "netbsd") {
			return false, nil
		}

		osrd := NewOSReleaseDetector(conn)
		release, err := osrd.unamer()
		if err == nil {
			pf.Version = release
		}

		return true, nil
	},
}

var freebsd = &PlatformResolver{
	Name:     "freebsd",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if !strings.Contains(strings.ToLower(pf.Name), "freebsd") {
			return false, nil
		}

		osrd := NewOSReleaseDetector(conn)
		release, err := osrd.unamer()
		if err == nil {
			pf.Version = release
		}

		return true, nil
	},
}

var openbsd = &PlatformResolver{
	Name:     "openbsd",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if !strings.Contains(strings.ToLower(pf.Name), "openbsd") {
			return false, nil
		}

		osrd := NewOSReleaseDetector(conn)
		release, err := osrd.unamer()
		if err == nil {
			pf.Version = release
		}

		return true, nil
	},
}

var dragonflybsd = &PlatformResolver{
	Name:     "dragonflybsd",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if !strings.Contains(strings.ToLower(pf.Name), "dragonfly") {
			return false, nil
		}

		pf.Name = "dragonflybsd"
		osrd := NewOSReleaseDetector(conn)
		release, err := osrd.unamer()
		if err == nil {
			pf.Version = release
		}

		return true, nil
	},
}

var windows = &PlatformResolver{
	Name:     "windows",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if conn.Capabilities().Has(shared.Capability_RunCommand) {
			return runtimeWindowsDetector(pf, conn)
		}

		if conn.Capabilities().Has(shared.Capability_FileSearch) {
			return staticWindowsDetector(pf, conn)
		}
		return false, nil
	},
}

var (
	// characters that are dropped outright, so "FRITZ!OS" slugs to "fritzos"
	// instead of gaining a separator where the punctuation used to be
	platformNameDropRe = regexp.MustCompile(`[^a-z0-9\s._-]+`)
	// runs of whitespace and underscores that become a single "-"
	platformNameSepRe = regexp.MustCompile(`[\s_]+`)
)

// slugifyPlatformName derives a platform name from a human-readable os-release
// value (NAME or PRETTY_NAME) for systems that ship no ID field. It mirrors how
// vendors write ID themselves: "FRITZ!OS" -> "fritzos", "Generic Vendor Linux"
// -> "generic-vendor-linux".
func slugifyPlatformName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = platformNameDropRe.ReplaceAllString(s, "")
	s = platformNameSepRe.ReplaceAllString(s, "-")
	return strings.Trim(s, "-.")
}

// Families
var darwinFamily = &PlatformResolver{
	Name:     inventory.FAMILY_DARWIN,
	IsFamily: true,
	Children: []*PlatformResolver{macOS},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		if !strings.Contains(strings.ToLower(pf.Name), "darwin") {
			return false, nil
		}
		// from here we know it is a darwin system

		// read information from /usr/bin/sw_vers
		osrd := NewOSReleaseDetector(conn)
		dsv, err := osrd.darwin_swversion()
		if err != nil {
			// we know it is darwin, the macos resolver reports what it can
			log.Debug().Err(err).Msg("platform> could not read sw_vers")
			return true, nil
		}

		if len(dsv["ProductName"]) > 0 {
			pf.Title = dsv["ProductName"]
		}
		if len(dsv["ProductVersion"]) > 0 {
			pf.Version = dsv["ProductVersion"]
		}
		if len(dsv["BuildVersion"]) > 0 {
			pf.Build = dsv["BuildVersion"]
		}

		return true, nil
	},
}

var bsdFamily = &PlatformResolver{
	Name:     inventory.FAMILY_BSD,
	IsFamily: true,
	Children: []*PlatformResolver{darwinFamily, netbsd, freebsd, openbsd, dragonflybsd},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)
		unames, err := osrd.unames()
		if err != nil {
			return false, err
		}

		unamem, err := osrd.unamem()
		if err == nil {
			pf.Arch = unamem
		}

		if len(unames) > 0 {
			pf.Name = strings.ToLower(unames)
			pf.Title = unames
			return true, nil
		}
		return false, nil
	},
}

var redhatFamily = &PlatformResolver{
	Name:     "redhat",
	IsFamily: true,
	// NOTE: oracle pretends to be redhat with /etc/redhat-release and Red Hat Linux, therefore we
	// want to check that platform before redhat. rhcos has the same problem: its
	// /etc/redhat-release is stock RHEL and its PRETTY_NAME starts with "Red Hat",
	// so it also has to be resolved before redhat.
	// NOTE: cloudlinux, anolis and alinux run before centos, whose last resort is the
	// mere existence of /etc/centos-release, which a rebuild may ship for compatibility
	// NOTE: netscoutHardenedOS runs before fedora, which claims any system that ships
	// /etc/fedora-release, as this Fedora-based appliance OS does
	Children: []*PlatformResolver{oracle, rhcos, rhel, cloudlinux, anolis, alinux, sangoma, centos, netscoutHardenedOS, fedora, scientific, eurolinux, nobara, qubes, hummingbird},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		f, err := conn.FileSystem().Open("/etc/redhat-release")
		if err != nil {
			log.Debug().Err(err)
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil || len(c) == 0 {
			log.Debug().Err(err)
			return false, nil
		}

		content := strings.TrimSpace(string(c))
		title, release, err := ParseRhelVersion(content)
		if err == nil {
			log.Debug().Str("title", title).Str("release", release).Msg("detected rhelish platform")

			// only set title if not already properly detected by lsb or os-release
			if len(pf.Title) == 0 {
				pf.Title = title
			}

			// always override the version from the release file, since it is
			// more accurate
			if len(release) > 0 {
				pf.Version = release
			}

			// RHEL can have various modules activated, identify them via filesystem
			modules := getActivatedRhelModules(conn)
			pf.Metadata["redhat/modules"] = strings.Join(modules, ",")

			// RHEL has multiple support levels, identify them via repository files
			pf.Metadata["redhat/support-type"] = strings.Join(getActivatedRhelSupportLevels(conn), ",")

			if isSuseLibertyLinux(conn, content) {
				pf.Metadata[LabelSuseLibertyLinux] = "true"
			}

			return true, nil
		}

		// A release file with no release number in it ("Hummingbird OS
		// release") does not parse. os-release can still place the system in
		// the family by its lineage; a child resolver has to claim it by name,
		// and when none does, the system resolves elsewhere as before.
		if osr, err := NewOSReleaseDetector(conn).osrelease(); err == nil && hasRedhatLineage(osr) {
			return true, nil
		}

		return false, nil
	},
}

var debianFamily = &PlatformResolver{
	Name:     "debian",
	IsFamily: true,
	Children: []*PlatformResolver{dhiDebian, mxlinux, debian, ubuntu, raspbian, kali, linuxmint, popos, elementary, zorin, parrot, cumulus, gardenlinux, tails, kdeneon, elxr, deepin, openkylin, debianLike},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return true, nil
	},
}

var suseFamily = &PlatformResolver{
	Name:     "suse",
	IsFamily: true,
	// NOTE: suseMicroOs runs before sles. SUSE Linux Micro 6.2 sets ID=sles.
	Children: []*PlatformResolver{opensuse, suseMicroOs, sles},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return true, nil
	},
}

var archFamily = &PlatformResolver{
	Name:     "arch",
	IsFamily: true,
	Children: []*PlatformResolver{arch, manjaro, endeavouros, steamos, cachyos},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// if the file exists, we are on arch or one of its derivatives
		f, err := conn.FileSystem().Open("/etc/arch-release")
		if err != nil {
			return false, nil
		}
		defer f.Close()

		c, err := io.ReadAll(f)
		if err != nil {
			return false, nil
		}

		// on arch containers, /etc/os-release may not be present
		if len(pf.Name) == 0 && strings.Contains(strings.ToLower(string(c)), "manjaro") {
			pf.Name = "manjaro"
			pf.Title = strings.TrimSpace(string(c))
			return true, nil
		}

		if len(pf.Name) == 0 {
			// fallback to arch
			pf.Name = "arch"
			pf.Title = "Arch Linux"
		}
		return true, nil
	},
}

var eulerFamily = &PlatformResolver{
	Name:     "euler",
	IsFamily: true,
	Children: []*PlatformResolver{openeuler, hce, euleros},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return true, nil
	},
}

// The Yocto release codename set (yoctoReleaseCodenames, used below) is
// generated from endoflife.date, which tracks every Yocto cycle and its
// codename, and is refreshed by the update-yocto-releases workflow so a new
// Yocto release is recognized without a hand edit. It is not a go:generate
// step: that would fetch from endoflife.date in every CI run and fail the
// build whenever the site errors. Regenerate locally with:
//
//	cd providers/os/detector/gen && go run . -out ../yocto_releases.gen.go

// yocto detects a Yocto Project / OpenEmbedded-built Linux image and normalizes
// it to the platform name "yocto", the name the vulnerability backend keys the
// Yocto:<codename> advisory set on. Either signal is sufficient:
//   - os-release ID=poky (the Yocto Project reference distro), or
//   - VERSION_CODENAME is a known Yocto release codename -- this catches a
//     product's custom DISTRO, which keeps the inherited codename unless it
//     deliberately overrides DISTRO_CODENAME.
//
// Placed late in linuxFamily.Children so a recognized distribution (debian,
// alpine, ...) always matches first; only an otherwise-unclassified image is
// tested here. The image's own os-release ID stays in pf.Labels[LabelDistroID]
// (set by the parent) for provenance; pf.Name is normalized so matching works.
// A custom DISTRO whose ID is unknown AND which overrode its codename cannot be
// recognized from os-release alone -- the documented self-identification limit.
var yocto = &PlatformResolver{
	Name:     "yocto",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)
		osr, err := osrd.osrelease()
		if err != nil {
			return false, nil
		}
		codename := yoctoCodename(osr)
		if osr["ID"] != "poky" && !yoctoReleaseCodenames[codename] {
			return false, nil
		}
		pf.Name = "yocto"
		if pf.Title == "" {
			pf.Title = "Yocto Project Linux"
		}
		// The Yocto release codename (e.g. scarthgap) is the ecosystem suffix the
		// backend matches on; carry it as the build when os-release provides it.
		if codename != "" {
			pf.Build = codename
		}
		return true, nil
	},
}

// yoctoCodename returns the Yocto release codename an os-release names. poky's
// os-release recipe writes it as VERSION_CODENAME from scarthgap (5.0) on, and
// as DISTRO_CODENAME up to kirkstone (4.0), dunfell included. Both releases
// append it to VERSION in parentheses ("1.0 (dunfell)"), which is read last,
// for a distro that trimmed the field list, and only for a known codename.
func yoctoCodename(osr map[string]string) string {
	if c := osr["VERSION_CODENAME"]; c != "" {
		return c
	}
	if c := osr["DISTRO_CODENAME"]; c != "" {
		return c
	}
	v := strings.TrimSpace(osr["VERSION"])
	if !strings.HasSuffix(v, ")") {
		return ""
	}
	i := strings.LastIndex(v, " (")
	if i < 0 {
		return ""
	}
	if c := v[i+2 : len(v)-1]; yoctoReleaseCodenames[c] {
		return c
	}
	return ""
}

var linuxFamily = &PlatformResolver{
	Name:     inventory.FAMILY_LINUX,
	IsFamily: true,
	// NOTE: altlinux runs before the redhat family, whose members probe
	// /etc/redhat-release and /etc/fedora-release, both of which ALT ships.
	Children: []*PlatformResolver{archFamily, altlinux, redhatFamily, debianFamily, suseFamily, eulerFamily, bottlerocket, amazonlinux, alpaquita, bellsoftHardenedContainers, chainguard, minimos, echo, cleanstart, dhiAlpine, wizos, alpine, wolfi, nixos, gentoo, voidlinux, clearlinux, busybox, photon, windriver, lede, openwrt, plcnext, mageia, azurelinux, cos, flatcar, talos, opencloudos, cirros, yocto, defaultLinux},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		detected := false
		osrd := NewOSReleaseDetector(conn)

		// Solaris 11.4 ships an /etc/os-release, which would otherwise make it
		// a linux system. Decline before touching pf, so the solaris resolver
		// starts from a clean platform.
		if isSolarisOSRelease(osrd) {
			return false, nil
		}

		pf.Name = ""
		pf.Title = ""
		if pf.Labels == nil {
			pf.Labels = map[string]string{}
		}
		if pf.Metadata == nil {
			pf.Metadata = map[string]string{}
		}

		lsb, err := osrd.lsbconfig()
		// ignore lsb config if we got an error
		if err == nil {
			if len(lsb["DISTRIB_ID"]) > 0 {
				pf.Name = strings.ToLower(lsb["DISTRIB_ID"])
			}
			if len(lsb["DISTRIB_DESCRIPTION"]) > 0 {
				pf.Title = lsb["DISTRIB_DESCRIPTION"]
			} else if len(lsb["DISTRIB_ID"]) > 0 {
				pf.Title = lsb["DISTRIB_ID"]
			}
			if len(lsb["DISTRIB_RELEASE"]) > 0 {
				pf.Version = lsb["DISTRIB_RELEASE"]
			}

			detected = true
		} else {
			log.Debug().Err(err).Msg("platform> cannot parse lsb config on this linux system")
		}

		osr, err := osrd.osrelease()
		// ignore os release if we have an error
		if err != nil {
			log.Debug().Err(err).Msg("platform> cannot parse os-release on this linux system")
		} else {
			if len(osr["ID"]) > 0 {
				pf.Name = osr["ID"]
				// Deprecated: remove in 12.0
				pf.Labels[LabelDistroID] = osr["ID"]
				pf.Metadata[LabelDistroID] = osr["ID"]
			} else if name := slugifyPlatformName(osr["NAME"]); name != "" {
				// ID is optional per the os-release spec and vendor firmware
				// (e.g. FRITZ!OS) often ships without it. Derive the name from
				// NAME instead, otherwise the platform stays unnamed and is
				// reported as "unknown" downstream.
				//
				// PRETTY_NAME is deliberately not used as a further fallback: it
				// usually carries the version too, which would mint a new
				// platform name for every release. Without a NAME we fall
				// through to generic-linux.
				pf.Name = name
			}
			if len(osr["PRETTY_NAME"]) > 0 {
				pf.Title = osr["PRETTY_NAME"]
			}
			if len(osr["VERSION_ID"]) > 0 {
				pf.Version = osr["VERSION_ID"]
			}

			if len(osr["BUILD_ID"]) > 0 {
				pf.Build = osr["BUILD_ID"]
			}

			if len(osr["VARIANT_ID"]) > 0 {
				// Deprecated: remove in 12.0
				pf.Labels["variant-id"] = osr["VARIANT_ID"]
				pf.Metadata["variant-id"] = osr["VARIANT_ID"]
			}

			detected = true
		}

		// Centos 6 does not include /etc/os-release or /etc/lsb-release, therefore any static analysis
		// will not be able to detect the system, since the following unamem and unames mechanism is not
		// available there. Instead the system can be identified by the availability of /etc/redhat-release
		// If /etc/redhat-release is available, we know its a linux system.
		f, err := conn.FileSystem().Open("/etc/redhat-release")
		if f != nil {
			f.Close()
		}

		if err == nil {
			detected = true
		}

		// BusyBox images do not contain /etc/os-release or /etc/lsb-release, therefore any static analysis
		// will not be able to detect the system, since the following unamem and unames mechanism is not
		// available there. Instead the system can be identified by the availability of /bin/busybox
		// If /bin/busybox is available, we know its a linux system.
		f, err = conn.FileSystem().Open("/bin/busybox")
		if f != nil {
			f.Close()
		}

		if err == nil {
			detected = true
		}

		// Nix container images (e.g., nixos/nix) may lack /etc/os-release entirely.
		// If /nix/store exists, we know it's a Linux system.
		nixStoreExists, nixErr := afero.Exists(conn.FileSystem(), "/nix/store")
		if nixErr == nil && nixStoreExists {
			detected = true
		}

		// try to read the architecture, we cannot assume this works if we use the tar backend where we
		// just load the filesystem, therefore we do not fail here
		unamem, err := osrd.unamem()
		if err == nil {
			pf.Arch = unamem
		}

		// abort if os-release or lsb config was available, we don't need uname -s then
		if detected {
			return true, nil
		}

		// if we reached here, we have a strange linux distro because it does not ship with
		// lsb config and/or os release information, lets use the uname test to verify that this
		// is a linux, it will fail for container images without the ability to run a process
		unames, err := osrd.unames()
		if err != nil {
			return false, err
		}

		if !strings.Contains(strings.ToLower(unames), "linux") {
			return false, nil
		}

		return true, nil
	},
}

var unixFamily = &PlatformResolver{
	Name:     inventory.FAMILY_UNIX,
	IsFamily: true,
	Children: []*PlatformResolver{bsdFamily, linuxFamily, solaris, aix},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// in order to support linux container image detection, we cannot run
		// processes here, lets just read files to detect a system
		// We don't want to run unix detection on local windows connections
		return conn.Type() != shared.Type_Local || runtime.GOOS != "windows", nil
	},
}

var solaris = &PlatformResolver{
	Name:     "solaris",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)

		// Without command execution (an image or a disk snapshot) uname cannot
		// run, and the os-release that Solaris 11.4 ships is the only evidence.
		unames, err := osrd.unames()
		switch {
		case err != nil || unames == "":
			if !isSolarisOSRelease(osrd) {
				return false, err
			}
		case !strings.Contains(strings.ToLower(unames), "sunos"):
			return false, nil
		}

		// try to read the architecture
		unamem, err := osrd.unamem()
		if err == nil {
			pf.Arch = unamem
		}

		pf.Name = "solaris"

		// NOTE: we have only one solaris system here, since we only get here is the family is sunos, we pass

		// try to read "/etc/release" for more details. uname already confirmed
		// SunOS, so a missing or unreadable release file only costs us the title
		// and version - it must not retract the platform detection itself.
		if f, err := conn.FileSystem().Open("/etc/release"); err == nil {
			c, err := io.ReadAll(f)
			f.Close()
			if err == nil {
				if release, err := ParseSolarisRelease(string(c)); err == nil {
					pf.Name = release.ID
					pf.Title = release.Title
					pf.Version = release.Release
				}
			}
		}

		// Solaris 11.4 also ships an os-release, whose PRETTY_NAME carries the
		// version ("Oracle Solaris 11.4") where /etc/release's title does not.
		// Its ID feeds the distro qualifier of package URLs.
		if osr, err := osrd.osrelease(); err == nil {
			if pf.Labels == nil {
				pf.Labels = map[string]string{}
			}
			if pf.Metadata == nil {
				pf.Metadata = map[string]string{}
			}
			if osr["ID"] != "" {
				pf.Labels[LabelDistroID] = osr["ID"]
				pf.Metadata[LabelDistroID] = osr["ID"]
			}
			if osr["PRETTY_NAME"] != "" {
				pf.Title = osr["PRETTY_NAME"]
			}
			if osr["VERSION_ID"] != "" {
				pf.Version = osr["VERSION_ID"]
			}
			if osr["BUILD_ID"] != "" {
				pf.Build = osr["BUILD_ID"]
			}
			if osr["VARIANT_ID"] != "" {
				pf.Labels["variant-id"] = osr["VARIANT_ID"]
				pf.Metadata["variant-id"] = osr["VARIANT_ID"]
			}
		}

		return true, nil
	},
}

// isSolarisOSRelease reports whether the target's os-release names Oracle
// Solaris (ID=solaris), which 11.4 and later ship.
func isSolarisOSRelease(osrd *OSReleaseDetector) bool {
	osr, err := osrd.osrelease()
	return err == nil && osr["ID"] == "solaris"
}

var aixUnameParser = regexp.MustCompile(`(\d+)\s+(\d+)\s+(.*)`)

var aix = &PlatformResolver{
	Name:     "aix",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)

		unames, err := osrd.unames()
		if err != nil {
			return false, err
		}

		if !strings.Contains(strings.ToLower(unames), "aix") {
			return false, nil
		}

		pf.Name = "aix"
		pf.Title = "AIX"

		// try to read the architecture and version
		unamervp, err := osrd.command("uname -rvp")
		if err == nil {
			m := aixUnameParser.FindStringSubmatch(unamervp)
			if len(m) == 4 {
				pf.Version = m[2] + "." + m[1]
				pf.Arch = m[3]
			}
		}

		// collect build version
		buildversion, err := osrd.command("oslevel -s")
		if err == nil {
			pf.Build = strings.TrimSpace(buildversion)
		}

		detectAixHardware(pf, osrd)

		return true, nil
	},
}

var esxi = &PlatformResolver{
	Name:     "esxi",
	IsFamily: false,
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		log.Debug().Msg("check for esxi system")
		// at this point, we are already 99% its esxi
		cmd, err := conn.RunCommand("vmware -v")
		if err != nil {
			log.Debug().Err(err).Msg("could not run command")
			return false, nil
		}
		vmware_info, err := io.ReadAll(cmd.Stdout)
		if err != nil {
			log.Debug().Err(err).Msg("could not run command")
			return false, err
		}

		version, err := ParseEsxiRelease(string(vmware_info))
		if err != nil {
			log.Debug().Err(err).Msg("could not run command")
			return false, err
		}

		pf.Version = version
		return true, nil
	},
}

var esxFamily = &PlatformResolver{
	Name:     "esx",
	IsFamily: true,
	Children: []*PlatformResolver{esxi},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		osrd := NewOSReleaseDetector(conn)

		// check if we got vmkernel
		unames, err := osrd.unames()
		if err != nil {
			return false, err
		}

		if !strings.Contains(strings.ToLower(unames), "vmkernel") {
			return false, nil
		}

		pf.Name = "esxi"

		// try to read the architecture
		unamem, err := osrd.unamem()
		if err == nil {
			pf.Arch = unamem
		}

		return true, nil
	},
}

var WindowsFamily = &PlatformResolver{
	Name:     inventory.FAMILY_WINDOWS,
	IsFamily: true,
	Children: []*PlatformResolver{windows},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return true, nil
	},
}

var unknownOperatingSystem = &PlatformResolver{
	Name:     "unknown-os",
	IsFamily: false,
	// names nothing: it is the terminal fallback and leaves the platform
	// unnamed, so "unknown-os" is not a platform any asset can report
	Emits: []string{},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		// if we reach here, we really do not know the system
		log.Debug().Msg("platform> we do not know the operating system, please contact support")
		return true, nil
	},
}

var OperatingSystems = &PlatformResolver{
	Name:     "os",
	IsFamily: true,
	Children: []*PlatformResolver{unixFamily, WindowsFamily, esxFamily, unknownOperatingSystem},
	Detect: func(r *PlatformResolver, pf *inventory.Platform, conn shared.Connection) (bool, error) {
		return true, nil
	},
}
