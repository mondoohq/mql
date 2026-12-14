// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"slices"
	"strings"
)

// platformFamily returns the family chain, leaf-first, for an operating system
// named in an SBOM that does not state one itself. A document mql wrote carries
// the real chain in its mondoo:platform:* properties; this is the fallback for
// everything else (Trivy, Syft, a vendor's own tooling).
//
// The family is what decides which packs run against the SBOM asset. The SBOM
// query pack that collects packages is filtered on asset.family.contains("unix")
// or ("windows"), so a platform without a family yields an SBOM with no packages
// at all: nothing for vulnerability analysis to look at, and an asset that reads
// as clean. That is what a Trivy SBOM of a Red Hat UBI image hit: Trivy names the
// OS "redhat", the old hand-kept list only knew "rhel".
//
// An unknown name returns nil, as before.
func platformFamily(name string) []string {
	name = strings.ToLower(name)
	if alias, ok := foreignOSNames[name]; ok {
		name = alias
	}
	// Cloned: the table is shared and callers store the slice on a platform.
	return slices.Clone(osFamilies[name])
}

// foreignOSNames maps the name another SBOM tool gives an operating system to
// the name mql's OS detector uses for it, where the two differ. Only the family
// lookup uses it: the platform keeps the name the document gave it.
var foreignOSNames = map[string]string{
	// Trivy's OS types (aquasecurity/trivy pkg/fanal/types/const.go).
	"alma":        "almalinux",
	"amazon":      "amazonlinux",
	"cbl-mariner": "mariner",
	"oracle":      "oraclelinux",
	"rocky":       "rockylinux",
	"slem":        "suse-microos",
	// os-release ID of Red Hat Enterprise Linux.
	"rhel": "redhat",
}

// osFamilies is the family chain, leaf-first (the order the detector puts on
// platform.Family), of every operating system the os provider's detector can
// name. It is a copy of detector.CatalogPlatforms() rather than a call to it,
// because importing the detector would pull the whole os provider into every
// user of this package. TestOSFamiliesMatchDetector fails when the two differ
// and prints the line to change.
var osFamilies = map[string][]string{
	"aix":                          {"unix", "os"},
	"alinux":                       {"redhat", "linux", "unix", "os"},
	"almalinux":                    {"redhat", "linux", "unix", "os"},
	"alpaquita":                    {"linux", "unix", "os"},
	"alpine":                       {"linux", "unix", "os"},
	"altlinux":                     {"linux", "unix", "os"},
	"amazonlinux":                  {"linux", "unix", "os"},
	"anolis":                       {"redhat", "linux", "unix", "os"},
	"arch":                         {"arch", "linux", "unix", "os"},
	"azurelinux":                   {"linux", "unix", "os"},
	"bellsoft-hardened-containers": {"linux", "unix", "os"},
	"bottlerocket":                 {"linux", "unix", "os"},
	"busybox":                      {"linux", "unix", "os"},
	"cachyos":                      {"arch", "linux", "unix", "os"},
	"centos":                       {"redhat", "linux", "unix", "os"},
	"centos-stream":                {"redhat", "linux", "unix", "os"},
	"chainguard":                   {"linux", "unix", "os"},
	"cirros":                       {"linux", "unix", "os"},
	"cleanstart":                   {"linux", "unix", "os"},
	"clear-linux-os":               {"linux", "unix", "os"},
	"cloudlinux":                   {"redhat", "linux", "unix", "os"},
	"cos":                          {"linux", "unix", "os"},
	"cumulus-linux":                {"debian", "linux", "unix", "os"},
	"debian":                       {"debian", "linux", "unix", "os"},
	"debian-like":                  {"debian", "linux", "unix", "os"},
	"deepin":                       {"debian", "linux", "unix", "os"},
	"dhi":                          {"linux", "unix", "os"}, // Debian or Alpine based; a foreign SBOM does not say which
	"dragonflybsd":                 {"bsd", "unix", "os"},
	"echo":                         {"linux", "unix", "os"},
	"elementary":                   {"debian", "linux", "unix", "os"},
	"elxr":                         {"debian", "linux", "unix", "os"},
	"endeavouros":                  {"arch", "linux", "unix", "os"},
	"esxi":                         {"esx", "os"},
	"euleros":                      {"euler", "linux", "unix", "os"},
	"eurolinux":                    {"redhat", "linux", "unix", "os"},
	"fedora":                       {"redhat", "linux", "unix", "os"},
	"flatcar":                      {"linux", "unix", "os"},
	"freebsd":                      {"bsd", "unix", "os"},
	"gardenlinux":                  {"debian", "linux", "unix", "os"},
	"generic-linux":                {"linux", "unix", "os"},
	"gentoo":                       {"linux", "unix", "os"},
	"hce":                          {"euler", "linux", "unix", "os"},
	"hummingbird":                  {"redhat", "linux", "unix", "os"},
	"kali":                         {"debian", "linux", "unix", "os"},
	"lede":                         {"linux", "unix", "os"},
	"linuxmint":                    {"debian", "linux", "unix", "os"},
	"macos":                        {"darwin", "bsd", "unix", "os"},
	"mageia":                       {"linux", "unix", "os"},
	"manjaro":                      {"arch", "linux", "unix", "os"},
	"mariner":                      {"linux", "unix", "os"},
	"minimos":                      {"linux", "unix", "os"},
	"mx":                           {"debian", "linux", "unix", "os"},
	"neon":                         {"debian", "linux", "unix", "os"},
	"netbsd":                       {"bsd", "unix", "os"},
	"netscout-hardened-os":         {"redhat", "linux", "unix", "os"},
	"nixos":                        {"linux", "unix", "os"},
	"nobara":                       {"redhat", "linux", "unix", "os"},
	"openbsd":                      {"bsd", "unix", "os"},
	"opencloudos":                  {"linux", "unix", "os"},
	"openeuler":                    {"euler", "linux", "unix", "os"},
	"openkylin":                    {"debian", "linux", "unix", "os"},
	"opensuse":                     {"suse", "linux", "unix", "os"},
	"opensuse-leap":                {"suse", "linux", "unix", "os"},
	"opensuse-leap-micro":          {"suse", "linux", "unix", "os"},
	"opensuse-microos":             {"suse", "linux", "unix", "os"},
	"opensuse-tumbleweed":          {"suse", "linux", "unix", "os"},
	"openwrt":                      {"linux", "unix", "os"},
	"oraclelinux":                  {"redhat", "linux", "unix", "os"},
	"parrot":                       {"debian", "linux", "unix", "os"},
	"photon":                       {"linux", "unix", "os"},
	"plcnext":                      {"linux", "unix", "os"},
	"pop":                          {"debian", "linux", "unix", "os"},
	"qubes":                        {"redhat", "linux", "unix", "os"},
	"raspbian":                     {"debian", "linux", "unix", "os"},
	"redhat":                       {"redhat", "linux", "unix", "os"},
	"rhcos":                        {"redhat", "linux", "unix", "os"},
	"rockylinux":                   {"redhat", "linux", "unix", "os"},
	"sangoma":                      {"redhat", "linux", "unix", "os"},
	"scientific":                   {"redhat", "linux", "unix", "os"},
	"sles":                         {"suse", "linux", "unix", "os"},
	"solaris":                      {"unix", "os"},
	"steamos":                      {"arch", "linux", "unix", "os"},
	"suse-microos":                 {"suse", "linux", "unix", "os"},
	"tails":                        {"debian", "linux", "unix", "os"},
	"talos":                        {"linux", "unix", "os"},
	"ubuntu":                       {"debian", "linux", "unix", "os"},
	"void":                         {"linux", "unix", "os"},
	"windows":                      {"windows", "os"},
	"wizos":                        {"linux", "unix", "os"},
	"wolfi":                        {"linux", "unix", "os"},
	"wrlinux":                      {"linux", "unix", "os"},
	"yocto":                        {"linux", "unix", "os"},
	"zorin":                        {"debian", "linux", "unix", "os"},
}
