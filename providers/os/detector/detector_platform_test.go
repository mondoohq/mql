// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package detector

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers/os/connection/mock"
)

func detectPlatformFromMock(filepath string) (*inventory.Platform, error) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath(filepath))
	if err != nil {
		return nil, err
	}

	var foundErr error
	di, found := OperatingSystems.Resolve(mockConn)
	if !found {
		foundErr = errors.New("no platform found")
	}
	return di, foundErr
}

func TestYoctoPokyOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-yocto-poky.toml")
	require.NoError(t, err)

	// The poky reference distro (os-release ID=poky) is normalized to "yocto",
	// the name the vulnerability backend keys the Yocto advisory set on.
	assert.Equal(t, "yocto", di.Name, "poky is normalized to the yocto platform")
	assert.Equal(t, "5.0", di.Version, "VERSION_ID")
	assert.Equal(t, "scarthgap", di.Build, "VERSION_CODENAME is carried as the build")
	assert.Equal(t, "aarch64", di.Arch)
	assert.Contains(t, di.Family, "linux")
	// The image's own os-release ID is preserved for provenance.
	assert.Equal(t, "poky", di.Labels[LabelDistroID])
}

func TestYoctoCustomDistroOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-yocto-custom-distro.toml")
	require.NoError(t, err)

	// A custom DISTRO with its own os-release ID but the inherited Yocto
	// codename is detected via VERSION_CODENAME.
	assert.Equal(t, "yocto", di.Name, "custom DISTRO detected via the Yocto codename")
	assert.Equal(t, "scarthgap", di.Build)
	assert.Contains(t, di.Family, "linux")
	assert.Equal(t, "acme-embedded", di.Labels[LabelDistroID], "original distro id preserved")
}

// Fails if DISTRO_CODENAME is not read: a dunfell or kirkstone custom distro
// then reports under its own os-release ID with the generic linux family.
func TestYoctoDunfellCustomDistroOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-yocto-dunfell-custom-distro.toml")
	require.NoError(t, err)

	assert.Equal(t, "yocto", di.Name, "custom DISTRO detected via DISTRO_CODENAME")
	assert.Equal(t, "dunfell", di.Build)
	assert.Equal(t, "1.0.3-20250717", di.Version)
	assert.Equal(t, "acme.OS 1.0.3-20250717 (dunfell)", di.Title)
	assert.Equal(t, "acme-medical", di.Labels[LabelDistroID], "original distro id preserved")
}

func TestYoctoCodename(t *testing.T) {
	// Synthetic, following poky's os-release.bb templates per release
	assert.Equal(t, "scarthgap", yoctoCodename(map[string]string{"VERSION_CODENAME": "scarthgap", "VERSION": "5.0 (scarthgap)"}))
	assert.Equal(t, "kirkstone", yoctoCodename(map[string]string{"DISTRO_CODENAME": "kirkstone", "VERSION": "4.0.20 (kirkstone)"}))
	// a distro that trimmed DISTRO_CODENAME from its fields keeps it in VERSION
	assert.Equal(t, "dunfell", yoctoCodename(map[string]string{"VERSION": "1.0.3-20250717 (dunfell)"}))
	// parentheses that are not a Yocto codename name nothing
	assert.Equal(t, "", yoctoCodename(map[string]string{"VERSION": "22.04.5 LTS (Jammy Jellyfish)"}))
	assert.Equal(t, "", yoctoCodename(map[string]string{"VERSION": "9 (Plow)"}))
	assert.Equal(t, "", yoctoCodename(map[string]string{"VERSION": "1.0"}))
	assert.Equal(t, "", yoctoCodename(map[string]string{}))
}

func TestRhel6OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-6.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Linux", di.Title, "os title should be identified")
	assert.Equal(t, "6.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestRhel7OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux Server 7.2 (Maipo)", di.Title, "os title should be identified")
	assert.Equal(t, "7.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestRhel7SLESOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-7-sles.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux Server 7.4", di.Title, "os title should be identified")
	assert.Equal(t, "7.4", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "true", di.Metadata[LabelSuseLibertyLinux])
}

func TestRhel9SLESOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-9-sles.toml")
	require.NoError(t, err)

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "9.0", di.Version, "os version should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "true", di.Metadata[LabelSuseLibertyLinux])
}

func TestNotSuseLibertyLinux(t *testing.T) {
	for _, name := range []string{"rhel-7", "rhel-8", "rhel-9", "almalinux-9", "rocky-linux-9", "centos-7"} {
		t.Run(name, func(t *testing.T) {
			di, err := detectPlatformFromMock("./testdata/detect-" + name + ".toml")
			require.NoError(t, err)
			assert.NotContains(t, di.Metadata, LabelSuseLibertyLinux)
		})
	}
}

func TestIsSuseLibertyLinux(t *testing.T) {
	const rhel = "Red Hat Enterprise Linux Server release 7.2 (Maipo)"
	tests := []struct {
		name, redhatRelease, osRelease string
		want                           bool
	}{
		{"7.2 Server variant", rhel + "\n# This is a \"SLES Expanded Support platform Server release 7.2\"", "", true},
		{"marker only in os-release", rhel, "ID=\"rhel\"\n# This is a \"SUSE Liberty Linux 9.0\"", true},
		{"named in an os-release field", rhel, "PRETTY_NAME=\"SUSE Liberty Linux\"", true},
		{"no marker", rhel, "ID=\"rhel\"", false},
		{"os-release not read without Red Hat", "AlmaLinux release 9.0", "# SUSE Liberty Linux", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
				Files: map[string]*mock.MockFileData{"/etc/os-release": {Content: tt.osRelease}},
			}))
			require.NoError(t, err)
			assert.Equal(t, tt.want, isSuseLibertyLinux(conn, tt.redhatRelease))
		})
	}
}

func TestRhel8OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux 8.0 (Ootpa)", di.Title, "os title should be identified")
	assert.Equal(t, "8.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestRhel9OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux 9.0 (Plow)", di.Title, "os title should be identified")
	assert.Equal(t, "9.0", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestFedora29OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-fedora29.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "fedora", di.Name, "os name should be identified")
	assert.Equal(t, "Fedora 29 (Container Image)", di.Title, "os title should be identified")
	assert.Equal(t, "29", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestFedoraCoreOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-coreos-fedora.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "fedora", di.Name, "os name should be identified")
	assert.Equal(t, "Fedora CoreOS 31.20200310.3.0", di.Title, "os title should be identified")
	assert.Equal(t, "31", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCentos5Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-5.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS", di.Title, "os title should be identified")
	assert.Equal(t, "5.11", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCentos6Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-6.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS", di.Title, "os title should be identified")
	assert.Equal(t, "6.9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCentos7OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS Linux 7 (Core)", di.Title, "os title should be identified")
	assert.Equal(t, "7.9.2009", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCentos8OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS Linux 8", di.Title, "os title should be identified")
	assert.Equal(t, "8.5.2111", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCentos8StreamOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-8-stream.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos-stream", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS Stream 8", di.Title, "os title should be identified")
	assert.Equal(t, "8", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCentos9StreamOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-9-stream.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos-stream", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS Stream 9", di.Title, "os title should be identified")
	assert.Equal(t, "9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

// CentOS Stream is told apart from CentOS Linux by its title, and on a system
// with no os-release the title is whatever the redhat family resolver parsed
// out of /etc/redhat-release. That parse is the only thing standing between a
// Stream host of this shape and the "centos" name, so it gets its own case.
func TestCentos9StreamNoOsReleaseOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-centos-9-stream-no-osrelease.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "centos-stream", di.Name, "os name should be identified")
	assert.Equal(t, "CentOS Stream", di.Title, "os title should be identified")
	assert.Equal(t, "9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestAlmaLinux8OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-almalinux-8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "almalinux", di.Name, "os name should be identified")
	assert.Equal(t, "AlmaLinux 8.3 Beta (Purple Manul)", di.Title, "os title should be identified")
	assert.Equal(t, "8.3", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestAlmaLinux9OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-almalinux-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "almalinux", di.Name, "os name should be identified")
	assert.Equal(t, "AlmaLinux 9.0 Beta (Emerald Puma)", di.Title, "os title should be identified")
	assert.Equal(t, "9.0", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestRockyLinux8OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rocky-linux-8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "rockylinux", di.Name, "os name should be identified")
	assert.Equal(t, "Rocky Linux 8.5 (Green Obsidian)", di.Title, "os title should be identified")
	assert.Equal(t, "8.5", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestRockyLinux9OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rocky-linux-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "rockylinux", di.Name, "os name should be identified")
	assert.Equal(t, "Rocky Linux 9.0 (Blue Onyx)", di.Title, "os title should be identified")
	assert.Equal(t, "9.0", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestEuroLinux7OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-eurolinux-7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "eurolinux", di.Name, "os name should be identified")
	assert.Equal(t, "EuroLinux 7.9 (Minsk)", di.Title, "os title should be identified")
	assert.Equal(t, "7.9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestEuroLinux8OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-eurolinux-8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "eurolinux", di.Name, "os name should be identified")
	assert.Equal(t, "EuroLinux 8.7 (Brussels)", di.Title, "os title should be identified")
	assert.Equal(t, "8.7", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestEuroLinux9OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-eurolinux-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "eurolinux", di.Name, "os name should be identified")
	assert.Equal(t, "EuroLinux 9.1 (Stockholm)", di.Title, "os title should be identified")
	assert.Equal(t, "9.1", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestRhcosDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhcos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "rhcos", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux CoreOS", di.Title, "os title should be identified")
	assert.Equal(t, "9.6", di.Version, "os version should be the rhel release, not the image build")
	assert.Equal(t, "9.6.20250523-0", di.Build, "image build should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "4.19", di.Metadata["openshift/version"], "openshift version should be identified")
	assert.Equal(t, "4.19", di.Labels["openshift-version"], "openshift version label should be identified")
}

// From OpenShift 4.19 on, RHCOS reports ID="rhel" and only VARIANT_ID=coreos
// tells it apart from stock RHEL.
func TestRhcos419Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhcos-4.19.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "rhcos", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux CoreOS", di.Title, "os title should be identified")
	assert.Equal(t, "9.6", di.Version, "os version should be the rhel release")
	assert.Equal(t, "9.6.20250523-0", di.Build, "image build should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "4.19", di.Labels["openshift-version"], "openshift version label should be identified")
	assert.Equal(t, "4.19", di.Metadata["openshift/version"], "openshift version should be identified")
}

// rpm-ostree systems ship the real file at /usr/lib/os-release and symlink
// /etc/os-release at it. Scanning the raw root partition can leave the symlink
// unresolved, so detection has to work off the /usr/lib copy alone.
func TestRhcosUsrLibOsReleaseDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhcos-usrlib.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "rhcos", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux CoreOS", di.Title, "os title should be identified")
	assert.Equal(t, "9.6", di.Version, "os version should be the rhel release, not the image build")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestCloudLinux9OSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-cloudlinux-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "cloudlinux", di.Name, "os name should be identified")
	assert.Equal(t, "CloudLinux 9.6 (Vladimir Lyakhov)", di.Title, "os title should be identified")
	assert.Equal(t, "9.6", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

// A host with no /etc/os-release still reaches the resolver with the title the
// redhat family parsed out of /etc/redhat-release ("CloudLinux release 9.6
// (Vladimir Lyakhov)" yields the title "CloudLinux").
func TestCloudLinuxDetectFromReleaseTitle(t *testing.T) {
	pf := &inventory.Platform{Title: "CloudLinux"}
	detected, err := cloudlinux.Detect(cloudlinux, pf, nil)
	assert.NoError(t, err)
	assert.True(t, detected, "cloudlinux should be detected from the release title")
	assert.Equal(t, "cloudlinux", pf.Name, "os name should be set")
}

func TestUbuntu1204Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu1204.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu precise (12.04.5 LTS)", di.Title, "os title should be identified")
	assert.Equal(t, "12.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu1404Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu1404.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 14.04.6 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "14.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu1604Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu1604.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 16.04.4 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "16.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu1804Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu1804.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 18.04.3 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "18.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu2004Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu2004.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu Focal Fossa (development branch)", di.Title, "os title should be identified")
	assert.Equal(t, "20.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu2204Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu2204.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu Jammy Jellyfish (development branch)", di.Title, "os title should be identified")
	assert.Equal(t, "22.04", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
}

func TestUbuntu2204ProDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu2204-pro.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 22.04.3 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "22.04", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, "enabled", di.Metadata["ubuntu/pro"], "ubuntu pro metadata should be identified")
}

func TestUbuntu2204NoProDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu2204-nopro.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 22.04.3 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "22.04", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, "disabled", di.Metadata["ubuntu/pro"], "ubuntu pro metadata should be identified")
}

func TestPoposDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-popos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "pop", di.Name, "os name should be identified")
	assert.Equal(t, "Pop!_OS 20.04 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "20.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestLedeDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-lede.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "lede", di.Name, "os name should be identified")
	assert.Equal(t, "LEDE Reboot 17.01.6", di.Title, "os title should be identified")
	assert.Equal(t, "17.01.6", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestOpenWrtDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-openwrt.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "openwrt", di.Name, "os name should be identified")
	assert.Equal(t, "OpenWrt", di.Title, "os title should be identified")
	assert.Equal(t, "22.03.4", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestDebian7Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 7 (wheezy)", di.Title, "os title should be identified")
	assert.Equal(t, "7.11", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebian8Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 8 (jessie)", di.Title, "os title should be identified")
	assert.Equal(t, "8.11", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebian9Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 9 (stretch)", di.Title, "os title should be identified")
	assert.Equal(t, "9.4", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebian10Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian10.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 10 (buster)", di.Title, "os title should be identified")
	assert.Equal(t, "10.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestRaspian10Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-raspbian.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "raspbian", di.Name, "os name should be identified")
	assert.Equal(t, "Raspbian GNU/Linux 10 (buster)", di.Title, "os title should be identified")
	assert.Equal(t, "10", di.Version, "os version should be identified")
	assert.Equal(t, "armv7l", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestKaliRollingDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-kalirolling.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "kali", di.Name, "os name should be identified")
	assert.Equal(t, "Kali GNU/Linux Rolling", di.Title, "os title should be identified")
	assert.Equal(t, "2019.4", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestOpenSuse13Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opensuse-13.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opensuse", di.Name, "os name should be identified")
	assert.Equal(t, "openSUSE 13.2 (Harlequin) (x86_64)", di.Title, "os title should be identified")
	assert.Equal(t, "13.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestOpenSuseLeap42Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opensuse-leap-42.3.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opensuse", di.Name, "os name should be identified")
	assert.Equal(t, "openSUSE Leap 42.3", di.Title, "os title should be identified")
	assert.Equal(t, "42.3", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestOpenSuseLeap15Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opensuse-leap-15.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opensuse-leap", di.Name, "os name should be identified")
	assert.Equal(t, "openSUSE Leap 15.6", di.Title, "os title should be identified")
	assert.Equal(t, "15.6", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

// Leap 16 is a full rebase onto the SLE 16 codebase: it drops YaST, moves
// packaged configuration to /usr/etc, and ships an /etc/os-release whose
// ID_LIKE now also names SLE. It still has to resolve as opensuse-leap and
// not fall through to the sles resolver or read as a Leap 15 point release.
func TestOpenSuseLeap16Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opensuse-leap-16.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opensuse-leap", di.Name, "os name should be identified")
	assert.Equal(t, "openSUSE Leap 16.0", di.Title, "os title should be identified")
	assert.Equal(t, "16.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestOpenSuseTumbleweedDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opensuse-tumbleweed.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opensuse-tumbleweed", di.Name, "os name should be identified")
	assert.Equal(t, "openSUSE Tumbleweed", di.Title, "os title should be identified")
	assert.Equal(t, "20251007", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestSuse12Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-suse-sles-12.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "sles", di.Name, "os name should be identified")
	assert.Equal(t, "SUSE Linux Enterprise Server 12 SP3", di.Title, "os title should be identified")
	assert.Equal(t, "12.3", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestSuse125Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-suse-sles-12.5.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "sles", di.Name, "os name should be identified")
	assert.Equal(t, "SUSE Linux Enterprise Server 12 SP5", di.Title, "os title should be identified")
	assert.Equal(t, "12.5", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestSuse15Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-suse-sles-15.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "sles", di.Name, "os name should be identified")
	assert.Equal(t, "SUSE Linux Enterprise Server 15 SP1", di.Title, "os title should be identified")
	assert.Equal(t, "15.1", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

func TestSuse15SapDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-suse-sles-15-sap.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "sles", di.Name, "os name should be identified")
	assert.Equal(t, "SUSE Linux Enterprise Server 15 SP2", di.Title, "os title should be identified")
	assert.Equal(t, "15.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, map[string]string{
		"distro-id":  "sles",
		"variant-id": "sles-sap",
	}, di.Labels)
}

func TestSuse5MicroDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-suse-micro-5.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "suse-microos", di.Name, "os name should be identified")
	assert.Equal(t, "SUSE Linux Enterprise Micro 5.1", di.Title, "os title should be identified")
	assert.Equal(t, "5.1", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

// SUSE Linux Enterprise Micro 5.3 to 5.5 and its Rancher edition set IDs of
// their own. Both report as suse-microos, keeping the os-release ID as the
// distro id.
func TestSleMicro5Detector(t *testing.T) {
	for _, tc := range []struct {
		fixture  string
		distroID string
		title    string
	}{
		// Measured: installed SLE Micro 5.5 host, os-release published at github.com/jirib/notes
		{"./testdata/detect-sle-micro-5.5.toml", "sle-micro", "SUSE Linux Enterprise Micro 5.5"},
		// Measured: registry.suse.com/suse/sle-micro/base-5.5, 2026-12-30
		{"./testdata/detect-sle-micro-rancher-5.5.toml", "sle-micro-rancher", "SUSE Linux Enterprise Micro for Rancher 5.5"},
	} {
		t.Run(tc.distroID, func(t *testing.T) {
			di, err := detectPlatformFromMock(tc.fixture)
			require.NoError(t, err)

			assert.Equal(t, "suse-microos", di.Name)
			assert.Equal(t, tc.distroID, di.Metadata[LabelDistroID])
			assert.Equal(t, "5.5", di.Version)
			assert.Equal(t, tc.title, di.Title)
			assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
		})
	}
}

// SUSE Linux Micro 6.0 and 6.1 set ID=sl-micro. They are the same product as
// SUSE Linux Enterprise Micro 5 and report as suse-microos, keeping the
// os-release ID as the distro id.
func TestSlMicro6Detector(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		version string
		title   string
	}{
		{"./testdata/detect-sl-micro-6.0.toml", "6.0", "SUSE Linux Micro 6.0"},
		{"./testdata/detect-sl-micro-6.1.toml", "6.1", "SUSE Linux Micro 6.1"},
	} {
		t.Run(tc.version, func(t *testing.T) {
			di, err := detectPlatformFromMock(tc.fixture)
			require.NoError(t, err)

			assert.Equal(t, "suse-microos", di.Name)
			assert.Equal(t, "sl-micro", di.Metadata[LabelDistroID])
			assert.Equal(t, tc.version, di.Version)
			assert.Equal(t, tc.title, di.Title)
			assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
		})
	}
}

// SUSE Linux Micro 6.2 sets ID=sles and VERSION_ID=16.0, and was reported as
// SLES 16.0.
func TestSlMicro62IsNotSles(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-sl-micro-6.2.toml")
	require.NoError(t, err)

	assert.Equal(t, "suse-microos", di.Name)
	assert.Equal(t, "6.2", di.Version, "the SUSE Linux Micro version, not the SLES one")
	assert.Equal(t, "SUSE Linux Micro 6.2", di.Title, "SUSE's SLES title is replaced")
	assert.Equal(t, "sl-micro", di.Metadata[LabelDistroID], "the distro id 6.0 and 6.1 set, so package URLs do not read sles-6.2")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

// A Harvester node is SUSE Linux Micro 6.2 with its own PRETTY_NAME, which
// stays as the title.
func TestHarvesterNodeDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-harvester-1.8.toml")
	require.NoError(t, err)

	assert.Equal(t, "suse-microos", di.Name)
	assert.Equal(t, "6.2", di.Version)
	assert.Equal(t, "Harvester v1.8.2", di.Title)
	assert.Equal(t, "v1.8.2", di.Metadata[LabelHarvesterVersion])
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

// A plain SUSE Linux Micro system is not a Harvester node.
func TestSlMicroWithoutHarvesterRelease(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-sl-micro-6.2.toml")
	require.NoError(t, err)

	assert.NotContains(t, di.Metadata, LabelHarvesterVersion)
}

// openSUSE MicroOS sets ID=opensuse-microos, which no resolver claimed: the
// suse family's only micro leaf matched SLE Micro's ID=suse-microos. Detection
// fell through to the generic resolver, so the platform carried no suse family
// and a container image or running container was renamed to "scratch", which
// routes to ScratchPkgManager and reports an empty package list with no error.
func TestOpenSuseMicroOsIsClaimedByTheMicroOsResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-opensuse-microos.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.Equal(t, suseMicroOs, leaf, "openSUSE MicroOS must be claimed by the micro resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

func TestOpenSuseMicroOsDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opensuse-microos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opensuse-microos", di.Name, "os name should be identified")
	assert.Equal(t, "openSUSE MicroOS", di.Title, "os title should be identified")
	assert.Equal(t, "20260822", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	// the suse family is what routes it to zypper/rpm packages, the suse
	// kernel filter and the suse update manager
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, map[string]string{"distro-id": "opensuse-microos"}, di.Labels)
}

// openSUSE Leap Micro sets ID=opensuse-leap-micro, which no resolver claimed,
// so it carried no suse family. It is the community build of SUSE Linux Micro
// and keeps its own name, as openSUSE MicroOS does.
func TestOpenSuseLeapMicroDetector(t *testing.T) {
	// Measured: registry.opensuse.org/opensuse/leap-micro/6.1/toolbox, 2026-12-05
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-opensuse-leap-micro.toml"))
	require.NoError(t, err)
	_, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	assert.Equal(t, suseMicroOs, leaf, "openSUSE Leap Micro must be claimed by the micro resolver")

	di, err := detectPlatformFromMock("./testdata/detect-opensuse-leap-micro.toml")
	require.NoError(t, err)
	assert.Equal(t, "opensuse-leap-micro", di.Name)
	assert.Equal(t, "openSUSE Leap Micro 6.1", di.Title)
	assert.Equal(t, "6.1", di.Version)
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, map[string]string{"distro-id": "opensuse-leap-micro"}, di.Labels)
}

func TestAmazon1LinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-amazonlinux-2017.09.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "amazonlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Amazon Linux AMI 2017.09", di.Title, "os title should be identified")
	assert.Equal(t, "2017.09", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestAmazon2LinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-amzn-2.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "amazonlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Amazon Linux 2", di.Title, "os title should be identified")
	assert.Equal(t, "2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestAmazon2022LinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-amzn-2022.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "amazonlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Amazon Linux 2022", di.Title, "os title should be identified")
	assert.Equal(t, "2022", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestBottlerocketDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-bottlerocket.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "bottlerocket", di.Name, "os name should be identified")
	assert.Equal(t, "Bottlerocket OS 1.33.0 (aws-ecs-2-fips)", di.Title, "os title should be identified")
	assert.Equal(t, "1.33.0", di.Version, "os version should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// TestBottlerocketEBSDetector tests Bottlerocket detection when scanning via
// EBS volume snapshot. On Bottlerocket, /etc is an overlay filesystem and
// /etc/os-release only exists in the overlay upper layer, not on the raw root
// partition. The detector must fall back to /usr/lib/os-release.
func TestBottlerocketEBSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-bottlerocket-ebs.toml")
	assert.Nil(t, err, "was able to detect the platform")

	assert.Equal(t, "bottlerocket", di.Name, "os name should be identified")
	assert.Equal(t, "Bottlerocket OS 1.50.0 (aws-ecs-2)", di.Title, "os title should be identified")
	assert.Equal(t, "1.50.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// Newer Bottlerocket ships no /etc/bottlerocket-release, and a root-partition
// scan sees no /etc/os-release either. Detection gated the claim on opening the
// release file, so the generic resolver took those systems and a container
// image was reported as "scratch". Name, title and version still looked right,
// because the family detection had already read /usr/lib/os-release.
func TestBottlerocketEBSIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-bottlerocket-ebs.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.Equal(t, bottlerocket, leaf, "bottlerocket must claim its own root partition")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// The release file still wins where it exists: it carries BUILD_ID, which
// /usr/lib/os-release on that variant does not.
func TestBottlerocketReleaseFileStillEnriches(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-bottlerocket.toml"))
	require.NoError(t, err)

	_, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	assert.Equal(t, bottlerocket, leaf)
}

func TestScientificLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-scientific.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "scientific", di.Name, "os name should be identified")
	assert.Equal(t, "Scientific Linux CERN SLC", di.Title, "os title should be identified")
	assert.Equal(t, "6.9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestArchLinuxVmDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-arch-vm.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "arch", di.Name, "os name should be identified")
	assert.Equal(t, "Arch Linux", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family)
}

func TestArchLinuxContainerDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-arch-container.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "arch", di.Name, "os name should be identified")
	assert.Equal(t, "Arch Linux", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family)
}

func TestManjaroLinuxContainerDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-manjaro.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "manjaro", di.Name, "os name should be identified")
	assert.Equal(t, "Manjaro Linux", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family)
}

func TestOracleLinux6Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-oracle6.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "oraclelinux", di.Name, "os name should be identified")
	assert.Equal(t, "Oracle Linux Server 6.9", di.Title, "os title should be identified")
	assert.Equal(t, "6.9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestOracleLinux7Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-oracle7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "oraclelinux", di.Name, "os name should be identified")
	assert.Equal(t, "Oracle Linux Server 7.5", di.Title, "os title should be identified")
	assert.Equal(t, "7.5", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestOracleLinux8Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-oracle8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "oraclelinux", di.Name, "os name should be identified")
	assert.Equal(t, "Oracle Linux Server 8.0", di.Title, "os title should be identified")
	assert.Equal(t, "8.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestNixOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-nixos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "nixos", di.Name, "os name should be identified")
	assert.Equal(t, "NixOS 24.11 (Vicuna)", di.Title, "os title should be identified")
	assert.Equal(t, "24.11", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestNixOSContainerDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-nixos-container.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "nixos", di.Name, "os name should be identified")
	assert.Equal(t, "NixOS", di.Title, "os title should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
	// Synthetic: only /nix/store, as an image built with dockerTools has.
	// Without a channel there is no release to report.
	assert.Empty(t, di.Version)
	assert.Empty(t, di.Build)
}

// Fails if a Nix image's version is not read from its nixpkgs channel: it was
// empty before.
func TestNixImageChannelRelease(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-nix-image-channel.toml")
	require.NoError(t, err)

	assert.Equal(t, "nixos", di.Name)
	assert.Equal(t, "26.11", di.Version, "the nixpkgs release, as NixOS's VERSION_ID gives it")
	assert.Equal(t, "26.11.2320.ff8c1669a92f", di.Build, "release and channel build, as NixOS's BUILD_ID gives them")
}

func TestGentooLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-gentoo.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "gentoo", di.Name, "os name should be identified")
	assert.Equal(t, "Gentoo Linux", di.Title, "os title should be identified")
	assert.Equal(t, "2.18", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestCirrOSLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-cirros.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "cirros", di.Name, "os name should be identified")
	assert.Equal(t, "CirrOS 0.6.0", di.Title, "os title should be identified")
	assert.Equal(t, "0.6.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestAlpineLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-alpine.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "alpine", di.Name, "os name should be identified")
	assert.Equal(t, "Alpine Linux v3.7", di.Title, "os title should be identified")
	assert.Equal(t, "3.7.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestAlpineEdgeLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-alpine-edge.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "alpine", di.Name, "os name should be identified")
	assert.Equal(t, "Alpine Linux edge", di.Title, "os title should be identified")
	assert.Equal(t, "edge", di.Version, "os version should be identified")
	assert.Equal(t, "3.13.0_alpha20201218", di.Build, "os build should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestWolfiLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-wolfi.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "wolfi", di.Name, "os name should be identified")
	assert.Equal(t, "Wolfi", di.Title, "os title should be identified")
	assert.Equal(t, "20230201", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestWizOSLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-wizos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "wizos", di.Name, "os name should be identified")
	assert.Equal(t, "WizOS", di.Title, "os title should be identified")
	assert.Equal(t, "1.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// BellSoft Alpaquita and BellSoft Hardened Containers are Alpine-lineage
// (ID_LIKE=alpine) but ship neither /etc/alpine-release nor an ID alpine's
// resolver recognizes, so before they were added they fell through to the
// generic resolver and carried no platform of their own.
func TestAlpaquitaLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-alpaquita.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "alpaquita", di.Name, "os name should be identified")
	assert.Equal(t, "BellSoft Alpaquita Linux Stream (glibc)", di.Title, "os title should be identified")
	assert.Equal(t, "stream", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestBellSoftHardenedContainersDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-bellsoft-hardened-containers.toml")
	assert.Nil(t, err, "was able to create the provider")

	// The hardened images are built on Alpaquita but are a product of their own,
	// with their own release line and advisory feed, so they must not be
	// reported as alpaquita.
	assert.Equal(t, "bellsoft-hardened-containers", di.Name, "os name should be identified")
	assert.Equal(t, "BellSoft Hardened Containers Stream (musl)", di.Title, "os title should be identified")
	assert.Equal(t, "stream", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// ALT Linux (BaseALT) ships /etc/redhat-release, /etc/fedora-release and
// /etc/system-release for compatibility, all carrying just "ALT Container" with
// no version and no distro name. Nothing claimed it, so it fell through to the
// generic resolver and container images were reported as "scratch".
func TestAltLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-altlinux-p10.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "altlinux", di.Name, "os name should be identified")
	assert.Equal(t, "ALT Container", di.Title, "os title should be identified")
	assert.Equal(t, "10", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// The name above is right even without a resolver of its own, because the
// generic fallback leaves a name that os-release already supplied. What it does
// not survive is a container image scan: an image whose platform was only
// claimed by the generic resolver is reported as "scratch", which is how ALT
// images were coming back.
func TestAltLinuxIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-altlinux-p10.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "ALT must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// Chainguard OS is the distribution behind Chainguard's production images. The
// free-tier images are Wolfi and resolve as wolfi; these are a platform of their
// own, with their own release line and advisory feed.
func TestChainguardDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-chainguard.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "chainguard", di.Name, "os name should be identified")
	assert.Equal(t, "Chainguard", di.Title, "os title should be identified")
	assert.Equal(t, "20230214", di.Version, "the release line is a date stamp, not a dotted version")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// The name above was already right without a resolver, because os-release
// supplies it and the generic fallback leaves it alone. What it does not
// survive is a container image scan, which is how Chainguard images are
// consumed: an image claimed only by the generic resolver is reported as
// "scratch", and "scratch" selects ScratchPkgManager, whose List() returns an
// empty slice and no error. A fully populated apk database then reports zero
// packages, and the scan looks clean rather than broken.
func TestChainguardIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-chainguard.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "Chainguard must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// MinimOS is the distribution behind the Minimus hardened container images.
func TestMinimosDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-minimos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "minimos", di.Name, "os name should be identified")
	assert.Equal(t, "MinimOS", di.Title, "os title should be identified")
	assert.Equal(t, "20241031", di.Version, "the release line is a date stamp, not a dotted version")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// As with Chainguard OS, the name survives without a resolver but a container
// image scan does not: an image claimed only by the generic resolver is
// reported as "scratch", and "scratch" reports zero packages from a populated
// apk database without erroring.
func TestMinimosIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-minimos.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "MinimOS must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// CleanStart OS is the distribution behind the CleanStart hardened container
// images.
func TestCleanstartDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-cleanstart.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "cleanstart", di.Name, "os name should be identified")
	assert.Equal(t, "CleanStart", di.Title, "os title should be identified")
	assert.Equal(t, "20241216", di.Version, "the release line is a date stamp, not a dotted version")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// Fails if the redhat family does not take a system whose release file has no
// number: Hummingbird then resolved as a generic linux system without the
// redhat family.
func TestHummingbirdDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-hummingbird.toml")
	require.NoError(t, err)

	assert.Equal(t, "hummingbird", di.Name)
	assert.Equal(t, "Hummingbird OS 20251124", di.Title)
	assert.Equal(t, "20251124", di.Version, "VERSION_ID is a date stamp")
	assert.Equal(t, "x86_64", di.Arch)
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)

	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-hummingbird.toml"))
	require.NoError(t, err)
	_, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved)
	assert.Equal(t, hummingbird, leaf)
}

func TestHasRedhatLineage(t *testing.T) {
	// Measured: quay.io/hummingbird/curl:8
	assert.True(t, hasRedhatLineage(map[string]string{"ID_LIKE": "fedora rhel"}))
	// Synthetic: other lineages; no target showed these here
	assert.True(t, hasRedhatLineage(map[string]string{"ID_LIKE": "rhel centos fedora"}))
	assert.False(t, hasRedhatLineage(map[string]string{"ID_LIKE": "debian"}))
	assert.False(t, hasRedhatLineage(map[string]string{"ID_LIKE": "rhelish"}))
	assert.False(t, hasRedhatLineage(map[string]string{}))
}

// Synthetic: an unparsable release file with no Red Hat lineage in os-release
// stays out of the redhat family, as before.
func TestUnparsableRedhatReleaseWithoutLineage(t *testing.T) {
	conn, err := mock.New(0, &inventory.Asset{}, mock.WithData(&mock.TomlData{
		Commands: map[string]*mock.Command{
			"uname -s": {Stdout: "Linux"},
			"uname -m": {Stdout: "x86_64"},
		},
		Files: map[string]*mock.MockFileData{
			"/etc/redhat-release": {Content: "Acme OS release\n"},
			"/etc/os-release":     {Content: "ID=acme\nNAME=\"Acme OS\"\nVERSION_ID=1\n"},
		},
	}))
	require.NoError(t, err)
	pf, _, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, conn)
	require.True(t, resolved)
	assert.Equal(t, "acme", pf.Name)
	assert.NotContains(t, pf.Family, "redhat")
}

// Fails if no resolver in the redhat family claims ID=sangoma: the family reads
// the release file, then the system resolved as generic linux without the
// redhat family.
func TestSangomaDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-sangoma-7.toml")
	require.NoError(t, err)

	assert.Equal(t, "sangoma", di.Name)
	assert.Equal(t, "Sangoma Linux 7 (Core)", di.Title)
	assert.Equal(t, "7.8.2003", di.Version, "the release file is more precise than VERSION_ID")
	assert.Equal(t, "x86_64", di.Arch)
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)

	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-sangoma-7.toml"))
	require.NoError(t, err)
	_, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved)
	assert.Equal(t, sangoma, leaf)
}

func TestCleanstartIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-cleanstart.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.Equal(t, cleanstart, leaf, "CleanStart OS must be claimed by its own resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// Docker Hardened Images report as dhi on both bases. The family is what tells
// them apart: the Debian images stay in the debian family for dpkg.
func TestDockerHardenedImagesDetector(t *testing.T) {
	tests := []struct {
		fixture string
		leaf    *PlatformResolver
		title   string
		version string
		family  []string
	}{
		{
			fixture: "./testdata/detect-dhi-debian13.toml",
			leaf:    dhiDebian,
			title:   "Docker Hardened Images/Debian GNU/Linux 13 (trixie)",
			version: "13",
			family:  []string{"debian", "linux", "unix", "os"},
		},
		{
			fixture: "./testdata/detect-dhi-alpine324.toml",
			leaf:    dhiAlpine,
			title:   "Docker Hardened Images/Alpine Linux v3.24",
			version: "3.24",
			family:  []string{"linux", "unix", "os"},
		},
		{
			// ID=alpine: before this resolver, the image reported as alpine
			fixture: "./testdata/detect-dhi-alpine323.toml",
			leaf:    dhiAlpine,
			title:   "Docker Hardened Images/Alpine Linux v3.23",
			version: "3.23",
			family:  []string{"linux", "unix", "os"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			di, err := detectPlatformFromMock(tt.fixture)
			require.NoError(t, err)
			assert.Equal(t, "dhi", di.Name)
			assert.Equal(t, tt.title, di.Title)
			assert.Equal(t, tt.version, di.Version)
			assert.Equal(t, "x86_64", di.Arch)
			assert.Equal(t, tt.family, di.Family)

			mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath(tt.fixture))
			require.NoError(t, err)
			_, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
			require.True(t, resolved)
			assert.Equal(t, tt.leaf, leaf)
		})
	}
}

func TestIsDockerHardenedImage(t *testing.T) {
	// Measured: the dhi.io fixtures above
	assert.True(t, isDockerHardenedImage(map[string]string{"ID": "dhi", "NAME": "Docker Hardened Images (Debian)"}))
	assert.True(t, isDockerHardenedImage(map[string]string{"ID": "alpine", "NAME": "Docker Hardened Images (Alpine)"}))
	// Synthetic: stock images; no DHI target showed these
	assert.False(t, isDockerHardenedImage(map[string]string{"ID": "alpine", "NAME": "Alpine Linux"}))
	assert.False(t, isDockerHardenedImage(map[string]string{"ID": "debian", "NAME": "Debian GNU/Linux"}))
	assert.False(t, isDockerHardenedImage(map[string]string{}))
}

func TestDhiBase(t *testing.T) {
	assert.True(t, dhiBase(map[string]string{"ID": "dhi", "ID_LIKE": "debian"}, "debian"))
	assert.True(t, dhiBase(map[string]string{"ID": "alpine"}, "alpine"))
	// Synthetic: ID_LIKE lists several bases, space-separated
	assert.True(t, dhiBase(map[string]string{"ID": "dhi", "ID_LIKE": "ubuntu debian"}, "debian"))
	assert.False(t, dhiBase(map[string]string{"ID": "dhi", "ID_LIKE": "alpine"}, "debian"))
	assert.False(t, dhiBase(map[string]string{"ID": "dhi", "ID_LIKE": "debianish"}, "debian"))
}

// Arch Linux ARM sets ID=archarm and reports as arch.
func TestArchArmDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-archarm.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "arch", di.Name, "Arch Linux ARM is arch, not a platform of its own")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family,
		"Arch Linux ARM belongs to the arch family")
}

// A container image whose platform is only claimed by the generic resolver is
// reported as "scratch", which is how Arch Linux ARM images were coming back -
// and an undetected platform takes the package manager with it, so `packages`
// errored on an image pacman happily lists.
func TestArchArmIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-archarm.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "Arch Linux ARM must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf))
}

// Manjaro ARM sets ID=manjaro-arm and reports as manjaro.
func TestManjaroArmDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-manjaro-arm.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "manjaro", di.Name, "Manjaro ARM is manjaro, not a platform of its own")
	assert.Equal(t, "24.03", di.Version, "os version should come from lsb")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family,
		"Manjaro ARM belongs to the arch family")
}

// A container image whose platform is only claimed by the generic resolver is
// reported as "scratch", which is how Manjaro ARM images were coming back.
func TestManjaroArmIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-manjaro-arm.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "Manjaro ARM must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf))
}

// Void Linux ships only /etc/os-release, with ID=void and no version of any
// kind (it is a rolling release). Nothing claimed it, so the generic resolver
// did, and container images were reported as "scratch" even though the image
// says exactly what it is.
func TestVoidLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-void.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "void", di.Name, "os name should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestVoidLinuxIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-void.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "Void must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// Clear Linux OS ships only /etc/os-release (a symlink to /usr/lib/os-release),
// carrying ID=clear-linux-os. Nothing claimed it, so the generic resolver did
// and container images were reported as "scratch".
func TestClearLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-clearlinux.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "clear-linux-os", di.Name, "os name should be identified")
	assert.Equal(t, "43630", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestClearLinuxIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-clearlinux.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "Clear Linux must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// A distribution with no resolver of its own is still claimed by the generic
// linux resolver, which leaves the name os-release supplied. Container images
// in that state were reported as "scratch", discarding an identity the image
// states outright. Reserve "scratch" for images that genuinely say nothing.
func TestOsReleaseNameSurvivesTheGenericResolver(t *testing.T) {
	for _, tc := range []struct {
		fixture string
		name    string
		version string
	}{
		{"detect-slackware.toml", "slackware", "15.0"},
		{"detect-deepin.toml", "deepin", "25"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/"+tc.fixture))
			require.NoError(t, err)

			pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
			require.True(t, resolved)
			assert.Equal(t, tc.name, pf.Name)
			assert.Equal(t, tc.version, pf.Version)
			assert.False(t, isUnidentifiedPlatform(pf, leaf),
				"os-release named this distribution, so a container image must not report scratch")
		})
	}
}

// An image that names nothing is still unidentified, and "scratch" stays the
// honest answer for it.
func TestImageWithNoOsReleaseStaysUnidentified(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-generic-linux.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved)
	assert.True(t, isUnidentifiedPlatform(pf, leaf),
		"nothing named this system, so it stays scratch")
}

func TestBusyboxLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-busybox.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "busybox", di.Name, "os name should be identified")
	assert.Equal(t, "BusyBox", di.Title, "os title should be identified")
	assert.Equal(t, "1.34.1", di.Version, "os version should not carry busybox's v prefix")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestPlcNextLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-plcnext.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "plcnext", di.Name, "os name should be identified")
	assert.Equal(t, "PLCnext", di.Title, "os title should be identified")
	assert.Equal(t, "23.0.0.65", di.Version, "os version should be identified")
	assert.Equal(t, "d755854b5b21ecb8dca26b0a560e6842a0c638d7", di.Build, "os build version should be identified")
	assert.Equal(t, "armv7l", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestWindows2016Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows2016.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Microsoft Windows Server 2016 Standard Evaluation", di.Title, "os title should be identified")
	assert.Equal(t, "14393", di.Version, "os version should be identified")
	assert.Equal(t, "64-bit", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"windows", "os"}, di.Family)
}

func TestWindows2019Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows2019.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows Server 2019 Datacenter", di.Title, "os title should be identified")
	assert.Equal(t, "17763", di.Version, "os version should be identified")
	assert.Equal(t, "6414", di.Build, "os build version should be identified")
	assert.Equal(t, "AMD64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"windows", "os"}, di.Family)
}

func TestWindows2022Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows2022.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows Server 2022 Datacenter", di.Title, "os title should be identified")
	assert.Equal(t, "20348", di.Version, "os version should be identified")
	assert.Equal(t, "2762", di.Build, "os build version should be identified")
	assert.Equal(t, "AMD64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"windows", "os"}, di.Family)
}

func TestWindows2025Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows2025.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows Server 2025 Datacenter", di.Title, "os title should be identified")
	assert.Equal(t, "26311", di.Version, "os version should be identified")
	assert.Equal(t, "5000", di.Build, "os build version should be identified")
	assert.Equal(t, "ARM64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"windows", "os"}, di.Family)
}

func TestAzureWindows2025Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-azure-windows2025.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows Server 2025 Datacenter Azure Edition", di.Title, "os title should be identified")
	assert.Equal(t, "26311", di.Version, "os version should be identified")
	assert.Equal(t, "5000", di.Build, "os build version should be identified")
	assert.Equal(t, "AMD64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"windows", "os"}, di.Family)
	assert.Equal(t, "ServerTurbine", di.Labels["windows.mondoo.com/edition-id"])
	assert.Equal(t, "false", di.Labels["windows.mondoo.com/hotpatch"])
}

func TestWindows11_24H2Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows11-24h2.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows 11 Enterprise LTSC", di.Title, "os title should be identified")
	assert.Equal(t, "26100", di.Version, "os version should be identified")
	assert.Equal(t, "3000", di.Build, "os build version should be identified")
	assert.Equal(t, "AMD64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"windows", "os"}, di.Family)
	assert.Equal(t, "1", di.Labels["windows.mondoo.com/product-type"])
	assert.Equal(t, "24H2", di.Labels["windows.mondoo.com/display-version"])
	assert.Equal(t, "false", di.Labels["windows.mondoo.com/hotpatch"])
}

func TestWindows11_24H2HotpatchDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows11-24h2-hotpatch.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows 11 Enterprise", di.Title, "os title should be identified")
	assert.Equal(t, "26100", di.Version, "os version should be identified")
	assert.Equal(t, "1", di.Labels["windows.mondoo.com/product-type"])
	assert.Equal(t, "true", di.Labels["windows.mondoo.com/hotpatch"])
}

func TestWindows11_24H2ProHotpatchDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windows11-24h2-pro-hotpatch.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "windows", di.Name, "os name should be identified")
	assert.Equal(t, "Windows 11 Pro", di.Title, "os title should be identified")
	assert.Equal(t, "26100", di.Version, "os version should be identified")
	assert.Equal(t, "1", di.Labels["windows.mondoo.com/product-type"])
	assert.Equal(t, "true", di.Labels["windows.mondoo.com/hotpatch"])
}

func TestPhoton1Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-photon1.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "photon", di.Name, "os name should be identified")
	assert.Equal(t, "VMware Photon/Linux", di.Title, "os title should be identified")
	assert.Equal(t, "1.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestPhoton2Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-photon2.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "photon", di.Name, "os name should be identified")
	assert.Equal(t, "VMware Photon OS/Linux", di.Title, "os title should be identified")
	assert.Equal(t, "2.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestPhoton3Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-photon3.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "photon", di.Name, "os name should be identified")
	assert.Equal(t, "VMware Photon OS/Linux", di.Title, "os title should be identified")
	assert.Equal(t, "3.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestMacOSsDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-macos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "macos", di.Name, "os name should be identified")
	assert.Equal(t, "Mac OS X", di.Title, "os title should be identified")
	assert.Equal(t, "10.14.5", di.Version, "os version should be identified")
	assert.Equal(t, "18F132", di.Build, "os build should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"darwin", "bsd", "unix", "os"}, di.Family)
}

// A darwin system whose system version property list is unreadable is still
// macOS: the details come from sw_vers instead of the property list.
func TestMacOSWithoutSystemVersionPlistDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-macos-no-plist.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "macos", di.Name, "os name should be identified")
	assert.Equal(t, "macOS", di.Title, "os title should be identified")
	assert.Equal(t, "15.5", di.Version, "os version should be identified")
	assert.Equal(t, "24F74", di.Build, "os build should be identified")
	assert.Equal(t, "arm64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"darwin", "bsd", "unix", "os"}, di.Family)
}

// A darwin system that reports neither sw_vers nor a system version property
// list is reported as macOS without a version, never as the kernel name.
func TestMacOSWithoutSwVersDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-darwin-bare.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "macos", di.Name, "os name should be identified")
	assert.Equal(t, "macOS", di.Title, "os title should be identified")
	assert.Empty(t, di.Version, "os version is unknown")
	assert.Equal(t, "arm64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"darwin", "bsd", "unix", "os"}, di.Family)
}

func TestBuildrootDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-buildroot.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "buildroot", di.Name, "os name should be identified")
	assert.Equal(t, "Buildroot 2019.02.9", di.Title, "os title should be identified")
	assert.Equal(t, "2019.02.9", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestSolaris11Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-solaris11.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "solaris", di.Name, "os name should be identified")
	assert.Equal(t, "Oracle Solaris", di.Title, "os title should be identified")
	assert.Equal(t, "11.1", di.Version, "os version should be identified")
	assert.Equal(t, "i86pc", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"unix", "os"}, di.Family)
}

// Solaris 11.4 ships an /etc/os-release, which used to make it a linux system:
// every resource gated on the linux family then took a Linux code path.
func TestSolaris114Detector(t *testing.T) {
	for _, tc := range []struct {
		name, fixture, arch string
	}{
		{"live host", "./testdata/detect-solaris114.toml", "i86pc"},
		// No uname to confirm SunOS: os-release is the only evidence.
		{"files only", "./testdata/detect-solaris114-files-only.toml", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			di, err := detectPlatformFromMock(tc.fixture)
			require.NoError(t, err)

			assert.Equal(t, "solaris", di.Name)
			assert.Equal(t, []string{"unix", "os"}, di.Family)
			assert.Equal(t, "Oracle Solaris 11.4", di.Title)
			assert.Equal(t, "11.4", di.Version)
			assert.Equal(t, "11.4.86.0.1.201.2", di.Build)
			assert.Equal(t, tc.arch, di.Arch)
			// The distro qualifier of package URLs reads these.
			assert.Equal(t, "solaris", di.Labels[LabelDistroID])
			assert.Equal(t, "sru", di.Labels["variant-id"])
		})
	}
}

// uname already proves the host is SunOS, so an unreadable /etc/release must
// still detect solaris - just without a title and version.
func TestSolarisDetectorWithoutReleaseFile(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-solaris11-no-release.toml")
	require.NoError(t, err, "platform is still detected without /etc/release")

	assert.Equal(t, "solaris", di.Name, "os name should be identified")
	assert.Equal(t, "i86pc", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"unix", "os"}, di.Family)
}

func TestAix72Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-aix72.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "aix", di.Name, "os name should be identified")
	assert.Equal(t, "AIX", di.Title, "os title should be identified")
	assert.Equal(t, "7.2", di.Version, "os version should be identified")
	assert.Equal(t, "powerpc", di.Arch, "os arch should be identified")
	assert.Equal(t, "7200-05-02-2114", di.Build, "os build should be identified")
	assert.Equal(t, []string{"unix", "os"}, di.Family)

	// hardware facts required to scope POWER-gated security advisories
	assert.Equal(t, "IBM,9009-42A", di.Labels[AixLabelSystemModel])
	assert.Equal(t, "PowerPC_POWER9", di.Labels[AixLabelProcessorType])
}

func TestAixDetectorWithoutHardwareFacts(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-aix71-no-hardware.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "aix", di.Name, "os name should be identified")
	assert.Equal(t, "7.1", di.Version, "os version should be identified")

	// uname -M and lsattr are unavailable here. The labels must stay absent rather
	// than be recorded as empty, so that consumers can tell "unknown" apart from a
	// value that genuinely does not match.
	_, hasModel := di.Labels[AixLabelSystemModel]
	assert.False(t, hasModel, "system model label should be absent")
	_, hasProcType := di.Labels[AixLabelProcessorType]
	assert.False(t, hasProcType, "processor type label should be absent")
}

func TestNetbsd8Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-netbsd8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "netbsd", di.Name, "os name should be identified")
	assert.Equal(t, "NetBSD", di.Title, "os title should be identified")
	assert.Equal(t, "8.0", di.Version, "os version should be identified")
	assert.Equal(t, "amd64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestFreebsd12Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-freebsd12.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "freebsd", di.Name, "os name should be identified")
	assert.Equal(t, "FreeBSD", di.Title, "os title should be identified")
	assert.Equal(t, "12.0-CURRENT", di.Version, "os version should be identified")
	assert.Equal(t, "amd64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestFreebsd14Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-freebsd14.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "freebsd", di.Name, "os name should be identified")
	assert.Equal(t, "FreeBSD", di.Title, "os title should be identified")
	assert.Equal(t, "14.3-RELEASE", di.Version, "os version should be identified")
	assert.Equal(t, "arm64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestFreebsd15Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-freebsd15.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "freebsd", di.Name, "os name should be identified")
	assert.Equal(t, "FreeBSD", di.Title, "os title should be identified")
	assert.Equal(t, "15.0-BETA4", di.Version, "os version should be identified")
	assert.Equal(t, "arm64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestOpenBsd6Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-openbsd6.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "openbsd", di.Name, "os name should be identified")
	assert.Equal(t, "OpenBSD", di.Title, "os title should be identified")
	assert.Equal(t, "6.7", di.Version, "os version should be identified")
	assert.Equal(t, "amd64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestOpenBsd7Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-openbsd7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "openbsd", di.Name, "os name should be identified")
	assert.Equal(t, "OpenBSD", di.Title, "os title should be identified")
	assert.Equal(t, "7.8", di.Version, "os version should be identified")
	assert.Equal(t, "arm64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestDragonFlyBsd5Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-dragonflybsd5.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "dragonflybsd", di.Name, "os name should be identified")
	assert.Equal(t, "DragonFly", di.Title, "os title should be identified")
	assert.Equal(t, "5.8-RELEASE", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"bsd", "unix", "os"}, di.Family)
}

func TestMint20Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-mint20.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "linuxmint", di.Name, "os name should be identified")
	assert.Equal(t, "Linux Mint 20", di.Title, "os title should be identified")
	assert.Equal(t, "20", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestGoogleCOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-google-cos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "cos", di.Name, "os name should be identified")
	assert.Equal(t, "Container-Optimized OS from Google", di.Title, "os title should be identified")
	assert.Equal(t, "97", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, "16919.103.16", di.Build, "os build should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// Asserting the name would pass either way: the generic fallback leaves
// whatever os-release said. Container images are what break.
func TestGoogleCOSIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-google-cos.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.NotEqual(t, defaultLinux, leaf, "cos must not be left to the generic linux resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

func TestGoogleCOSIsInPlatformCatalog(t *testing.T) {
	assert.Equal(t, []string{"os", "unix", "linux"}, osTree["cos"],
		"cos must carry a family chain for policy filters to match on")
}

func TestElementaryOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-elementary.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "elementary", di.Name, "os name should be identified")
	assert.Equal(t, "elementary OS 7 Horus", di.Title, "os title should be identified")
	assert.Equal(t, "7", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestOpenEulerDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-openeuler.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "openeuler", di.Name, "os name should be identified")
	assert.Equal(t, "openEuler 24.03 (LTS-SP2)", di.Title, "os title should be identified")
	assert.Equal(t, "24.03", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"euler", "linux", "unix", "os"}, di.Family)
}

func TestMageiaDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-mageia-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "mageia", di.Name, "os name should be identified")
	assert.Equal(t, "Mageia 9", di.Title, "os title should be identified")
	assert.Equal(t, "9", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestMXLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-mx.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "mx", di.Name, "os name should be identified")
	assert.Equal(t, "MX 23.2 Libretto", di.Title, "os title should be identified")
	assert.Equal(t, "23.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestZorinLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-zorin.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "zorin", di.Name, "os name should be identified")
	assert.Equal(t, "Zorin OS 16", di.Title, "os title should be identified")
	assert.Equal(t, "16", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestParrotLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-parrot.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "parrot", di.Name, "os name should be identified")
	assert.Equal(t, "Parrot OS 5.3 (Electro Ara)", di.Title, "os title should be identified")
	assert.Equal(t, "5.3", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestSteamOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-steamos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "steamos", di.Name, "os name should be identified")
	assert.Equal(t, "SteamOS", di.Title, "os title should be identified")
	assert.Equal(t, "3.7.16", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family)
}

func TestAzureLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-azurelinux.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "azurelinux", di.Name, "os name should be identified")
	assert.Equal(t, "Microsoft Azure Linux", di.Title, "os title should be identified")
	assert.Equal(t, "3.0", di.Version, "os version should be identified")
	assert.Equal(t, "3.0.20241005", di.Build, "os build should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// CBL-Mariner is Azure Linux under its pre-3.0 name and ships ID=mariner. It
// keeps reporting as "mariner" rather than being folded into "azurelinux",
// which would break anyone filtering on the name. Before it was wired into the
// azurelinux resolver it fell through to defaultLinux, which reads neither
// NAME nor VERSION, so title was the generic PRETTY_NAME and build was empty.
func TestMarinerDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-mariner.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "mariner", di.Name, "os name should be identified")
	assert.Equal(t, "Common Base Linux Mariner", di.Title, "os title should be identified")
	assert.Equal(t, "2.0", di.Version, "os version should be identified")
	assert.Equal(t, "2.0.20260304", di.Build, "os build should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestDetectorFlatcar(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-flatcar.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "flatcar", di.Name, "os name should be identified")
	assert.Equal(t, "Flatcar Container Linux by Kinvolk", di.Title, "os title should be identified")
	assert.Equal(t, "4459.0.0", di.Version, "os version should be identified")
	assert.Equal(t, "2025-09-12-2110", di.Build, "os build should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestDetectorTalos(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-talos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "talos", di.Name, "os name should be identified")
	assert.Equal(t, "Talos (v1.13.9)", di.Title, "os title should be identified")
	// VERSION_ID is v1.13.9 on this target; the vendor's "v" prefix is stripped
	// so version comparisons do not have to special-case Talos. The prefixed
	// string survives in Title, which is PRETTY_NAME verbatim.
	assert.Equal(t, "1.13.9", di.Version, "os version should have the v prefix stripped")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
	assert.Equal(t, map[string]string{"distro-id": "talos"}, di.Labels)
}

// Talos ships no shell, no package database and no sshd, so it is only ever
// reached as an image, a disk or a mounted filesystem. Nothing claimed
// ID=talos, so it fell to the generic resolver, and platform_resolver.go
// renames any container claimed only by that resolver to "scratch", which
// reports an empty package list with no error.
func TestTalosIsClaimedByItsOwnResolver(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-talos.toml"))
	require.NoError(t, err)

	pf, leaf, resolved := OperatingSystems.resolvePlatform(&inventory.Platform{}, mockConn)
	require.True(t, resolved, "platform should resolve")
	require.NotNil(t, leaf)

	assert.Equal(t, talos, leaf, "Talos must be claimed by its own resolver")
	assert.False(t, isUnidentifiedPlatform(pf, leaf),
		"a container image claimed only by the generic resolver is reported as scratch")
}

// Anolis OS, OpenCloudOS, deepin and openKylin all set an ID no resolver
// claimed, so detection fell to the generic resolver and every one of their
// container images was reported as "scratch": no family, and so no package
// manager and no findings.
//
// Each lands in a different place, and the family is the point: it is what
// selects rpm or dpkg further down.

func TestAnolisDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-anolis-8.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "anolis", di.Name, "os name should be identified")
	assert.Equal(t, "Anolis OS 8.8", di.Title, "os title should be identified")
	assert.Equal(t, "8.8", di.Version, "os version should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

// Alibaba Cloud Linux links /etc/centos-release to its own release file, so the
// centos resolver used to claim it and emit "alinux", a name not in the tree.
func TestAlibabaCloudLinux3Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-alinux-3.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "alinux", di.Name, "os name should be identified")
	assert.Equal(t, "Alibaba Cloud Linux 3.2104 U13.4 (OpenAnolis Edition)", di.Title, "os title should be identified")
	assert.Equal(t, "3", di.Version, "os version should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

// A host with no /etc/os-release still reaches the resolver with the title the
// redhat family parsed out of /etc/redhat-release.
func TestAlibabaCloudLinuxDetectFromReleaseTitle(t *testing.T) {
	name, _, err := ParseRhelVersion("Alibaba Cloud Linux release 3 (OpenAnolis Edition)")
	require.NoError(t, err)

	pf := &inventory.Platform{Title: name}
	detected, err := alinux.Detect(alinux, pf, nil)
	assert.NoError(t, err)
	assert.True(t, detected, "alinux should be detected from the release title")
	assert.Equal(t, "alinux", pf.Name, "os name should be set")
}

// OpenCloudOS ships no /etc/redhat-release, so the redhat family declines it
// before its children are consulted. It resolves as a platform of its own and
// packages.go names it to get the rpm package manager back.
func TestOpenCloudOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-opencloudos-9.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "opencloudos", di.Name, "os name should be identified")
	assert.Equal(t, "OpenCloudOS 9.0", di.Title, "os title should be identified")
	assert.Equal(t, "9.0", di.Version, "os version should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestDeepinDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-deepin-25.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "deepin", di.Name, "os name should be identified")
	assert.Equal(t, "Deepin 25", di.Title, "os title should be identified")
	assert.Equal(t, "25", di.Version, "os version should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestOpenKylinDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-openkylin-3.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "openkylin", di.Name, "os name should be identified")
	assert.Equal(t, "openKylin 3.0", di.Title, "os title should be identified")
	assert.Equal(t, "3.0", di.Version, "os version should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestEndeavourOSContainerDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-endeavouros.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "endeavouros", di.Name, "os name should be identified")
	assert.Equal(t, "EndeavourOS", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family)
}

func TestCumulusOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-cumulus.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "cumulus-linux", di.Name, "os name should be identified")
	assert.Equal(t, "Cumulus Linux", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "5.12.1", di.Version)
	assert.Equal(t, "5.12.1.0026", di.Build)
}

func TestNobaraDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-nobara.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "nobara", di.Name, "os name should be identified")
	assert.Equal(t, "Nobara Linux 40 (KDE Plasma)", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestHCEDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-hce-2.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "hce", di.Name, "os name should be identified")
	assert.Equal(t, "Huawei Cloud EulerOS 2.0 (x86_64)", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"euler", "linux", "unix", "os"}, di.Family)
}

func TestEulerOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-euleros-2.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "euleros", di.Name, "os name should be identified")
	assert.Equal(t, "EulerOS 2.0 (SP9x86_64)", di.Title, "os title should be identified")
	assert.Equal(t, "2.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"euler", "linux", "unix", "os"}, di.Family)
}

// Verify /etc/euleros-release overrides the title from /etc/os-release
func TestEulerOSDetector_withdifferentversion(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-euleros-2_v2.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "euleros", di.Name, "os name should be identified")
	assert.Equal(t, "EulerOS 2.0 (SP9x86_64)", di.Title, "os title should be identified")
	assert.Equal(t, "2.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"euler", "linux", "unix", "os"}, di.Family)
}

func TestGardenLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-gardenlinux.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "gardenlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Garden Linux 934.0", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "934.0", di.Version, "os version should be identified")
}

func TestGardenLinuxDetector_1877(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-gardenlinux_1877.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "gardenlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Garden Linux 1877.9", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "1877.9", di.Version, "os version should be identified")
}

func TestElxrDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-elxr-12.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "elxr", di.Name, "os name should be identified")
	assert.Equal(t, "eLxr 12 (aria)", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
	assert.Equal(t, "12", di.Version, "os version should be identified")
}

func TestCachyOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-cachyos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "cachyos", di.Name, "os name should be identified")
	assert.Equal(t, "CachyOS", di.Title, "os title should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"arch", "linux", "unix", "os"}, di.Family)
}

func TestTailsDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-tails.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "tails", di.Name, "os name should be identified")
	assert.Equal(t, "Tails", di.Title, "os title should be identified")
	assert.Equal(t, "6.11", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestKDENeonDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-kdeneon.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "neon", di.Name, "os name should be identified")
	assert.Equal(t, "KDE neon 6.2", di.Title, "os title should be identified")
	assert.Equal(t, "22.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestWindriver7Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-windriver7.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "wrlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Wind River Linux 7.0.0.2", di.Title, "os title should be identified")
	assert.Equal(t, "7.0.0.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestNetscoutHardenedOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-netscout-hardened-os.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "netscout-hardened-os", di.Name, "os name should be identified")
	assert.Equal(t, "NetScout Hardened OS", di.Title, "os title should be identified")
	assert.Equal(t, "20", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestQubesOSDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-qubes.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "qubes", di.Name, "os name should be identified")
	assert.Equal(t, "Qubes OS 4.2 (R4.2)", di.Title, "os title should be identified")
	assert.Equal(t, "4.2", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

// os-release does not require an ID field, and vendor firmware such as FRITZ!OS
// ships without one. The name is derived from NAME so the platform does not end
// up reported as "unknown".
func TestOSReleaseWithoutIDDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-fritzos.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "fritzos", di.Name, "os name should be derived from NAME")
	assert.Equal(t, "FRITZ!OS 8.03", di.Title, "os title should be identified")
	assert.Equal(t, "8.03", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// a linux system that carries no lsb or os-release information at all falls back
// to the generic-linux resolver name
func TestGenericLinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-generic-linux.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "generic-linux", di.Name, "os name should fall back to the generic name")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

// PRETTY_NAME is not used to derive a name, since it carries the version and
// would mint a new platform name for every release. Without an ID or a NAME the
// system falls back to generic-linux, keeping PRETTY_NAME as the title only.
func TestOSReleaseWithPrettyNameOnlyDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-linux-prettyname-only.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "generic-linux", di.Name, "os name should not be derived from PRETTY_NAME")
	assert.Equal(t, "Some Vendor Linux 1.2.3", di.Title, "os title should be identified")
	assert.Equal(t, "1.2.3", di.Version, "os version should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestSlugifyPlatformName(t *testing.T) {
	test := []struct {
		Val      string
		Expected string
	}{
		{Val: "FRITZ!OS", Expected: "fritzos"},
		{Val: "Buildroot", Expected: "buildroot"},
		{Val: "Generic Vendor Linux", Expected: "generic-vendor-linux"},
		{Val: "Debian GNU/Linux", Expected: "debian-gnulinux"},
		{Val: "", Expected: ""},
	}

	for i := range test {
		assert.Equal(t, test[i].Expected, slugifyPlatformName(test[i].Val), test[i].Val)
	}
}

// container images we cannot identify are reported as "scratch". The check keys
// off the resolver that matched, not the platform name, because a resolver does
// not always emit the name it is registered under.
func TestIsUnidentifiedPlatform(t *testing.T) {
	test := []struct {
		Name     string
		Leaf     *PlatformResolver
		Expected bool
	}{
		{Name: "", Leaf: nil, Expected: true},
		{Name: "generic-linux", Leaf: defaultLinux, Expected: true},
		// a name derived from os-release NAME still means we could not identify
		// the distribution, so container images stay "scratch"
		{Name: "fritzos", Leaf: defaultLinux, Expected: true},
		{Name: "ubuntu", Leaf: ubuntu, Expected: false},
		// the oracle resolver emits "oraclelinux", a name it is not registered
		// under. It must not be mistaken for an unidentified platform.
		{Name: "oraclelinux", Leaf: oracle, Expected: false},
		{Name: "alpine", Leaf: alpine, Expected: false},
	}

	for i := range test {
		pf := &inventory.Platform{Name: test[i].Name}
		assert.Equal(t, test[i].Expected, isUnidentifiedPlatform(pf, test[i].Leaf), test[i].Name)
	}
}

func TestRhel10Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-rhel-10.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "redhat", di.Name, "os name should be identified")
	assert.Equal(t, "Red Hat Enterprise Linux 10.0 (Coughlan)", di.Title, "os title should be identified")
	assert.Equal(t, "10.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

func TestAmazon2023LinuxDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-amzn-2023.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "amazonlinux", di.Name, "os name should be identified")
	assert.Equal(t, "Amazon Linux 2023.12.20260817", di.Title, "os title should be identified")
	assert.Equal(t, "2023", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"linux", "unix", "os"}, di.Family)
}

func TestDebian11Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian11.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 11 (bullseye)", di.Title, "os title should be identified")
	assert.Equal(t, "11.11", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebian12Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian12.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 12 (bookworm)", di.Title, "os title should be identified")
	assert.Equal(t, "12.15", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebian13Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian13.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "debian", di.Name, "os name should be identified")
	assert.Equal(t, "Debian GNU/Linux 13 (trixie)", di.Title, "os title should be identified")
	assert.Equal(t, "13.6", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

// ID=c2distro ID_LIKE=debian resolved as generic-linux in the linux family:
// packages, services, the CPE and every debian-family policy lost the lineage.
func TestDebianDerivativeKeepsTheFamily(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian-derivative.toml")
	require.NoError(t, err)
	assert.Equal(t, "c2distro", di.Name)
	assert.Equal(t, "7.1", di.Version)
	assert.Equal(t, "C2 Distro 7.1", di.Title)
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebianWithoutOsRelease(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian-no-osrelease.toml")
	require.NoError(t, err)
	assert.Equal(t, "debian", di.Name)
	assert.Equal(t, "6.0.10", di.Version)
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestDebianSidDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-debian-sid.toml")
	require.NoError(t, err)
	assert.Equal(t, "debian", di.Name)
	assert.Equal(t, "forky/sid", di.Version)
	assert.Equal(t, "forky", di.Build)
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu2404Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu2404.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 24.04.4 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "24.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestUbuntu2604Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-ubuntu2604.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "ubuntu", di.Name, "os name should be identified")
	assert.Equal(t, "Ubuntu 26.04 LTS", di.Title, "os title should be identified")
	assert.Equal(t, "26.04", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"debian", "linux", "unix", "os"}, di.Family)
}

func TestSles16Detector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-suse-sles-16.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "sles", di.Name, "os name should be identified")
	assert.Equal(t, "SUSE Linux Enterprise Server 16.0", di.Title, "os title should be identified")
	assert.Equal(t, "16.0", di.Version, "os version should be identified")
	assert.Equal(t, "x86_64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"suse", "linux", "unix", "os"}, di.Family)
}

// Fedora ELN's /etc/redhat-release reads "Fedora ELN 11", with no "release"
// keyword. The redhat family resolver treats an unparseable release file as
// "not a redhat host", so before this was handled ELN skipped the whole redhat
// subtree and landed in defaultLinux as name "eln" with no redhat family,
// which killed every resource gated on IsFamily("redhat").
func TestFedoraELNDetector(t *testing.T) {
	di, err := detectPlatformFromMock("./testdata/detect-fedora-eln.toml")
	assert.Nil(t, err, "was able to create the provider")

	assert.Equal(t, "fedora", di.Name, "os name should be identified")
	assert.Equal(t, "Fedora ELN 11", di.Title, "os title should be identified")
	assert.Equal(t, "11", di.Version, "os version should be identified")
	assert.Equal(t, "aarch64", di.Arch, "os arch should be identified")
	assert.Equal(t, []string{"redhat", "linux", "unix", "os"}, di.Family)
}

// A host container is built from an ordinary distribution but sees the host's
// os-release at /etc/bottlerocket-release. The platform stays the host's; the
// container's own distribution is available for naming its packages.
func TestBottlerocketHostContainerPlatform(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-bottlerocket-host-container.toml"))
	require.NoError(t, err)

	di, found := OperatingSystems.Resolve(mockConn)
	require.True(t, found)
	assert.Equal(t, "bottlerocket", di.Name)
	assert.Equal(t, "1.33.0", di.Version)

	cpf := BottlerocketHostContainerPlatform(mockConn)
	require.NotNil(t, cpf)
	assert.Equal(t, "amazonlinux", cpf.Name)
	assert.Equal(t, "2023", cpf.Version)
	assert.Equal(t, "amzn", cpf.Labels[LabelDistroID])
}

// On the host there is no /etc/bottlerocket-release (or it matches os-release).
func TestBottlerocketHostContainerPlatformNilOnHost(t *testing.T) {
	mockConn, err := mock.New(0, &inventory.Asset{}, mock.WithPath("./testdata/detect-bottlerocket-ebs.toml"))
	require.NoError(t, err)
	assert.Nil(t, BottlerocketHostContainerPlatform(mockConn))
}
