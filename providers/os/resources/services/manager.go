// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package services

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"

	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/detector"
)

type Service struct {
	Name        string
	Description string
	State       State
	Type        string
	Installed   bool
	Running     bool
	Enabled     bool
	Masked      bool
	Static      bool
	Path        string
	// Pid is the process launchd reports for a running job, 0 when it runs
	// none. Set by the launchd manager only.
	Pid int64
	// ControlGroup is the control group systemd keeps the unit's processes
	// in, empty when it keeps none. Only systemctl show reports it, which
	// hasControlGroup records.
	ControlGroup    string
	hasControlGroup bool

	// needsIsEnabled is set while systemctl has reported the unit-file state
	// as "bad" or "generated", which says nothing about whether the service
	// is enabled.
	needsIsEnabled bool
}

type State string

const (
	ServiceContinuePending State = "ServiceContinuePending"
	ServicePausePending    State = "ServicePausePending"
	ServicePaused          State = "ServicePaused"
	ServiceRunning         State = "ServiceRunning"
	ServiceStartPending    State = "ServiceStartPending"
	ServiceStopPending     State = "ServiceStopPending"
	ServiceStopped         State = "ServiceStopped"
	ServiceUnknown         State = "ServiceUnknown"
)

type OSServiceManager interface {
	Name() string
	List() ([]*Service, error)
	Get(name string) (*Service, error)
}

type serviceListLoader func() ([]*Service, error)

var ErrServiceNotFound = errors.New("service not found")

func NormalizeServiceLookupName(name string) string {
	return strings.TrimSuffix(name, ".service")
}

func serviceNotFound(name string) error {
	return fmt.Errorf("%w: %s", ErrServiceNotFound, name)
}

// ServiceFinder returns the service that name refers to in services, which a
// manager's List returned, or an error wrapping ErrServiceNotFound.
type ServiceFinder func(services []*Service, name string) (*Service, error)

// ListFinder returns how to find one service in osm's List when osm's Get
// lists every service to answer, so that a caller looking up several services
// lists them once rather than once per name. It returns nil for a manager that
// looks a single service up on its own: systemd when it is the running init,
// and Windows, whose callers search the list themselves.
func ListFinder(osm OSServiceManager) ServiceFinder {
	switch m := osm.(type) {
	case *SystemDServiceManager:
		// When systemd does not answer show (installed but not the running
		// init, as in a container), Get lists the unit files instead.
		if m.systemdAnswering() {
			return nil
		}
		return FindService
	case *SolarisSmfServiceManager:
		return FindSmfService
	case *SystemdFSServiceManager, *SysVServiceManager, *UpstartServiceManager,
		*LaunchDServiceManager, *BsdInitServiceManager, *OpenBsdRcctlServiceManager,
		*NetBsdServiceManager, *AixServiceManager, *OpenrcServiceManager:
		return FindService
	}
	return nil
}

func getServiceFromList(name string, load serviceListLoader) (*Service, error) {
	services, err := load()
	if err != nil {
		return nil, err
	}

	return FindService(services, name)
}

type noopOsServiceManager struct{}

func (n *noopOsServiceManager) Name() string {
	return "none"
}

func (n *noopOsServiceManager) List() ([]*Service, error) {
	return nil, nil
}

func (n *noopOsServiceManager) Get(name string) (*Service, error) {
	return nil, serviceNotFound(name)
}

var amazonlinux1version = regexp.MustCompile(`^201\d`)

// initSystemPaths are the on-disk traces of an init system, in the order they
// are probed. /sbin/init alone is not enough to go on: Debian, Ubuntu, Fedora,
// openSUSE and Amazon Linux all ship systemd unit files in their images without
// shipping /sbin/init, and probing only that path put every one of them on the
// noop manager, which reports an empty service list rather than saying it could
// not look. A scan of such a target answered "no services" about a system whose
// units were sitting on disk unread.
var initSystemPaths = []string{
	"/sbin/init",
	// systemd, both the binary and the unit trees. The usr-merged and
	// non-merged layouts are both listed because /lib is only a symlink to
	// /usr/lib on some of them.
	"/usr/lib/systemd/systemd",
	"/lib/systemd/systemd",
	"/usr/lib/systemd/system",
	"/lib/systemd/system",
	"/etc/systemd/system",
}

// hasInitSystem reports whether the target carries any init system this package
// knows how to read. It is deliberately a presence check rather than a decision
// about which manager applies: that choice belongs to the switch in
// ResolveManager, which keys off the platform.
func hasInitSystem(conn shared.Connection) bool {
	for _, path := range initSystemPaths {
		if _, err := conn.FileInfo(path); err == nil {
			return true
		}
	}
	return false
}

// systemdBooted reports whether systemd is the running init, the check
// sd_booted(3) makes: systemd creates the /run/systemd/system directory at boot.
func systemdBooted(conn shared.Connection) bool {
	fi, err := conn.FileInfo("/run/systemd/system")
	return err == nil && fi.Mode.IsDir()
}

func ResolveManager(conn shared.Connection) (OSServiceManager, error) {
	var osm OSServiceManager

	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return nil, errors.New("cannot find OS information for package detection")
	}

	// Nothing on the target names an init system, so there are no managed
	// services to report. This happens in containers.
	useNoopInit := asset.Platform.IsFamily("linux") && !hasInitSystem(conn)

	switch {
	case useNoopInit:
		osm = &noopOsServiceManager{}
	case asset.Platform.Name == "amazonlinux":
		if amazonlinux1version.MatchString(asset.Platform.Version) {
			osm = &UpstartServiceManager{SysVServiceManager{conn: conn}}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	// Alibaba Cloud Linux numbers its releases 2 and 3, which the redhat branch
	// below would read as pre-systemd RHEL majors and hand to upstart. Every
	// release of it runs systemd.
	case asset.Platform.Name == "alinux":
		osm = ResolveSystemdServiceManager(conn)
	// NOTE: we need to check fedora before rhel family, since its also rhel family
	case asset.Platform.Name == "fedora":
		rv := detector.ParseOsVersion(asset.Platform.Version)
		v, err := rv.MajorAtoi()
		if err != nil {
			return nil, errors.New("unknown fedora version: " + asset.Platform.Version)
		}

		if v < 15 {
			// upstart is only used since fedora 11 but we do not support those older versions
			osm = &UpstartServiceManager{SysVServiceManager{conn: conn}}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	case asset.Platform.IsFamily("redhat"):
		rv := detector.ParseOsVersion(asset.Platform.Version)
		v, err := rv.MajorAtoi()
		if err != nil {
			return nil, errors.New("unknown redhat version: " + asset.Platform.Version)
		}
		if v < 7 {
			osm = &UpstartServiceManager{SysVServiceManager{conn: conn}}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	// MX Linux installs both sysvinit and systemd and boots sysvinit unless
	// systemd is picked at the boot menu. SysV needs commands to list
	// services, so without them read the systemd units, the only ones on disk.
	case asset.Platform.Name == "mx":
		if !systemdBooted(conn) && conn.Capabilities().Has(shared.Capability_RunCommand) {
			osm = &SysVServiceManager{conn: conn}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	case asset.Platform.Name == "ubuntu" || asset.Platform.Name == "linuxmint" || asset.Platform.Name == "pop":
		rv := detector.ParseOsVersion(asset.Platform.Version)
		v, err := rv.MajorAtoi()
		if err != nil {
			return nil, errors.New("unknown ubuntu version: " + asset.Platform.Version)
		}

		if v < 15 {
			osm = &UpstartServiceManager{SysVServiceManager{conn: conn}}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	case asset.Platform.Name == "debian":
		rv := detector.ParseOsVersion(asset.Platform.Version)
		v, err := rv.MajorAtoi()
		if err != nil {
			// testing and sid carry "<codename>/sid" rather than a number;
			// both are later than any numbered release
			if !strings.HasSuffix(asset.Platform.Version, "/sid") {
				return nil, errors.New("unknown debian version: " + asset.Platform.Version)
			}
			v = math.MaxInt
		}

		if v < 7 {
			osm = &SysVServiceManager{conn: conn}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	case asset.Platform.Name == "suse-microos" || asset.Platform.Name == "opensuse-microos" || asset.Platform.Name == "opensuse-leap-micro": // suse family but uses a different version scheme
		osm = ResolveSystemdServiceManager(conn)
	case asset.Platform.IsFamily("suse"):
		rv := detector.ParseOsVersion(asset.Platform.Version)
		v, err := rv.MajorAtoi()
		if err != nil {
			return nil, errors.New("unknown suse version: " + asset.Platform.Version)
		}

		// NOTE: opensuse-tumbleweed uses version numbers like 20200622
		if v < 12 {
			osm = &SysVServiceManager{conn: conn}
		} else {
			osm = ResolveSystemdServiceManager(conn)
		}
	case asset.Platform.IsFamily("darwin"): // "macos", "darwin"
		osm = &LaunchDServiceManager{conn: conn}
	case asset.Platform.Name == "freebsd":
		osm = &BsdInitServiceManager{conn: conn, checkStatus: true}
	case asset.Platform.Name == "dragonflybsd":
		osm = &BsdInitServiceManager{conn: conn}
	case asset.Platform.Name == "netbsd":
		osm = &NetBsdServiceManager{conn: conn}
	case asset.Platform.Name == "openbsd":
		osm = &OpenBsdRcctlServiceManager{conn: conn}
	case asset.Platform.Name == "windows":
		osm = &WindowsServiceManager{conn: conn}
	// wizos and alpaquita are Alpine-based and use OpenRC. BellSoft Hardened
	// Containers are deliberately left out: they are container images with no
	// init system and no service manager to query.
	case asset.Platform.Name == "alpine" || asset.Platform.Name == "wizos" || asset.Platform.Name == "alpaquita":
		osm = &OpenrcServiceManager{conn: conn}
	case asset.Platform.Name == "gentoo":
		osm = &OpenrcServiceManager{conn: conn}
	case asset.Platform.Name == "aix":
		osm = &AixServiceManager{conn: conn}
	case asset.Platform.Name == "solaris":
		osm = &SolarisSmfServiceManager{conn: conn}
	case asset.Platform.IsFamily("linux"): // fallback for other linux distros which we assume are systemd
		osm = ResolveSystemdServiceManager(conn)
	}

	if osm == nil {
		return nil, errors.New("could not detect suitable service manager for platform: " + asset.Platform.Name)
	}

	return osm, nil
}

func FindService(services []*Service, name string) (*Service, error) {
	lookupName := NormalizeServiceLookupName(name)

	for i := range services {
		service := services[i]
		if service.Name == lookupName {
			return service, nil
		}
	}

	return nil, serviceNotFound(name)
}

// FindWindowsService is FindService for Windows, where the service control
// manager treats service names case-insensitively: `winrm` is the WinRM
// service. An exact match wins; otherwise the first case-insensitive match is
// returned, under its canonical name.
func FindWindowsService(services []*Service, name string) (*Service, error) {
	if svc, err := FindService(services, name); err == nil {
		return svc, nil
	}
	lookupName := NormalizeServiceLookupName(name)
	for i := range services {
		if strings.EqualFold(services[i].Name, lookupName) {
			return services[i], nil
		}
	}
	return nil, serviceNotFound(name)
}
