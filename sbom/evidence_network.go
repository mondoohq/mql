// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"errors"
	"net"
	"strconv"
	"strings"

	"github.com/CycloneDX/cyclonedx-go"
)

// propEvidenceNetwork carries one network service a package was observed on.
// CycloneDX has no network occurrence: evidence.occurrences.location is a
// file path, and a consumer would read <host>:<port>/<transport> as one. The
// property repeats, once per service.
const propEvidenceNetwork = "mondoo:evidence:network"

// NetworkService is the network service a package was observed on: the name or
// address it was reached through, the port and the transport.
type NetworkService struct {
	Host      string
	Port      int
	Transport string
}

// String formats the service as an EVIDENCE_TYPE_NETWORK value:
// `<host>:<port>/<transport>`, with an IPv6 address in brackets. Only tcp, udp
// and sctp parse back, the transports a port scan reports.
func (s NetworkService) String() string {
	transport := strings.ToLower(s.Transport)
	if transport == "" {
		transport = "tcp"
	}
	return net.JoinHostPort(s.Host, strconv.Itoa(s.Port)) + "/" + transport
}

// NewNetworkEvidence returns the evidence that a package was observed on a
// network service. The transport defaults to tcp.
func NewNetworkEvidence(host string, port int, transport string) *Evidence {
	return &Evidence{
		Type:  EvidenceType_EVIDENCE_TYPE_NETWORK,
		Value: NetworkService{Host: host, Port: port, Transport: transport}.String(),
	}
}

var errNetworkEvidence = errors.New("network evidence must be <host>:<port>/<transport>")

// ParseNetworkEvidence reads the value of an EVIDENCE_TYPE_NETWORK evidence. A
// value without a transport is tcp.
func ParseNetworkEvidence(value string) (NetworkService, error) {
	hostPort, transport, found := strings.Cut(value, "/")
	if !found {
		transport = "tcp"
	}
	transport = strings.ToLower(transport)
	switch transport {
	case "tcp", "udp", "sctp":
	default:
		return NetworkService{}, errNetworkEvidence
	}
	host, portStr, err := net.SplitHostPort(hostPort)
	if err != nil || host == "" {
		return NetworkService{}, errNetworkEvidence
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return NetworkService{}, errNetworkEvidence
	}
	return NetworkService{Host: host, Port: port, Transport: transport}, nil
}

// NetworkServices returns the network services a package was observed on, in
// evidence order. Values that do not parse are skipped.
func (p *Package) NetworkServices() []NetworkService {
	var out []NetworkService
	for _, e := range p.GetEvidenceList() {
		if e.GetType() != EvidenceType_EVIDENCE_TYPE_NETWORK {
			continue
		}
		if s, err := ParseNetworkEvidence(e.GetValue()); err == nil {
			out = append(out, s)
		}
	}
	return out
}

// networkEvidenceProperties renders a package's network evidence as CycloneDX
// properties, one per service, in evidence order.
func networkEvidenceProperties(pkg *Package) []cyclonedx.Property {
	var props []cyclonedx.Property
	for _, e := range pkg.GetEvidenceList() {
		if e.GetType() == EvidenceType_EVIDENCE_TYPE_NETWORK && e.GetValue() != "" {
			props = append(props, cyclonedx.Property{Name: propEvidenceNetwork, Value: e.GetValue()})
		}
	}
	return props
}

// networkEvidenceFromProperties restores what networkEvidenceProperties
// carried. A value that does not parse as a network service is dropped.
func networkEvidenceFromProperties(props *[]cyclonedx.Property) []*Evidence {
	if props == nil {
		return nil
	}
	var out []*Evidence
	for _, prop := range *props {
		if prop.Name != propEvidenceNetwork {
			continue
		}
		s, err := ParseNetworkEvidence(prop.Value)
		if err != nil {
			continue
		}
		out = append(out, &Evidence{Type: EvidenceType_EVIDENCE_TYPE_NETWORK, Value: s.String()})
	}
	return out
}

// networkEvidenceFromComment restores the network evidence an SPDX package
// comment states, one `mondoo:evidence:network: <service>` line per service.
// Other lines are left alone, and a value that does not parse is dropped.
func networkEvidenceFromComment(comment string) []*Evidence {
	var props []cyclonedx.Property
	for line := range strings.SplitSeq(comment, "\n") {
		name, value, ok := strings.Cut(line, ": ")
		if ok && strings.TrimSpace(name) == propEvidenceNetwork {
			props = append(props, cyclonedx.Property{Name: propEvidenceNetwork, Value: strings.TrimSpace(value)})
		}
	}
	return networkEvidenceFromProperties(&props)
}
