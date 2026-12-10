// Copyright Mondoo, Inc. 2026
// SPDX-License-Identifier: BUSL-1.1

package sbom

import (
	"errors"
	"net"
	"strconv"
	"strings"
)

// NetworkService is the network service a package was observed on: the name or
// address it was reached through, the port and the transport.
type NetworkService struct {
	Host      string
	Port      int
	Transport string
}

// String formats the service as an EVIDENCE_TYPE_NETWORK value:
// `<host>:<port>/<transport>`, with an IPv6 address in brackets.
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
	if transport != "tcp" && transport != "udp" {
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
