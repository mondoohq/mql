// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/Ullaakut/nmap/v3"
	"github.com/cockroachdb/errors"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/nmap/connection"
)

type mqlNmapHostInternal struct {
	lock sync.Mutex
}

type mqlNmapPortInternal struct {
	// certificatePEM is the server certificate the ssl-cert script read
	certificatePEM string
	// certificateErr is set when the script output could not be read
	certificateErr error
}

func initNmapHost(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if _, ok := args["name"]; !ok {
		// try to get the ip from the connection
		conn := runtime.Connection.(*connection.NmapConnection)
		if conn.Conf.Options != nil && conn.Conf.Options["search"] == "host" {
			args["name"] = llx.StringData(conn.Conf.Host)
		}
	}

	if _, ok := args["name"]; !ok {
		return nil, nil, errors.New("missing required argument 'name'")
	}

	return args, nil, nil
}

// hostScanName picks a single, scannable identifier for a host from its
// addresses. A host frequently reports more than one address (e.g. an IPv4
// address plus a MAC address on a local segment). We must not join them into
// one string, because the result is later handed back to nmap as a scan
// target and a comma-joined value is not a valid target. We prefer an IP
// address (IPv4, then IPv6) and fall back to the first non-empty address.
func hostScanName(addresses []nmap.Address) string {
	var ipv6, fallback string
	for _, addr := range addresses {
		if addr.Addr == "" {
			continue
		}
		switch addr.AddrType {
		case "ipv4":
			return addr.Addr
		case "ipv6":
			if ipv6 == "" {
				ipv6 = addr.Addr
			}
		default:
			if fallback == "" {
				fallback = addr.Addr
			}
		}
	}
	if ipv6 != "" {
		return ipv6
	}
	return fallback
}

func newMqlNmapHost(runtime *plugin.Runtime, host nmap.Host) (*mqlNmapHost, error) {
	name := hostScanName(host.Addresses)

	mqlNmapHostResource, err := CreateResource(runtime, "nmap.host", map[string]*llx.RawData{
		"__id": llx.StringData("nmap.host/" + name),
		"name": llx.StringData(name),
	})
	return mqlNmapHostResource.(*mqlNmapHost), err
}

func (r *mqlNmapHost) id() (string, error) {
	return "nmap.host/" + r.Name.Data, nil
}

func (r *mqlNmapHost) scan() error {
	r.lock.Lock()
	defer r.lock.Unlock()

	r.Distance = plugin.TValue[any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Os = plugin.TValue[any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.EndTime = plugin.TValue[*time.Time]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Comment = plugin.TValue[string]{Data: "", Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Trace = plugin.TValue[any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Addresses = plugin.TValue[[]any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Hostnames = plugin.TValue[[]any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.State = plugin.TValue[string]{Data: "", Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}
	r.Ports = plugin.TValue[[]any]{Data: nil, Error: nil, State: plugin.StateIsSet | plugin.StateIsNull}

	setError := func(err error) {
		r.Distance = plugin.TValue[any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Os = plugin.TValue[any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.EndTime = plugin.TValue[*time.Time]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Comment = plugin.TValue[string]{Data: "", Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Trace = plugin.TValue[any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Addresses = plugin.TValue[[]any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Hostnames = plugin.TValue[[]any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.State = plugin.TValue[string]{Data: "", Error: err, State: plugin.StateIsSet | plugin.StateIsNull}
		r.Ports = plugin.TValue[[]any]{Data: nil, Error: err, State: plugin.StateIsSet | plugin.StateIsNull}

	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	log.Info().Str("host", r.Name.Data).Str("id", r.MqlID()).Msg("Scanning host")

	// nmap -sT -sV -n --script ssl-cert --min-parallelism 100 -T4 [-p ports] <target>
	scanOpts := []nmap.Option{
		nmap.WithConnectScan(),           // -sT
		nmap.WithServiceInfo(),           // -sV
		nmap.WithDisabledDNSResolution(), // -n
		nmap.WithScripts("ssl-cert"),     // --script ssl-cert, only runs on TLS ports
		nmap.WithMinParallelism(100),
		nmap.WithTimingTemplate(nmap.TimingAggressive),
		nmap.WithTargets(r.Name.Data),
	}

	conn := r.MqlRuntime.Connection.(*connection.NmapConnection)
	if conn.Conf.Options != nil {
		if ports, ok := conn.Conf.Options["ports"]; ok && ports != "" {
			scanOpts = append(scanOpts, nmap.WithPorts(ports)) // -p
		}
	}

	scanner, err := nmap.NewScanner(
		ctx,
		scanOpts...,
	)
	if err != nil {
		setError(err)
		return errors.Wrap(err, "unable to create nmap scanner")
	}

	result, _, err := scanner.Run()
	if err != nil {
		setError(err)
		return errors.Wrap(err, "unable to create nmap scanner")
	}

	if len(result.Hosts) == 0 {
		return nil
	} else if len(result.Hosts) > 1 {
		err := errors.New("nmap scan returned more than one host")
		setError(err)
		return err
	}

	host := result.Hosts[0]
	id := r.Name.Data
	t := time.Time(host.EndTime)

	distance, err := convert.JsonToDict(host.Distance)
	if err == nil {
		r.Distance = plugin.TValue[any]{Data: distance, Error: nil, State: plugin.StateIsSet}
	}

	os, err := convert.JsonToDict(host.OS)
	if err == nil {
		r.Os = plugin.TValue[any]{Data: os, Error: nil, State: plugin.StateIsSet}
	}

	r.EndTime = plugin.TValue[*time.Time]{Data: &t, Error: nil, State: plugin.StateIsSet}
	r.Comment = plugin.TValue[string]{Data: host.Comment, Error: nil, State: plugin.StateIsSet}

	trace, err := convert.JsonToDict(host.Trace)
	if err == nil {
		r.Trace = plugin.TValue[any]{Data: trace, Error: nil, State: plugin.StateIsSet}
	}

	addresses, err := convert.JsonToDictSlice(host.Addresses)
	if err == nil {
		r.Addresses = plugin.TValue[[]any]{Data: addresses, Error: nil, State: plugin.StateIsSet}
	}

	hostnames, err := convert.JsonToDictSlice(host.Hostnames)
	if err == nil {
		r.Hostnames = plugin.TValue[[]any]{Data: hostnames, Error: nil, State: plugin.StateIsSet}
	}

	ports := make([]any, 0)
	for _, port := range host.Ports {
		r, err := newMqlNmapPort(r.MqlRuntime, id, port)
		if err != nil {
			return err
		}
		ports = append(ports, r)
	}

	if len(ports) > 0 {
		r.Ports = plugin.TValue[[]any]{Data: ports, Error: nil, State: plugin.StateIsSet}
	}

	r.State = plugin.TValue[string]{Data: host.Status.State, Error: nil, State: plugin.StateIsSet}

	return nil
}

func (r *mqlNmapHost) distance() (any, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) os() (any, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) endTime() (*time.Time, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) comment() (string, error) {
	return "", r.scan()
}

func (r *mqlNmapHost) trace() (any, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) addresses() ([]any, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) hostnames() ([]any, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) ports() ([]any, error) {
	return nil, r.scan()
}

func (r *mqlNmapHost) state() (string, error) {
	return "", r.scan()
}

func newMqlNmapPort(runtime *plugin.Runtime, id string, port nmap.Port) (*mqlNmapPort, error) {
	mqlPort, err := CreateResource(runtime, "nmap.port", map[string]*llx.RawData{
		"__id":     llx.StringData("nmap.port/" + id + "/" + strconv.Itoa(int(port.ID))),
		"port":     llx.IntData(int64(port.ID)),
		"service":  llx.StringData(port.Service.Name),
		"method":   llx.StringData(port.Service.Method),
		"protocol": llx.StringData(port.Protocol),
		"product":  llx.StringData(port.Service.Product),
		"version":  llx.StringData(port.Service.Version),
		"state":    llx.StringData(port.State.State),
		"tunnel":   llx.StringData(port.Service.Tunnel),
	})
	if err != nil {
		return nil, err
	}
	p := mqlPort.(*mqlNmapPort)
	p.certificatePEM, p.certificateErr = sslCertPEM(port.Scripts)
	return p, nil
}

// sslCertPEM returns the PEM certificate that the ssl-cert script reported
// for a port, or an empty string when the script did not run or found no
// certificate. The SDK keeps script elements as raw inner XML, so the value
// still carries XML character references (`&#45;`, `&#xa;`) that are
// decoded here.
func sslCertPEM(scripts []nmap.Script) (string, error) {
	for _, script := range scripts {
		if script.ID != "ssl-cert" {
			continue
		}
		for _, elem := range script.Elements {
			if elem.Key != "pem" {
				continue
			}
			var text struct {
				Value string `xml:",chardata"`
			}
			if err := xml.Unmarshal([]byte("<pem>"+elem.Value+"</pem>"), &text); err != nil {
				return "", fmt.Errorf("unable to read the ssl-cert script output: %w", err)
			}
			return text.Value, nil
		}
	}
	return "", nil
}

func (r *mqlNmapPort) certificate() (plugin.Resource, error) {
	if r.certificateErr != nil {
		return nil, llx.MalformedData(r.certificateErr)
	}
	if r.certificatePEM == "" {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	if block, _ := pem.Decode([]byte(r.certificatePEM)); block == nil {
		return nil, llx.MalformedData(errors.New("the ssl-cert script reported a certificate that is not PEM"))
	}

	certs, err := r.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(r.certificatePEM),
	})
	if err != nil {
		return nil, err
	}
	list, err := r.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	if len(items) == 0 {
		r.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	cert, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate resource type")
	}
	return cert, nil
}
