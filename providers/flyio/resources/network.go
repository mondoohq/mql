// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/flyio/connection"
	"go.mondoo.com/mql/types"
)

// --- IP addresses ----------------------------------------------------------

type ipAddressRecord struct {
	ID          string  `json:"id"`
	Address     string  `json:"address"`
	Type        string  `json:"type"`
	Region      *string `json:"region"`
	CreatedAt   string  `json:"createdAt"`
	ServiceName *string `json:"serviceName"`
	Network     *struct {
		Name string `json:"name"`
	} `json:"network"`
}

const ipAddressFields = `nodes { id address type region createdAt serviceName network { name } }
      pageInfo { hasNextPage endCursor }`

// ipAddressesQuery reads the further pages of an app's IP addresses, when the
// first page that came with appNetworkQuery was full.
const ipAddressesQuery = `query($name: String!, $after: String) {
  app(name: $name) {
    ipAddresses(first: 100, after: $after) {
      ` + ipAddressFields + `
    }
  }
}`

type ipAddressConnection struct {
	Nodes    []ipAddressRecord   `json:"nodes"`
	PageInfo connection.PageInfo `json:"pageInfo"`
}

type certificateConnection struct {
	Nodes    []certificateRecord `json:"nodes"`
	PageInfo connection.PageInfo `json:"pageInfo"`
}

// appNetworkQuery reads an app's shared IPv4 address and the first pages of
// its IP addresses and certificates in one request, so `isPublic`,
// `ipAddresses`, `sharedIpAddress` and `certificates` cost one call per app.
const appNetworkQuery = `query($name: String!) {
  app(name: $name) {
    sharedIpAddress
    ipAddresses(first: 100) {
      ` + ipAddressFields + `
    }
    certificates(first: 100) {
      ` + certificateFields + `
    }
  }
}`

// appNetwork is the network data of one app. It keeps only the decoded
// records the resources are built from.
type appNetwork struct {
	sharedIPAddress *string
	ipAddresses     []ipAddressRecord
	certificates    []certificateRecord
}

func fetchAppNetwork(ctx context.Context, conn *connection.FlyioConnection, name string) (*appNetwork, error) {
	var data struct {
		App *struct {
			SharedIPAddress *string               `json:"sharedIpAddress"`
			IPAddresses     ipAddressConnection   `json:"ipAddresses"`
			Certificates    certificateConnection `json:"certificates"`
		} `json:"app"`
	}
	if err := conn.GraphQL(ctx, appNetworkQuery, map[string]any{"name": name}, &data); err != nil {
		return nil, err
	}
	if data.App == nil {
		return nil, fmt.Errorf("fly.io app %q not found", name)
	}
	out := &appNetwork{
		sharedIPAddress: data.App.SharedIPAddress,
		ipAddresses:     data.App.IPAddresses.Nodes,
		certificates:    data.App.Certificates.Nodes,
	}

	if info := data.App.IPAddresses.PageInfo; info.HasNextPage && info.EndCursor != "" {
		more, err := connection.GraphQLPaged(ctx, conn, ipAddressesQuery, map[string]any{"name": name, "after": info.EndCursor},
			func(d *struct {
				App *struct {
					IPAddresses ipAddressConnection `json:"ipAddresses"`
				} `json:"app"`
			}) ([]ipAddressRecord, *connection.PageInfo, error) {
				if d.App == nil {
					return nil, nil, fmt.Errorf("fly.io app %q not found", name)
				}
				return d.App.IPAddresses.Nodes, &d.App.IPAddresses.PageInfo, nil
			})
		if err != nil {
			return nil, err
		}
		out.ipAddresses = append(out.ipAddresses, more...)
	}

	if info := data.App.Certificates.PageInfo; info.HasNextPage && info.EndCursor != "" {
		more, err := connection.GraphQLPaged(ctx, conn, certificatesQuery, map[string]any{"name": name, "after": info.EndCursor},
			func(d *struct {
				App *struct {
					Certificates certificateConnection `json:"certificates"`
				} `json:"app"`
			}) ([]certificateRecord, *connection.PageInfo, error) {
				if d.App == nil {
					return nil, nil, fmt.Errorf("fly.io app %q not found", name)
				}
				return d.App.Certificates.Nodes, &d.App.Certificates.PageInfo, nil
			})
		if err != nil {
			return nil, err
		}
		out.certificates = append(out.certificates, more...)
	}

	// Each certificate's issued list beyond its first page.
	for i := range out.certificates {
		issued, err := allIssued(ctx, conn, name, out.certificates[i])
		if err != nil {
			return nil, err
		}
		out.certificates[i].Issued.Nodes = issued
		out.certificates[i].Issued.PageInfo = connection.PageInfo{}
	}
	return out, nil
}

func loadAppNetwork(runtime *plugin.Runtime, name string) (*appNetwork, error) {
	conn := flyConn(runtime)
	return connection.Memoized(conn, "appNetwork/"+name, func() (*appNetwork, error) {
		n, err := fetchAppNetwork(context.Background(), conn, name)
		if err != nil {
			return nil, connection.Classify(err)
		}
		return n, nil
	})
}

// isPublicIPType reports whether an address of the given IPAddressType is
// reachable from the internet. Only private_v6 (Flycast) is not; an unknown
// type counts as public so a new kind of address fails safe.
func isPublicIPType(t string) bool {
	return t != "private_v6"
}

type mqlFlyioIpAddressInternal struct {
	appName string
}

func (a *mqlFlyioApp) ipAddresses() ([]any, error) {
	name := a.Name.Data
	network, err := loadAppNetwork(a.MqlRuntime, name)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(network.ipAddresses))
	for _, rec := range network.ipAddresses {
		network := ""
		if rec.Network != nil {
			network = rec.Network.Name
		}
		res, err := CreateResource(a.MqlRuntime, "flyio.ipAddress", map[string]*llx.RawData{
			"__id":        llx.StringData("flyio.ipAddress/" + rec.ID),
			"id":          llx.StringData(rec.ID),
			"address":     llx.StringData(rec.Address),
			"type":        llx.StringData(rec.Type),
			"region":      llx.StringDataPtr(rec.Region),
			"createdAt":   llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"network":     llx.StringData(network),
			"serviceName": llx.StringDataPtr(rec.ServiceName),
			"isPublic":    llx.BoolData(isPublicIPType(rec.Type)),
		})
		if err != nil {
			return nil, err
		}
		ip := res.(*mqlFlyioIpAddress)
		ip.appName = name
		out = append(out, ip)
	}
	return out, nil
}

func (i *mqlFlyioIpAddress) app() (*mqlFlyioApp, error) {
	return appByName(i.MqlRuntime, i.appName)
}

func (a *mqlFlyioApp) sharedIpAddress() (string, error) {
	network, err := loadAppNetwork(a.MqlRuntime, a.Name.Data)
	if err != nil {
		return "", err
	}
	if network.sharedIPAddress == nil || *network.sharedIPAddress == "" {
		a.SharedIpAddress.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return *network.sharedIPAddress, nil
}

// isPublic reports whether the app can be reached from the internet: it has a
// shared public IPv4 address, or a public address in its IP address list.
func (a *mqlFlyioApp) isPublic() (bool, error) {
	shared := a.GetSharedIpAddress()
	if shared.Error != nil {
		return false, shared.Error
	}
	if !shared.IsNull() && shared.Data != "" {
		return true, nil
	}
	ips := a.GetIpAddresses()
	if ips.Error != nil {
		return false, ips.Error
	}
	for _, x := range ips.Data {
		if ip, ok := x.(*mqlFlyioIpAddress); ok && ip.IsPublic.Data {
			return true, nil
		}
	}
	return false, nil
}

// --- certificates ----------------------------------------------------------

type certificateRecord struct {
	ID                        string           `json:"id"`
	Hostname                  string           `json:"hostname"`
	CreatedAt                 string           `json:"createdAt"`
	ClientStatus              string           `json:"clientStatus"`
	IsConfigured              bool             `json:"isConfigured"`
	Check                     bool             `json:"check"`
	IsAcmeDNSConfigured       bool             `json:"isAcmeDnsConfigured"`
	IsAcmeALPNConfigured      bool             `json:"isAcmeAlpnConfigured"`
	IsAcmeHTTPConfigured      bool             `json:"isAcmeHttpConfigured"`
	IsApex                    bool             `json:"isApex"`
	IsWildcard                bool             `json:"isWildcard"`
	CertificateAuthority      *string          `json:"certificateAuthority"`
	Source                    *string          `json:"source"`
	DNSProvider               *string          `json:"dnsProvider"`
	DNSValidationHostname     string           `json:"dnsValidationHostname"`
	DNSValidationTarget       string           `json:"dnsValidationTarget"`
	DNSValidationInstructions string           `json:"dnsValidationInstructions"`
	Issued                    issuedConnection `json:"issued"`
}

type issuedConnection struct {
	Nodes    []issuedCertificate `json:"nodes"`
	PageInfo connection.PageInfo `json:"pageInfo"`
}

type issuedCertificate struct {
	Type      string `json:"type"`
	ExpiresAt string `json:"expiresAt"`
}

// The issued connection excludes expired certificates by default, so a renewed
// certificate's predecessor does not count toward expiresAt.
const certificateFields = `nodes {
        id hostname createdAt clientStatus isConfigured check
        isAcmeDnsConfigured isAcmeAlpnConfigured isAcmeHttpConfigured
        isApex isWildcard certificateAuthority source dnsProvider
        dnsValidationHostname dnsValidationTarget dnsValidationInstructions
        issued(first: 100) { nodes { type expiresAt } pageInfo { hasNextPage endCursor } }
      }
      pageInfo { hasNextPage endCursor }`

// certificatesQuery reads the further pages of an app's certificates, when the
// first page that came with appNetworkQuery was full.
const certificatesQuery = `query($name: String!, $after: String) {
  app(name: $name) {
    certificates(first: 100, after: $after) {
      ` + certificateFields + `
    }
  }
}`

// issuedPageQuery reads the further pages of one certificate's issued
// connection, when the first page that came with the certificate list was full.
const issuedPageQuery = `query($name: String!, $hostname: String!, $after: String) {
  app(name: $name) {
    certificate(hostname: $hostname) {
      issued(first: 100, after: $after) {
        nodes { type expiresAt }
        pageInfo { hasNextPage endCursor }
      }
    }
  }
}`

// allIssued returns every issued certificate of rec, following the issued
// connection past the first page.
func allIssued(ctx context.Context, conn *connection.FlyioConnection, appName string, rec certificateRecord) ([]issuedCertificate, error) {
	issued := rec.Issued.Nodes
	info := rec.Issued.PageInfo
	if !info.HasNextPage || info.EndCursor == "" {
		return issued, nil
	}
	more, err := connection.GraphQLPaged(ctx, conn, issuedPageQuery,
		map[string]any{"name": appName, "hostname": rec.Hostname, "after": info.EndCursor},
		func(d *struct {
			App *struct {
				Certificate *struct {
					Issued struct {
						Nodes    []issuedCertificate `json:"nodes"`
						PageInfo connection.PageInfo `json:"pageInfo"`
					} `json:"issued"`
				} `json:"certificate"`
			} `json:"app"`
		}) ([]issuedCertificate, *connection.PageInfo, error) {
			if d.App == nil || d.App.Certificate == nil {
				return nil, nil, fmt.Errorf("fly.io certificate %q of app %q not found", rec.Hostname, appName)
			}
			return d.App.Certificate.Issued.Nodes, &d.App.Certificate.Issued.PageInfo, nil
		})
	if err != nil {
		return nil, err
	}
	return append(issued, more...), nil
}

// issuedToDicts renders the issued certificates, with each expiry normalized to
// RFC 3339 in UTC and null when it is absent or unreadable.
func issuedToDicts(issued []issuedCertificate) []any {
	out := make([]any, 0, len(issued))
	for _, c := range issued {
		var expiresAt any
		if t := parseTime(c.ExpiresAt); t != nil {
			expiresAt = t.UTC().Format(time.RFC3339)
		}
		out = append(out, map[string]any{"type": c.Type, "expiresAt": expiresAt})
	}
	return out
}

// earliestExpiry returns the earliest expiry among the issued certificates, or
// nil when none has a readable expiry.
func earliestExpiry(issued []issuedCertificate) *time.Time {
	var earliest *time.Time
	for _, c := range issued {
		t := parseTime(c.ExpiresAt)
		if t == nil {
			continue
		}
		if earliest == nil || t.Before(*earliest) {
			earliest = t
		}
	}
	return earliest
}

func (a *mqlFlyioApp) certificates() ([]any, error) {
	network, err := loadAppNetwork(a.MqlRuntime, a.Name.Data)
	if err != nil {
		return nil, err
	}

	out := make([]any, 0, len(network.certificates))
	for _, rec := range network.certificates {
		issued := rec.Issued.Nodes
		res, err := CreateResource(a.MqlRuntime, "flyio.certificate", map[string]*llx.RawData{
			"__id":                      llx.StringData("flyio.certificate/" + rec.ID),
			"id":                        llx.StringData(rec.ID),
			"hostname":                  llx.StringData(rec.Hostname),
			"createdAt":                 llx.TimeDataPtr(parseTime(rec.CreatedAt)),
			"status":                    llx.StringData(rec.ClientStatus),
			"dnsConfigured":             llx.BoolData(rec.IsConfigured),
			"checkEnabled":              llx.BoolData(rec.Check),
			"acmeDnsConfigured":         llx.BoolData(rec.IsAcmeDNSConfigured),
			"acmeAlpnConfigured":        llx.BoolData(rec.IsAcmeALPNConfigured),
			"acmeHttpConfigured":        llx.BoolData(rec.IsAcmeHTTPConfigured),
			"isApex":                    llx.BoolData(rec.IsApex),
			"isWildcard":                llx.BoolData(rec.IsWildcard),
			"certificateAuthority":      llx.StringDataPtr(rec.CertificateAuthority),
			"source":                    llx.StringDataPtr(rec.Source),
			"dnsProvider":               llx.StringDataPtr(rec.DNSProvider),
			"dnsValidationHostname":     llx.StringData(rec.DNSValidationHostname),
			"dnsValidationTarget":       llx.StringData(rec.DNSValidationTarget),
			"dnsValidationInstructions": llx.StringData(rec.DNSValidationInstructions),
			"issued":                    llx.ArrayData(issuedToDicts(issued), types.Dict),
			"expiresAt":                 llx.TimeDataPtr(earliestExpiry(issued)),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
