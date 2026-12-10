// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
)

// permSSLCertsInfo is the permission the certificates API checks. Only the
// admin certificate holds it unless plugins.security.restapi.admin.enabled is
// set and a role grants it.
const permSSLCertsInfo = "restapi:admin/ssl/certs/info"

// pathNodeCertificates lists the certificates of every node. OpenSearch 2.15
// added it; older clusters answer 400 or 404.
const pathNodeCertificates = "/_plugins/_security/api/certificates"

// osNodeCertificates is the certificates API response. The typed response in
// opensearch-go (opensearchapi.SecurityCertificatesPerNode) models each layer
// as an object of lists, but the cluster sends each layer as a list of
// certificates, so it does not decode.
type osNodeCertificates struct {
	Nodes struct {
		Failed int `json:"failed"`
	} `json:"_nodes"`
	ClusterNodes map[string]struct {
		Name         string                         `json:"name"`
		Certificates map[string][]osCertificateInfo `json:"certificates"`
	} `json:"nodes"`
}

// osCertificateInfo is one certificate. The response also has not_before,
// but the security plugin fills it with the expiry time (CertificateInfo
// writes notAfter for both keys), so it is not read.
type osCertificateInfo struct {
	SubjectDN     string `json:"subject_dn"`
	IssuerDN      string `json:"issuer_dn"`
	San           string `json:"san"`
	SerialNumber  string `json:"serial_number"`
	HasPrivateKey bool   `json:"has_private_key"`
	NotAfter      string `json:"not_after"`
}

// nodeCertificate is one row of opensearch.cluster.nodeCertificates.
type nodeCertificate struct {
	NodeID   string
	NodeName string
	Layer    string
	osCertificateInfo
	Expires *time.Time
}

// nodeCertificateRows flattens the response into rows, ordered by node name,
// node id, and layer, keeping each layer's certificate order.
func nodeCertificateRows(resp osNodeCertificates) ([]nodeCertificate, error) {
	ids := make([]string, 0, len(resp.ClusterNodes))
	for id := range resp.ClusterNodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := resp.ClusterNodes[ids[i]].Name, resp.ClusterNodes[ids[j]].Name
		if a != b {
			return a < b
		}
		return ids[i] < ids[j]
	})

	var rows []nodeCertificate
	for _, id := range ids {
		node := resp.ClusterNodes[id]
		layers := make([]string, 0, len(node.Certificates))
		for layer := range node.Certificates {
			layers = append(layers, layer)
		}
		sort.Strings(layers)
		for _, layer := range layers {
			for _, cert := range node.Certificates[layer] {
				row := nodeCertificate{NodeID: id, NodeName: node.Name, Layer: layer, osCertificateInfo: cert}
				if cert.NotAfter != "" {
					t, err := time.Parse(time.RFC3339Nano, cert.NotAfter)
					if err != nil {
						return nil, llx.MalformedData(fmt.Errorf("certificate %q of node %s: not_after %q: %w", cert.SubjectDN, node.Name, cert.NotAfter, err))
					}
					row.Expires = &t
				}
				rows = append(rows, row)
			}
		}
	}
	return rows, nil
}

// certificatesAPIAvailable reports whether a cluster of the given version
// serves the certificates API (OpenSearch 2.15 and later). A version it cannot
// parse is assumed to serve it, so the request decides.
func certificatesAPIAvailable(version string) bool {
	parts := strings.SplitN(version, ".", 3)
	if len(parts) < 2 {
		return true
	}
	major, err1 := strconv.Atoi(parts[0])
	minor, err2 := strconv.Atoi(parts[1])
	if err1 != nil || err2 != nil {
		return true
	}
	return major > 2 || (major == 2 && minor >= 15)
}

func (r *mqlOpensearchCluster) nodeCertificates() ([]any, error) {
	if version := r.Version.Data; !certificatesAPIAvailable(version) {
		return nil, llx.NotApplicable(fmt.Errorf("opensearch %s does not serve GET %s, which needs OpenSearch 2.15 or later", version, pathNodeCertificates))
	}

	conn := osConnection(r.MqlRuntime)
	var resp osNodeCertificates
	if err := conn.Get(pathNodeCertificates, &resp); err != nil {
		return nil, refusal(err, permSSLCertsInfo)
	}
	if resp.Nodes.Failed > 0 {
		// A node that did not answer is a partial result (ADR 046 §8): keep
		// the certificates of the nodes that did.
		log.Warn().Int("failed", resp.Nodes.Failed).Msg("opensearch> some nodes did not report their certificates")
	}

	rows, err := nodeCertificateRows(resp)
	if err != nil {
		return nil, err
	}
	list := make([]any, 0, len(rows))
	for _, row := range rows {
		res, err := CreateResource(r.MqlRuntime, "opensearch.nodeCertificate", map[string]*llx.RawData{
			"__id":                    llx.StringData(r.__id + "/nodecertificate/" + row.NodeID + "/" + row.Layer + "/" + row.IssuerDN + "/" + row.SerialNumber),
			"nodeId":                  llx.StringData(row.NodeID),
			"nodeName":                llx.StringData(row.NodeName),
			"layer":                   llx.StringData(row.Layer),
			"subjectDn":               llx.StringData(row.SubjectDN),
			"issuerDn":                llx.StringData(row.IssuerDN),
			"serialNumber":            llx.StringData(row.SerialNumber),
			"subjectAlternativeNames": llx.StringData(row.San),
			"hasPrivateKey":           llx.BoolData(row.HasPrivateKey),
			"notAfter":                llx.TimeDataPtr(row.Expires),
		})
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}
