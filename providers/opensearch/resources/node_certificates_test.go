// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"go.mondoo.com/mql/llx"
)

// Measured: GET /_plugins/_security/api/certificates on the
// opensearchproject/opensearch:3.10.1 image with the demo certificates,
// 2026-12-10, trimmed to the http and transport layers. not_before carries
// the expiry time on the real cluster.
const measuredNodeCertificates = `{
  "_nodes": {"total": 1, "successful": 1, "failed": 0},
  "cluster_name": "docker-cluster",
  "nodes": {
    "5pyCeErBSVqBlVJ5kK-OQg": {
      "name": "d0e08cd28eda",
      "certificates": {
        "transport": [
          {"format": "pem", "alias": null,
           "subject_dn": "CN=Example Com Inc. Root CA,OU=Example Com Inc. Root CA,O=Example Com Inc.,DC=example,DC=com",
           "san": "", "serial_number": "76447790750572770562330390669309351583040514274",
           "issuer_dn": "CN=Example Com Inc. Root CA,OU=Example Com Inc. Root CA,O=Example Com Inc.,DC=example,DC=com",
           "has_private_key": false, "not_after": "2034-02-17T17:00:36Z", "not_before": "2034-02-17T17:00:36Z"}
        ],
        "http": [
          {"format": "pem", "alias": null,
           "subject_dn": "CN=Example Com Inc. Root CA,OU=Example Com Inc. Root CA,O=Example Com Inc.,DC=example,DC=com",
           "san": "", "serial_number": "76447790750572770562330390669309351583040514274",
           "issuer_dn": "CN=Example Com Inc. Root CA,OU=Example Com Inc. Root CA,O=Example Com Inc.,DC=example,DC=com",
           "has_private_key": false, "not_after": "2034-02-17T17:00:36Z", "not_before": "2034-02-17T17:00:36Z"},
          {"format": "pem", "alias": null,
           "subject_dn": "CN=node-0.example.com,OU=node,O=node,L=test,C=de",
           "san": "[[2, localhost], [2, node-0.example.com], [7, 0:0:0:0:0:0:0:1], [7, 127.0.0.1], [8, 1.2.3.4.5.5]]",
           "serial_number": "602402108696974692907516685054550755684962846902",
           "issuer_dn": "CN=Example Com Inc. Root CA,OU=Example Com Inc. Root CA,O=Example Com Inc.,DC=example,DC=com",
           "has_private_key": true, "not_after": "2034-02-17T17:03:25Z", "not_before": "2034-02-17T17:03:25Z"}
        ]
      }
    }
  }
}`

func TestNodeCertificateRowsMeasured(t *testing.T) {
	var resp osNodeCertificates
	if err := json.Unmarshal([]byte(measuredNodeCertificates), &resp); err != nil {
		t.Fatal(err)
	}
	rows, err := nodeCertificateRows(resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("rows = %d, want 3", len(rows))
	}
	// layers sorted, certificate order within a layer kept
	if rows[0].Layer != "http" || rows[1].Layer != "http" || rows[2].Layer != "transport" {
		t.Errorf("layers = %s %s %s", rows[0].Layer, rows[1].Layer, rows[2].Layer)
	}
	leaf := rows[1]
	if leaf.NodeID != "5pyCeErBSVqBlVJ5kK-OQg" || leaf.NodeName != "d0e08cd28eda" {
		t.Errorf("node = %q %q", leaf.NodeID, leaf.NodeName)
	}
	if leaf.SubjectDN != "CN=node-0.example.com,OU=node,O=node,L=test,C=de" ||
		leaf.IssuerDN != "CN=Example Com Inc. Root CA,OU=Example Com Inc. Root CA,O=Example Com Inc.,DC=example,DC=com" ||
		leaf.SerialNumber != "602402108696974692907516685054550755684962846902" ||
		leaf.San != "[[2, localhost], [2, node-0.example.com], [7, 0:0:0:0:0:0:0:1], [7, 127.0.0.1], [8, 1.2.3.4.5.5]]" ||
		!leaf.HasPrivateKey {
		t.Errorf("leaf = %+v", leaf)
	}
	if want := time.Date(2034, 2, 17, 17, 3, 25, 0, time.UTC); leaf.Expires == nil || !leaf.Expires.Equal(want) {
		t.Errorf("leaf expiry = %v, want %v", leaf.Expires, want)
	}
	if rows[0].HasPrivateKey || rows[0].San != "" {
		t.Errorf("CA row = %+v", rows[0])
	}
}

// Synthetic: two nodes come back ordered by name; a certificate without
// not_after has no expiry rather than year 1.
func TestNodeCertificateRowsOrderAndAbsentExpiry(t *testing.T) {
	var resp osNodeCertificates
	body := `{"nodes": {
	  "zz": {"name": "node-a", "certificates": {"http": [{"subject_dn": "CN=a"}]}},
	  "aa": {"name": "node-b", "certificates": {"http": [{"subject_dn": "CN=b", "not_after": "2030-01-02T03:04:05.123Z"}]}}
	}}`
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	rows, err := nodeCertificateRows(resp)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0].NodeName != "node-a" || rows[1].NodeName != "node-b" {
		t.Fatalf("rows = %+v", rows)
	}
	if rows[0].Expires != nil {
		t.Errorf("absent not_after = %v, want nil", rows[0].Expires)
	}
	if rows[1].Expires == nil || rows[1].Expires.Nanosecond() != 123000000 {
		t.Errorf("fractional not_after = %v", rows[1].Expires)
	}
}

// Synthetic: a not_after that is not a timestamp is malformed data.
func TestNodeCertificateRowsMalformedExpiry(t *testing.T) {
	var resp osNodeCertificates
	body := `{"nodes": {"n1": {"name": "node-a", "certificates": {"http": [{"subject_dn": "CN=a", "not_after": "Feb 17 2034"}]}}}}`
	if err := json.Unmarshal([]byte(body), &resp); err != nil {
		t.Fatal(err)
	}
	if _, err := nodeCertificateRows(resp); !errors.Is(err, llx.ErrMalformedData) {
		t.Errorf("err = %v, want malformed data", err)
	}
}

func TestCertificatesAPIAvailable(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{"3.10.1", true}, // Measured: opensearchproject/opensearch:latest, 2026-12-10
		{"2.15.0", true},
		{"2.14.0", false},
		{"2.9.0", false},
		{"1.3.20", false},
		{"", true},        // Synthetic: unknown version, the request decides
		{"garbage", true}, // Synthetic
	}
	for _, tt := range tests {
		if got := certificatesAPIAvailable(tt.version); got != tt.want {
			t.Errorf("certificatesAPIAvailable(%q) = %v, want %v", tt.version, got, tt.want)
		}
	}
}
