// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/pem"
	"errors"
	"strings"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// kubernetesCAExpirySeconds is the lifetime asked for the credentials the
// cluster CA is read from. The endpoint always mints a bearer token next to
// the CA; the token is discarded, and a short lifetime keeps it from being
// useful should it ever leak.
const kubernetesCAExpirySeconds = 300

// parseCertificates parses a PEM bundle into network.certificate resources
// through the network provider. An empty bundle yields an empty list.
func parseCertificates(runtime *plugin.Runtime, bundle string) ([]any, error) {
	bundle = normalizePEM(bundle)
	if bundle == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(bundle),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}

// normalizePEM keeps only the CERTIFICATE blocks of a PEM bundle, each
// re-encoded, so a private key pasted next to a certificate never becomes an
// argument of the certificates resource. A bundle without a certificate block
// becomes empty.
func normalizePEM(bundle string) string {
	var out strings.Builder
	rest := []byte(strings.TrimSpace(bundle))
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		_ = pem.Encode(&out, &pem.Block{Type: block.Type, Bytes: block.Bytes})
	}
	return out.String()
}

// ----- Database cluster CA -----

func (r *mqlDigitaloceanDatabase) caCertificates() ([]any, error) {
	ca := r.GetCaCertificate()
	if ca.Error != nil {
		return nil, ca.Error
	}
	return parseCertificates(r.MqlRuntime, ca.Data)
}

// ----- Kubernetes cluster CA -----

func (r *mqlDigitaloceanKubernetesCluster) caCertificates() ([]any, error) {
	clusterID := r.Id.Data
	if clusterID == "" {
		return nil, errors.New("cannot read the cluster CA without a cluster id")
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	expiry := kubernetesCAExpirySeconds
	creds, _, err := conn.Client().Kubernetes.GetCredentials(context.Background(), clusterID,
		&godo.KubernetesClusterCredentialsGetRequest{ExpirySeconds: &expiry})
	if err != nil {
		// A cluster that is still provisioning, or one whose control plane
		// has gone away, answers 404 and has no CA to report.
		if isDoNotFound(err) {
			return []any{}, nil
		}
		return nil, err
	}
	return parseCertificates(r.MqlRuntime, kubernetesClusterCA(creds))
}

// kubernetesClusterCA returns the CA bundle from cluster credentials and
// nothing else: the token and client key that come with it are dropped here.
func kubernetesClusterCA(creds *godo.KubernetesClusterCredentials) string {
	if creds == nil {
		return ""
	}
	return string(creds.CertificateAuthorityData)
}

// ----- Database log sink certificates -----

type mqlDigitaloceanDatabaseLogsinkInternal struct {
	// cacheCA and cacheCert hold the public certificate material configured
	// on the sink. The client private key is never kept.
	cacheCA   string
	cacheCert string
}

func (r *mqlDigitaloceanDatabaseLogsink) caCertificates() ([]any, error) {
	return parseCertificates(r.MqlRuntime, r.cacheCA)
}

func (r *mqlDigitaloceanDatabaseLogsink) clientCertificates() ([]any, error) {
	return parseCertificates(r.MqlRuntime, r.cacheCert)
}

// ----- Global load balancer domain certificates -----

// domainCertificateIDs returns the certificate IDs the domains reference, in
// order of first appearance, each once. Domains without a certificate are
// skipped.
func domainCertificateIDs(domains []*godo.LBDomain) []string {
	ids := []string{}
	seen := map[string]struct{}{}
	for _, d := range domains {
		if d == nil || d.CertificateID == "" {
			continue
		}
		if _, ok := seen[d.CertificateID]; ok {
			continue
		}
		seen[d.CertificateID] = struct{}{}
		ids = append(ids, d.CertificateID)
	}
	return ids
}

func (r *mqlDigitaloceanLoadBalancer) domainCertificates() ([]any, error) {
	out := []any{}
	if len(r.cacheDomainCertificateIDs) == 0 {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	for _, id := range r.cacheDomainCertificateIDs {
		cert, err := parent.certificateByID(id)
		if err != nil {
			return nil, err
		}
		// A certificate deleted since the domain was bound is not listed.
		if cert != nil {
			out = append(out, cert)
		}
	}
	return out, nil
}

// ----- Certificate reverse links -----

// loadBalancerCertificateIDs returns every certificate a load balancer
// presents: those on its listeners and those bound to its global domains.
func loadBalancerCertificateIDs(rules []godo.ForwardingRule, domainCertIDs []string) map[string]struct{} {
	ids := map[string]struct{}{}
	for _, rule := range rules {
		if rule.CertificateID != "" {
			ids[rule.CertificateID] = struct{}{}
		}
	}
	for _, id := range domainCertIDs {
		if id != "" {
			ids[id] = struct{}{}
		}
	}
	return ids
}

func (r *mqlDigitaloceanCertificate) loadBalancers() ([]any, error) {
	out := []any{}
	if r.Id.Data == "" {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	lbs := parent.GetLoadBalancers()
	if lbs.Error != nil {
		return nil, lbs.Error
	}
	for _, lb := range lbs.Data {
		mlb, ok := lb.(*mqlDigitaloceanLoadBalancer)
		if !ok {
			continue
		}
		if _, uses := loadBalancerCertificateIDs(mlb.cacheForwardingRules, mlb.cacheDomainCertificateIDs)[r.Id.Data]; uses {
			out = append(out, mlb)
		}
	}
	return out, nil
}

func (r *mqlDigitaloceanCertificate) cdnEndpoints() ([]any, error) {
	out := []any{}
	if r.Id.Data == "" {
		return out, nil
	}
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	cdns := parent.GetCdnEndpoints()
	if cdns.Error != nil {
		return nil, cdns.Error
	}
	for _, c := range cdns.Data {
		mc, ok := c.(*mqlDigitaloceanCdn)
		if ok && mc.CertificateId.Data == r.Id.Data {
			out = append(out, mc)
		}
	}
	return out, nil
}
