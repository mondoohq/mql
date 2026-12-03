// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"fmt"

	"github.com/anthropics/anthropic-sdk-go/v2"
	"go.mondoo.com/mql/llx"
)

// claude.tunnel
//
// A tunnel's token is never read: the list and get calls do not return it,
// and the reveal call is not used.

func (r *mqlClaude) tunnels() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	tunnels, err := collectCursorPages(client.Beta.Tunnels.List(context.Background(),
		anthropic.BetaTunnelListParams{Limit: anthropic.Int(100), IncludeArchived: anthropic.Bool(true)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing tunnels: %w", err), endpointUnavailable)
	}

	res := make([]any, 0, len(tunnels))
	for _, t := range tunnels {
		mqlTunnel, err := CreateResource(r.MqlRuntime, "claude.tunnel", tunnelArgs(t))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlTunnel)
	}
	return res, nil
}

func tunnelArgs(t anthropic.BetaTunnel) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData(t.ID),
		"id":          llx.StringData(t.ID),
		"displayName": llx.StringDataPtr(nullableString(t.DisplayName)),
		"domain":      llx.StringData(t.Domain),
		"createdAt":   llx.TimeDataPtr(nullableTime(t.CreatedAt)),
		"archivedAt":  llx.TimeDataPtr(nullableTime(t.ArchivedAt)),
	}
}

func (r *mqlClaudeTunnel) certificates() ([]any, error) {
	client := conn(r.MqlRuntime).Client()
	certs, err := collectCursorPages(client.Beta.Tunnels.Certificates.List(context.Background(), r.Id.Data,
		anthropic.BetaTunnelCertificateListParams{Limit: anthropic.Int(100), IncludeArchived: anthropic.Bool(true)}))
	if err != nil {
		return nil, classifyAdminError(fmt.Errorf("listing certificates of tunnel %s: %w", r.Id.Data, err), parentMissing)
	}

	res := make([]any, 0, len(certs))
	for _, c := range certs {
		mqlCert, err := CreateResource(r.MqlRuntime, "claude.tunnel.certificate", tunnelCertificateArgs(c))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlCert)
	}
	return res, nil
}

func tunnelCertificateArgs(c anthropic.BetaTunnelCertificate) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData(c.TunnelID + "/" + c.ID),
		"id":          llx.StringData(c.ID),
		"fingerprint": llx.StringData(c.Fingerprint),
		"expiresAt":   llx.TimeDataPtr(nullableTime(c.ExpiresAt)),
		"createdAt":   llx.TimeDataPtr(nullableTime(c.CreatedAt)),
		"archivedAt":  llx.TimeDataPtr(nullableTime(c.ArchivedAt)),
	}
}
