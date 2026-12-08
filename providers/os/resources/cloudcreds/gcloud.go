// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"encoding/json"
	"fmt"
	"strings"
)

// gcloudNested declares only the secret keys of the credential nested in an
// impersonated service account file, for presence.
type gcloudNested struct {
	PrivateKey   present `json:"private_key"`
	RefreshToken present `json:"refresh_token"`
}

// gcloudADC declares only the keys of an application default credentials
// file that are read.
type gcloudADC struct {
	Type                           string        `json:"type"`
	Account                        string        `json:"account"`
	ClientEmail                    string        `json:"client_email"`
	ProjectID                      string        `json:"project_id"`
	QuotaProjectID                 string        `json:"quota_project_id"`
	ServiceAccountImpersonationURL string        `json:"service_account_impersonation_url"`
	PrivateKey                     present       `json:"private_key"`
	RefreshToken                   present       `json:"refresh_token"`
	SourceCredentials              *gcloudNested `json:"source_credentials"`
	CredentialSource               *struct {
		File present `json:"file"`
	} `json:"credential_source"`
}

// ParseGcloudADC reads an application default credentials file:
// `~/.config/gcloud/application_default_credentials.json`, or the
// `adc.json` gcloud keeps per signed-in account. The principal is
// client_email of a service account key, the service account named in
// service_account_impersonation_url, or else the account the file names.
// The account is project_id, or else quota_project_id. hasSecret is true
// for a private key or refresh token, including one in the source
// credential of an impersonated service account, and for an external
// account whose credential source is a file.
func ParseGcloudADC(data []byte) (*Entry, error) {
	var c gcloudADC
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, jsonError(KindGcloudADC, err)
	}
	if c.Type == "" {
		return nil, fmt.Errorf("%s: no credential type", KindGcloudADC)
	}
	e := &Entry{
		Kind:      KindGcloudADC,
		Account:   firstNonEmpty(identifier(c.ProjectID), identifier(c.QuotaProjectID)),
		HasSecret: bool(c.PrivateKey) || bool(c.RefreshToken),
	}
	if c.SourceCredentials != nil {
		e.HasSecret = e.HasSecret || bool(c.SourceCredentials.PrivateKey) || bool(c.SourceCredentials.RefreshToken)
	}
	if c.CredentialSource != nil {
		e.HasSecret = e.HasSecret || bool(c.CredentialSource.File)
	}
	e.Principal = firstNonEmpty(
		emailShaped(c.ClientEmail),
		impersonatedAccount(c.ServiceAccountImpersonationURL),
		emailShaped(c.Account),
	)
	return e, nil
}

// emailShaped returns v when it is a name with an `@` in it, else "".
func emailShaped(v string) string {
	if !strings.Contains(v, "@") || strings.ContainsAny(v, " /:") {
		return ""
	}
	return identifier(v)
}

// impersonatedAccount returns the email in
// `.../serviceAccounts/<email>:generateAccessToken`, or "".
func impersonatedAccount(url string) string {
	const marker = "/serviceAccounts/"
	i := strings.Index(url, marker)
	if i < 0 {
		return ""
	}
	rest := url[i+len(marker):]
	if j := strings.IndexAny(rest, ":/?"); j >= 0 {
		rest = rest[:j]
	}
	return emailShaped(rest)
}
