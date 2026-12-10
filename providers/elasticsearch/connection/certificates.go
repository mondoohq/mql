// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net/http"

	"github.com/elastic/go-elasticsearch/v9/typedapi/ssl/certificates"
	"github.com/elastic/go-elasticsearch/v9/typedapi/types"
)

const sslCertificatesPath = "/_ssl/certificates"

// SSLCertificates returns the certificates loaded by the TLS contexts of the
// node that answers GET /_ssl/certificates. A 401 or 403 is returned as a
// PermissionError.
func (c *ElasticsearchConnection) SSLCertificates() ([]types.CertificateInformation, error) {
	client, err := c.Client()
	if err != nil {
		return nil, err
	}
	// Plain JSON instead of the client's default compatible-with=9 media
	// type, which 7.x and 8.x clusters reject.
	resp, err := certificates.New(client).Header("Accept", "application/json").Do(c.Context())
	if err != nil {
		return nil, typedAPIError(sslCertificatesPath, err)
	}
	return resp, nil
}

// typedAPIError turns a 401 or 403 answer of a typed API call into a
// PermissionError and returns any other error unchanged.
func typedAPIError(path string, err error) error {
	var esErr *types.ElasticsearchError
	if !errors.As(err, &esErr) {
		return err
	}
	if esErr.Status != http.StatusUnauthorized && esErr.Status != http.StatusForbidden {
		return err
	}
	pe := &PermissionError{Path: path, StatusCode: esErr.Status}
	if esErr.ErrorCause.Reason != nil {
		pe.Reason = *esErr.ErrorCause.Reason
	}
	return pe
}
