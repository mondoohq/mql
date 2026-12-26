// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package upstream

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/upstream/tokenauth"
	"go.mondoo.com/mql/providers/os/connection/ssh/signers"
	"golang.org/x/crypto/ssh"
)

// ExchangeOption configures a credential exchange.
type ExchangeOption func(*exchangeConfig)

type exchangeConfig struct {
	httpClient *http.Client
}

// WithExchangeHTTPClient sets the HTTP client that sends the exchange request.
// A caller that has read the client configuration passes a client built from
// it, so the exchange uses the configured proxy. The default is
// DefaultHttpClient.
func WithExchangeHTTPClient(client *http.Client) ExchangeOption {
	return func(c *exchangeConfig) {
		c.httpClient = client
	}
}

func newExchangeClient(apiEndpoint string, opts []ExchangeOption) (*SecureTokenServiceClient, error) {
	var conf exchangeConfig
	for _, opt := range opts {
		opt(&conf)
	}
	if conf.httpClient == nil {
		conf.httpClient = DefaultHttpClient()
	}
	return NewSecureTokenServiceClient(apiEndpoint, conf.httpClient)
}

func ExchangeSSHKey(apiEndpoint string, identityMrn string, resourceMrn string, opts ...ExchangeOption) (*ServiceAccountCredentials, error) {
	stsClient, err := newExchangeClient(apiEndpoint, opts)
	if err != nil {
		return nil, err
	}

	claims := &Claims{
		Subject:  identityMrn,
		Resource: resourceMrn,
		Exp:      time.Now().Add(5 * time.Minute).Format(time.RFC3339),
		Iat:      time.Now().Format(time.RFC3339),
	}

	// fetch all signers from ssh
	sshSigners := signers.GetSignersFromSSHAgent()

	signatures, err := signClaims(claims, sshSigners...)
	if err != nil {
		return nil, err
	}

	resp, err := stsClient.ExchangeSSH(context.Background(), &ExchangeSSHKeyRequest{
		Claims:     claims,
		Signatures: signatures,
	})
	if err != nil {
		return nil, err
	}
	return &ServiceAccountCredentials{
		Mrn:         resp.Mrn,
		ParentMrn:   resp.ParentMrn,
		PrivateKey:  resp.PrivateKey,
		Certificate: resp.Certificate,
		ApiEndpoint: resp.ApiEndpoint,
	}, nil
}

func ExchangeExternalToken(apiEndpoint, audience, issuerURI, jwtToken string, tokenResponse bool, opts ...ExchangeOption) (*ServiceAccountCredentials, error) {
	if jwtToken == "" {
		// Try to fetch the token from an environment variable
		jwtToken = os.Getenv("JWT_TOKEN")
	}

	if jwtToken == "" {
		// Try to resolve a token provider from the issuer URI
		provider, err := tokenauth.Resolve(issuerURI)
		if err != nil {
			return nil, err
		}

		// Try to fetch the identity token from the resolved cloud provider
		jsonToken, err := provider.GetToken(context.Background(), audience)
		if err != nil {
			return nil, err
		}
		jwtToken = jsonToken
	}

	if jwtToken == "" {
		return nil, fmt.Errorf("no identity token to use for an external exchange")
	}

	stsClient, err := newExchangeClient(apiEndpoint, opts)
	if err != nil {
		return nil, err
	}

	request := &ExchangeExternalTokenRequest{
		Audience:  audience,
		IssuerUri: issuerURI,
		JwtToken:  jwtToken,
	}
	if tokenResponse {
		request.ResponseFormat = ExchangeExternalTokenResponseFormat_TOKEN
	}
	resp, err := stsClient.ExchangeExternalToken(context.Background(), request)
	if err != nil {
		return nil, err
	}

	// Decode the base64 credential string
	credBytes, err := base64.StdEncoding.DecodeString(resp.Base64Credential)
	if err != nil {
		return nil, err
	}
	return decodeExchangedCredentials(credBytes)
}

// decodeExchangedCredentials reads the credential an external token exchange
// returned. What the credential holds decides how it is used, not what was
// asked for: a server that does not know the TOKEN response format ignores the
// request field and sends a private key.
func decodeExchangedCredentials(credBytes []byte) (*ServiceAccountCredentials, error) {
	var exchanged struct {
		Mrn         string `json:"mrn"`
		SpaceMrn    string `json:"space_mrn"`
		Token       string `json:"token"`
		PrivateKey  string `json:"private_key"`
		Certificate string `json:"certificate"`
		ApiEndpoint string `json:"api_endpoint"`
	}
	if err := json.Unmarshal(credBytes, &exchanged); err != nil {
		return nil, err
	}
	if exchanged.Token == "" && exchanged.PrivateKey == "" {
		return nil, errors.New("the exchanged credential has neither a token nor a private key")
	}

	// The exchange names the scope space_mrn, also for an organization.
	return &ServiceAccountCredentials{
		Mrn:         exchanged.Mrn,
		ParentMrn:   exchanged.SpaceMrn,
		ScopeMrn:    exchanged.SpaceMrn,
		Token:       exchanged.Token,
		PrivateKey:  exchanged.PrivateKey,
		Certificate: exchanged.Certificate,
		ApiEndpoint: exchanged.ApiEndpoint,
	}, nil
}

// signClaims implements claims signing with ssh.Signer
//
// To generate a new SSH key use:
// ssh-keygen -t ed25519 -C "your_email@example.com"
func signClaims(claims *Claims, signer ...ssh.Signer) ([]*SshSignature, error) {
	data, err := HashClaimsSha256(claims)
	if err != nil {
		return nil, err
	}

	signatures := make([]*SshSignature, 0, len(signer))
	for i := range signer {
		sig := signer[i]

		// sign content
		sshSign, err := sig.Sign(rand.Reader, data)
		if err != nil {
			return nil, err
		}

		signatures = append(signatures, &SshSignature{
			Alg: "x5t#S256",
			Kid: ssh.FingerprintSHA256(sig.PublicKey()),
			Sig: hex.EncodeToString(ssh.Marshal(sshSign)),
		})
	}
	return signatures, nil
}

// sha256hash returns a hash of the claims data
func sha256hash(data []byte) []byte {
	hash := sha256.New()
	hash.Write(data)
	return hash.Sum(nil)
}

// builds a canonical string from the claims to ensure that the hash is always the same and keys cannot be swapped
func buildCanonicalString(claims *Claims) string {
	params := url.Values{}
	params.Add("subject", claims.Subject)
	params.Add("resource", claims.Resource)
	params.Add("exp", claims.Exp)
	params.Add("iat", claims.Iat)
	return params.Encode() + "\n"
}

// HashClaims returns a hash of the claims data
func HashClaimsSha256(claims *Claims) ([]byte, error) {
	strToHash := buildCanonicalString(claims)
	return []byte(hex.EncodeToString(sha256hash([]byte(strToHash)))), nil
}
