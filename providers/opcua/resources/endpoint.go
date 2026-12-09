// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/gopcua/opcua/ua"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/opcua/connection"
)

type mqlOpcuaEndpointInternal struct {
	serverCertificate []byte
	tokenPolicies     []*ua.UserTokenPolicy
}

func (o *mqlOpcua) endpoints() ([]any, error) {
	conn := o.MqlRuntime.Connection.(*connection.OpcuaConnection)

	res := []any{}
	ids := endpointIDs(conn.Endpoints())
	for i, ep := range conn.Endpoints() {
		if ep == nil {
			continue
		}
		r, err := CreateResource(o.MqlRuntime, "opcua.endpoint", map[string]*llx.RawData{
			"__id":                llx.StringData(ids[i]),
			"url":                 llx.StringData(ep.EndpointURL),
			"securityPolicyUri":   llx.StringData(ep.SecurityPolicyURI),
			"securityMode":        llx.StringData(connection.ModeName(ep.SecurityMode)),
			"securityLevel":       llx.IntData(int64(ep.SecurityLevel)),
			"transportProfileUri": llx.StringData(ep.TransportProfileURI),
		})
		if err != nil {
			return nil, err
		}
		mqlEp := r.(*mqlOpcuaEndpoint)
		mqlEp.serverCertificate = ep.ServerCertificate
		mqlEp.tokenPolicies = ep.UserIdentityTokens
		res = append(res, mqlEp)
	}
	return res, nil
}

// endpointIDs builds a resource id for every advertised endpoint from the
// dimensions that tell endpoints apart: URL, security policy, security mode
// and transport profile. A server that advertises the same combination twice
// gets a counter on the repeat, so neither entry is replaced by the other in
// the resource cache. Nil entries keep their position with an empty id.
func endpointIDs(endpoints []*ua.EndpointDescription) []string {
	ids := make([]string, len(endpoints))
	seen := map[string]int{}
	for i, ep := range endpoints {
		if ep == nil {
			continue
		}
		id := strings.Join([]string{
			"opcua.endpoint",
			ep.EndpointURL,
			ep.SecurityPolicyURI,
			connection.ModeName(ep.SecurityMode),
			ep.TransportProfileURI,
		}, "\x00")
		n := seen[id]
		seen[id] = n + 1
		if n > 0 {
			id += "\x00" + strconv.Itoa(n)
		}
		ids[i] = id
	}
	return ids
}

func (e *mqlOpcuaEndpoint) certificate() (plugin.Resource, error) {
	pemData, err := derCertificatesToPEM(e.serverCertificate)
	if err != nil {
		return nil, llx.MalformedData(fmt.Errorf("server certificate of OPC UA endpoint %s: %w", e.Url.Data, err))
	}
	if pemData == "" {
		e.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	certs, err := e.MqlRuntime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pemData),
	})
	if err != nil {
		return nil, err
	}
	list, err := e.MqlRuntime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok || len(items) == 0 {
		e.Certificate.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	// The field may carry the whole chain; the application instance
	// certificate comes first.
	cert, ok := items[0].(plugin.Resource)
	if !ok {
		return nil, errors.New("unexpected certificate data type")
	}
	return cert, nil
}

// derCertificatesToPEM converts the ServerCertificate field of an endpoint to
// PEM. OPC UA encodes it as one DER certificate or, when the server sends its
// chain, as DER certificates concatenated back to back. An empty field yields
// an empty string.
func derCertificatesToPEM(der []byte) (string, error) {
	var b strings.Builder
	rest := der
	for len(rest) > 0 {
		var raw asn1.RawValue
		next, err := asn1.Unmarshal(rest, &raw)
		if err != nil {
			return "", fmt.Errorf("cannot decode DER certificate: %w", err)
		}
		if raw.Class != asn1.ClassUniversal || raw.Tag != asn1.TagSequence || !raw.IsCompound {
			return "", errors.New("cannot decode DER certificate: not an ASN.1 sequence")
		}
		if err := pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: raw.FullBytes}); err != nil {
			return "", err
		}
		rest = next
	}
	return b.String(), nil
}

func (e *mqlOpcuaEndpoint) userTokenPolicies() ([]any, error) {
	res := []any{}
	for i, token := range e.tokenPolicies {
		if token == nil {
			continue
		}
		r, err := CreateResource(e.MqlRuntime, "opcua.endpoint.userTokenPolicy", map[string]*llx.RawData{
			"__id":              llx.StringData(e.__id + "\x00token\x00" + strconv.Itoa(i) + "\x00" + token.PolicyID),
			"policyId":          llx.StringData(token.PolicyID),
			"tokenType":         llx.StringData(userTokenTypeName(token.TokenType)),
			"issuedTokenType":   llx.StringData(token.IssuedTokenType),
			"issuerEndpointUrl": llx.StringData(token.IssuerEndpointURL),
			"securityPolicyUri": llx.StringData(token.SecurityPolicyURI),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// userTokenTypeName renders a user token type without the type-name prefix
// the generated String() adds, for example UserName for
// UserTokenTypeUserName. Values outside the specification keep their number.
func userTokenTypeName(t ua.UserTokenType) string {
	switch t {
	case ua.UserTokenTypeAnonymous:
		return "Anonymous"
	case ua.UserTokenTypeUserName:
		return "UserName"
	case ua.UserTokenTypeCertificate:
		return "Certificate"
	case ua.UserTokenTypeIssuedToken:
		return "IssuedToken"
	default:
		return "UserTokenType(" + strconv.FormatUint(uint64(t), 10) + ")"
	}
}
