// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/ms365/connection"
)

const (
	cmdletSpoofIntelligenceInsight       = "Get-SpoofIntelligenceInsight"
	cmdletTenantAllowBlockListSpoofItems = "Get-TenantAllowBlockListSpoofItems"

	// exchangeAppPermission lets an application call the Exchange admin API.
	// The application needs a Microsoft Entra role too, such as Global Reader.
	exchangeAppPermission = "Exchange.ManageAsApp"
)

// ExchangeSpoofedSender is a row of Get-SpoofIntelligenceInsight or of
// Get-TenantAllowBlockListSpoofItems. The first has no Identity, the second
// neither MessageCount nor LastSeen.
type ExchangeSpoofedSender struct {
	Identity              string      `json:"Identity"`
	SpoofedUser           string      `json:"SpoofedUser"`
	SendingInfrastructure string      `json:"SendingInfrastructure"`
	SpoofType             string      `json:"SpoofType"`
	Action                string      `json:"Action"`
	MessageCount          exchangeInt `json:"MessageCount"`
	LastSeen              string      `json:"LastSeen"`
}

// spoofedDomain is the domain of a spoofed user, which Microsoft gives as an
// address, a bare domain or the wildcard "*".
func spoofedDomain(user string) string {
	user = strings.TrimSpace(user)
	return strings.ToLower(user[strings.LastIndex(user, "@")+1:])
}

// spoofedSenderArgs are the fields both resources have. The key is the row's
// position, because the only natural key holds the address of a person.
func spoofedSenderArgs(kind string, index int, s ExchangeSpoofedSender) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                  llx.StringData(exchangeEntryID(kind, "", index)),
		"spoofedUser":           llx.StringData(s.SpoofedUser),
		"spoofedDomain":         llx.StringData(spoofedDomain(s.SpoofedUser)),
		"sendingInfrastructure": llx.StringData(s.SendingInfrastructure),
		"spoofType":             llx.StringData(s.SpoofType),
		"action":                llx.StringData(s.Action),
	}
}

func spoofIntelligenceInsightArgs(index int, s ExchangeSpoofedSender) map[string]*llx.RawData {
	args := spoofedSenderArgs("spoofIntelligenceInsight", index, s)
	args["messageCount"] = s.MessageCount.data()
	args["lastSeenAt"] = llx.TimeDataPtr(parseExchangeTime(s.LastSeen))
	return args
}

func tenantAllowBlockListSpoofItemArgs(index int, s ExchangeSpoofedSender) map[string]*llx.RawData {
	args := spoofedSenderArgs("tenantAllowBlockListSpoofItem", index, s)
	args["identity"] = llx.StringData(s.Identity)
	return args
}

// classifyExchangeError gives a failed cmdlet the error kind of the status the
// service answered with. Any other failure stays as it is.
func classifyExchangeError(err error) error {
	httpErr, ok := errors.AsType[*exchangeHTTPError](err)
	switch {
	case !ok:
		if exchangeErrorIsTransient(err) {
			return llx.Unavailable(err)
		}
		return err
	case httpErr.StatusCode == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	case httpErr.StatusCode == http.StatusForbidden:
		return llx.Forbidden(err, llx.WithPermissions(exchangeAppPermission))
	case httpErr.StatusCode == http.StatusTooManyRequests:
		return llx.TooManyRequests(err)
	case exchangeErrorIsTransient(err):
		return llx.Unavailable(err)
	}
	return err
}

// fetchExchangeSpoofedSenders runs one of the two cmdlets and returns every row.
func fetchExchangeSpoofedSenders(ctx context.Context, client *exchangeRestClient, cmdlet string) ([]ExchangeSpoofedSender, error) {
	rows, err := client.invoke(ctx, cmdlet, nil)
	if err != nil {
		return nil, classifyExchangeError(err)
	}
	senders, err := decodeRows[ExchangeSpoofedSender](rows)
	if err != nil {
		// the decoder's own message can quote the value, which can be an address
		if typeErr, ok := errors.AsType[*json.UnmarshalTypeError](err); ok {
			return nil, llx.MalformedData(fmt.Errorf("cannot decode the %s field of %s", typeErr.Field, cmdlet))
		}
		return nil, llx.MalformedData(fmt.Errorf("cannot decode a row of %s", cmdlet))
	}
	return senders, nil
}

// spoofedSenders asks for one list on its own instead of adding a section to the
// Exchange report. A section that fails reads null, and here "could not ask"
// must not look like an answer. It also keeps two cmdlets, and the addresses in
// their rows, out of every other Exchange Online query.
func (r *mqlMs365Exchangeonline) spoofedSenders(cmdlet, resource string, args func(int, ExchangeSpoofedSender) map[string]*llx.RawData) ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.Ms365Connection)
	organization, err := r.getOrg()
	if err != nil {
		return nil, err
	}
	if organization == "" {
		return nil, fmt.Errorf("no organization provided, unable to run %s", cmdlet)
	}

	ctx := context.Background()
	token, err := conn.Token().GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{outlookScope}})
	if err != nil {
		return nil, err
	}

	client := newExchangeRestClient(exchangeAdminApiHost, conn.TenantId(), organization, token.Token)
	senders, err := fetchExchangeSpoofedSenders(ctx, client, cmdlet)
	if err != nil {
		return nil, err
	}

	result := make([]any, 0, len(senders))
	for i, s := range senders {
		entry, err := CreateResource(r.MqlRuntime, resource, args(i, s))
		if err != nil {
			return nil, err
		}
		result = append(result, entry)
	}
	return result, nil
}

func (r *mqlMs365Exchangeonline) spoofIntelligenceInsights() ([]any, error) {
	return r.spoofedSenders(cmdletSpoofIntelligenceInsight, ResourceMs365ExchangeonlineSpoofIntelligenceInsight, spoofIntelligenceInsightArgs)
}

func (r *mqlMs365Exchangeonline) tenantAllowBlockListSpoofItems() ([]any, error) {
	return r.spoofedSenders(cmdletTenantAllowBlockListSpoofItems, ResourceMs365ExchangeonlineTenantAllowBlockListSpoofItem, tenantAllowBlockListSpoofItemArgs)
}
