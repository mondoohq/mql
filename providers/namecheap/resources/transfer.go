// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/namecheap/connection"
)

// transferEntry is one <Transfer> of namecheap.domains.transfer.getList.
type transferEntry struct {
	TransferID   string `xml:"TransferID,attr"`
	DomainName   string `xml:"DomainName,attr"`
	TransferDate string `xml:"TransferDate,attr"`
	OrderID      string `xml:"OrderID,attr"`
	StatusID     string `xml:"StatusID,attr"`
	Status       string `xml:"Status,attr"`
}

type transferListResponse struct {
	Transfers []transferEntry `xml:"TransferGetListResult>Transfer"`
	Paging    paging          `xml:"Paging"`
}

// listTransfers walks namecheap.domains.transfer.getList over all pages.
func listTransfers(ctx context.Context, conn *connection.NamecheapConnection) ([]transferEntry, error) {
	return walkPages("transfer", func(page int) ([]transferEntry, paging, error) {
		res, err := connection.Call[transferListResponse](ctx, conn, "namecheap.domains.transfer.getList", url.Values{
			"ListType": {"ALL"},
			"Page":     {strconv.Itoa(page)},
			"PageSize": {strconv.Itoa(pageSize)},
		})
		if err != nil {
			return nil, paging{}, err
		}
		return res.Transfers, res.Paging, nil
	})
}

func transferResourceID(t transferEntry) string {
	if id := strings.TrimSpace(t.TransferID); id != "" {
		return "namecheap.transfer/" + id
	}
	return "namecheap.transfer/" + normalizeDomain(t.DomainName) + "/" + t.OrderID + "/" + t.TransferDate
}

func (r *mqlNamecheap) transfers() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.NamecheapConnection)
	list, err := listTransfers(context.Background(), conn)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(list))
	for _, t := range list {
		obj, err := CreateResource(r.MqlRuntime, "namecheap.transfer", map[string]*llx.RawData{
			"__id":       llx.StringData(transferResourceID(t)),
			"id":         intData(t.TransferID),
			"domainName": llx.StringData(t.DomainName),
			"createdAt":  llx.TimeDataPtr(parseDate(t.TransferDate)),
			"orderId":    intData(t.OrderID),
			"statusId":   intData(t.StatusID),
			"status":     llx.StringData(t.Status),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, obj)
	}
	return res, nil
}

// domain resolves the transferred domain through the cached domain list. A
// transfer that has not completed has no domain in the account yet, so it is
// null.
func (r *mqlNamecheapTransfer) domain() (*mqlNamecheapDomain, error) {
	d, err := lookupDomain(r.MqlRuntime, r.DomainName.Data)
	if err != nil {
		return nil, err
	}
	if d == nil {
		r.Domain.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return d, nil
}
