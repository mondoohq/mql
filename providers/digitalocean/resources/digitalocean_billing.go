// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"
	"sync"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// The invoice listing feeds invoices and every history entry's invoice, so
// it is indexed once.
type mqlDigitaloceanBillingInternal struct {
	invoiceIndexOnce sync.Once
	invoiceIndex     map[string]*mqlDigitaloceanBillingInvoice
	invoiceIndexErr  error
}

// listInvoices walks the invoice list. The preview of the current period is
// not an issued invoice and is left out.
func listInvoices(ctx context.Context, svc godo.InvoicesService) ([]godo.InvoiceListItem, error) {
	return paginate(ctx, func(c context.Context, o *godo.ListOptions) ([]godo.InvoiceListItem, *godo.Response, error) {
		page, resp, err := svc.List(c, o)
		if err != nil {
			return nil, resp, err
		}
		if page == nil {
			return nil, resp, nil
		}
		return page.Invoices, resp, nil
	})
}

// invoiceArgs maps one issued invoice.
func invoiceArgs(inv *godo.InvoiceListItem) (map[string]*llx.RawData, error) {
	id, err := resourceID("digitalocean.billing.invoice", inv.InvoiceUUID)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":      llx.StringData(id),
		"uuid":      llx.StringData(inv.InvoiceUUID),
		"amount":    llx.StringData(inv.Amount),
		"period":    llx.StringData(inv.InvoicePeriod),
		"updatedAt": timeOrNull(inv.UpdatedAt),
	}, nil
}

func (r *mqlDigitaloceanBilling) invoices() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	invoices, err := listInvoices(context.Background(), conn.Client().Invoices)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(invoices))
	for i := range invoices {
		args, err := invoiceArgs(&invoices[i])
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.billing.invoice", args)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanBilling) invoiceByUUID(uuid string) (*mqlDigitaloceanBillingInvoice, error) {
	r.invoiceIndexOnce.Do(func() {
		invoices := r.GetInvoices()
		if invoices.Error != nil {
			r.invoiceIndexErr = invoices.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanBillingInvoice, len(invoices.Data))
		for _, i := range invoices.Data {
			if mi, ok := i.(*mqlDigitaloceanBillingInvoice); ok {
				idx[mi.Uuid.Data] = mi
			}
		}
		r.invoiceIndex = idx
	})
	if r.invoiceIndexErr != nil {
		return nil, r.invoiceIndexErr
	}
	return r.invoiceIndex[uuid], nil
}

// listBillingHistory walks the billing history.
func listBillingHistory(ctx context.Context, svc godo.BillingHistoryService) ([]godo.BillingHistoryEntry, error) {
	return paginate(ctx, func(c context.Context, o *godo.ListOptions) ([]godo.BillingHistoryEntry, *godo.Response, error) {
		page, resp, err := svc.List(c, o)
		if err != nil {
			return nil, resp, err
		}
		if page == nil {
			return nil, resp, nil
		}
		return page.BillingHistory, resp, nil
	})
}

// billingHistoryArgs maps one billing history entry. Entries carry no id of
// their own, so their content keys them: a position would shift each time a
// new entry arrives. Two entries equal in every keyed field carry the same
// data, so sharing a cache entry reports nothing wrong.
func billingHistoryArgs(e *godo.BillingHistoryEntry) (map[string]*llx.RawData, error) {
	invoice := ""
	if e.InvoiceUUID != nil {
		invoice = *e.InvoiceUUID
	}
	key := strings.Join([]string{e.Date.UTC().Format(time.RFC3339Nano), e.Type, e.Amount, invoice, e.Description}, "|")
	id, err := resourceID("digitalocean.billing.historyEntry", key)
	if err != nil {
		return nil, err
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(id),
		"type":        llx.StringData(e.Type),
		"description": llx.StringData(e.Description),
		"amount":      llx.StringData(e.Amount),
		"date":        timeOrNull(e.Date),
	}, nil
}

type mqlDigitaloceanBillingHistoryEntryInternal struct {
	cacheBilling     *mqlDigitaloceanBilling
	cacheInvoiceUUID string
}

func (r *mqlDigitaloceanBilling) history() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	entries, err := listBillingHistory(context.Background(), conn.Client().BillingHistory)
	if err != nil {
		return nil, classifyDoError(err)
	}
	out := make([]any, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		args, err := billingHistoryArgs(e)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "digitalocean.billing.historyEntry", args)
		if err != nil {
			return nil, err
		}
		he := res.(*mqlDigitaloceanBillingHistoryEntry)
		he.cacheBilling = r
		if e.InvoiceUUID != nil {
			he.cacheInvoiceUUID = *e.InvoiceUUID
		}
		out = append(out, res)
	}
	return out, nil
}

func (r *mqlDigitaloceanBillingHistoryEntry) invoice() (*mqlDigitaloceanBillingInvoice, error) {
	if r.cacheBilling == nil || r.cacheInvoiceUUID == "" {
		r.Invoice.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	inv, err := r.cacheBilling.invoiceByUUID(r.cacheInvoiceUUID)
	if err != nil {
		return nil, err
	}
	if inv == nil {
		r.Invoice.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return inv, nil
}
