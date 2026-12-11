// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"testing"

	"github.com/digitalocean/godo"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestInvoiceArgs(t *testing.T) {
	// Measured: invoice list, DigitalOcean API, 2026-12-10. The API sends
	// year 1 for updated_at, which reads null. UUID replaced.
	raw := `{"invoice_uuid":"11111111-2222-4333-8444-555555555555","amount":"0.18","invoice_period":"2026-11","updated_at":"0001-01-01T00:00:00Z"}`
	var inv godo.InvoiceListItem
	require.NoError(t, json.Unmarshal([]byte(raw), &inv))

	args, err := invoiceArgs(&inv)
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.billing.invoice/11111111-2222-4333-8444-555555555555", args["__id"].Value)
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", args["uuid"].Value)
	assert.Equal(t, "0.18", args["amount"].Value)
	assert.Equal(t, "2026-11", args["period"].Value)
	assert.Nil(t, args["updatedAt"].Value)

	// Synthetic: an invoice that does report an update time.
	inv = godo.InvoiceListItem{}
	require.NoError(t, json.Unmarshal([]byte(`{"invoice_uuid":"inv-2","amount":"1.00","invoice_period":"2026-10","updated_at":"2026-11-01T05:27:35Z"}`), &inv))
	args, err = invoiceArgs(&inv)
	require.NoError(t, err)
	assertRawTime(t, "2026-11-01T05:27:35Z", args["updatedAt"], "updatedAt")
}

func TestBillingHistoryArgs(t *testing.T) {
	// Measured: billing history, DigitalOcean API, 2026-12-10. Card digits
	// and UUID replaced.
	raw := `[
	  {"description":"Payment (Visa ending in 0000)","amount":"-1.12","invoice_id":null,"invoice_uuid":null,"date":"2026-12-01T10:38:32Z","type":"Payment"},
	  {"description":"Invoice for November 2026","amount":"0.18","invoice_id":"500000001","invoice_uuid":"11111111-2222-4333-8444-555555555555","date":"2026-12-01T08:57:38Z","type":"Invoice"}
	]`
	var entries []godo.BillingHistoryEntry
	require.NoError(t, json.Unmarshal([]byte(raw), &entries))
	require.Len(t, entries, 2)

	pay, err := billingHistoryArgs(&entries[0])
	require.NoError(t, err)
	assert.Equal(t, "digitalocean.billing.historyEntry/2026-12-01T10:38:32Z|Payment|-1.12||Payment (Visa ending in 0000)", pay["__id"].Value)
	assert.Equal(t, "Payment", pay["type"].Value)
	assert.Equal(t, "Payment (Visa ending in 0000)", pay["description"].Value)
	assert.Equal(t, "-1.12", pay["amount"].Value)
	assertRawTime(t, "2026-12-01T10:38:32Z", pay["date"], "date")
	assert.Nil(t, entries[0].InvoiceUUID, "a payment links no invoice")

	inv, err := billingHistoryArgs(&entries[1])
	require.NoError(t, err)
	assert.NotEqual(t, pay["__id"].Value, inv["__id"].Value)
	assert.Equal(t, "Invoice", inv["type"].Value)
	assert.Equal(t, "0.18", inv["amount"].Value)
	require.NotNil(t, entries[1].InvoiceUUID)
	assert.Equal(t, "11111111-2222-4333-8444-555555555555", *entries[1].InvoiceUUID)
}
