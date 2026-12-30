// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/linode/linodego"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

type mqlLinodeServiceTransferInternal struct {
	cacheInstanceIDs []int
}

func (r *mqlLinode) serviceTransfers() ([]any, error) {
	transfers, err := conn(r.MqlRuntime).Client().ListAccountServiceTransfer(ctx(), allPages())
	if err != nil {
		return nil, classifyError(err, scopeAccount)
	}
	out := make([]any, 0, len(transfers))
	for i := range transfers {
		res, err := CreateResource(r.MqlRuntime, "linode.serviceTransfer", serviceTransferArgs(&transfers[i]))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlLinodeServiceTransfer)
		m.cacheInstanceIDs = transfers[i].Entities.Linodes
		out = append(out, m)
	}
	return out, nil
}

// serviceTransferArgs maps a transfer to its fields. The token is left out:
// whoever holds it can accept the transfer.
func serviceTransferArgs(t *linodego.AccountServiceTransfer) map[string]*llx.RawData {
	ids := make([]any, 0, len(t.Entities.Linodes))
	for _, id := range t.Entities.Linodes {
		ids = append(ids, int64(id))
	}
	return map[string]*llx.RawData{
		"__id":        llx.StringData(serviceTransferID(t)),
		"status":      optString(string(t.Status)),
		"outgoing":    llx.BoolData(t.IsSender),
		"createdAt":   llx.TimeDataPtr(t.Created),
		"updatedAt":   llx.TimeDataPtr(t.Updated),
		"expiresAt":   llx.TimeDataPtr(t.Expiry),
		"instanceIds": llx.ArrayData(ids, types.Int),
	}
}

// serviceTransferID is the cache id of a transfer. The API identifies a
// transfer only by its token, which is a secret, so the id is a SHA-256
// digest over the token, the creation time and the instance ids: stable
// between scans, distinct per transfer, and it does not give the token away.
func serviceTransferID(t *linodego.AccountServiceTransfer) string {
	h := sha256.New()
	h.Write([]byte(t.Token))
	h.Write([]byte{0})
	if t.Created != nil {
		h.Write([]byte(t.Created.UTC().Format(time.RFC3339)))
	}
	for _, id := range t.Entities.Linodes {
		fmt.Fprintf(h, "\x00%d", id)
	}
	return "linode.serviceTransfer/" + hex.EncodeToString(h.Sum(nil))
}

// instances resolves the transferred instances through the root instance
// list. Ids of instances this account does not hold are skipped.
func (r *mqlLinodeServiceTransfer) instances() ([]any, error) {
	return instancesByID(r.MqlRuntime, r.cacheInstanceIDs)
}
