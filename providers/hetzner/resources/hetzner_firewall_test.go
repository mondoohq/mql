// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Synthetic: a firewall response in the shape the Hetzner Cloud API documents,
// with a server that is attached directly and matched by a selector, one that
// two selectors match, and a selector that matches nothing.
func TestFirewallAppliedServerIDs(t *testing.T) {
	read := func(appliedTo string) []any {
		// Any request other than the firewall's own fails the test: the IDs
		// must not cost a call per server.
		runtime := initRuntime(t, nil, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/firewalls/7" {
				t.Errorf("unexpected request %s", r.URL.Path)
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"firewall":{"id":7,"name":"web","labels":{},"rules":[],"applied_to":` + appliedTo + `}}`))
		})
		_, res, err := initHetznerFirewall(runtime, map[string]*llx.RawData{"id": llx.IntData(7)})
		require.NoError(t, err)
		return res.(*mqlHetznerFirewall).AppliedServerIds.Data
	}

	assert.Equal(t, []any{int64(1), int64(2), int64(3)}, read(`[
		{"type":"server","server":{"id":1}},
		{"type":"label_selector","label_selector":{"selector":"app=web"},"applied_to_resources":[
			{"type":"server","server":{"id":1}},{"type":"server","server":{"id":2}}]},
		{"type":"label_selector","label_selector":{"selector":"env=prod"},"applied_to_resources":[
			{"type":"server","server":{"id":2}},{"type":"server","server":{"id":3}}]},
		{"type":"label_selector","label_selector":{"selector":"app=none"},"applied_to_resources":[]}]`))
	assert.Equal(t, []any{}, read(`[]`))
}
