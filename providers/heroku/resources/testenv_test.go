// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/heroku/connection"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/syncx"
)

// testEnv wires a Heroku connection and an MQL runtime to a local HTTP server,
// so a resource can be driven end to end (request, pagination, decode,
// resource construction) with no credentials and no network. Register
// handlers on Mux with the API's real path, e.g. "GET /apps".
type testEnv struct {
	Mux     *http.ServeMux
	Runtime *plugin.Runtime
}

func setupTestEnv(t *testing.T) *testEnv {
	t.Helper()
	mux := http.NewServeMux()
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	conn := connection.NewHerokuConnectionWithClient(1, &inventory.Asset{}, &inventory.Config{Type: "heroku"},
		connection.NewService(server.URL, "test-key", nil))
	return &testEnv{
		Mux: mux,
		Runtime: &plugin.Runtime{
			Resources:  &syncx.Map[plugin.Resource]{},
			Connection: conn,
			Callback:   &testCallbacks{},
		},
	}
}

// serveJSON answers path with a fixed JSON body.
func (e *testEnv) serveJSON(path, body string) {
	e.Mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, body)
	})
}

// serveError answers path with a Heroku error body.
func (e *testEnv) serveError(path string, status int, id string) {
	e.Mux.HandleFunc(path, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		fmt.Fprintf(w, `{"id":%q,"message":"%s"}`, id, http.StatusText(status))
	})
}

func (e *testEnv) root(t *testing.T) *mqlHeroku {
	t.Helper()
	root, err := herokuRoot(e.Runtime)
	if err != nil {
		t.Fatalf("create root: %v", err)
	}
	return root
}

type testCallbacks struct{}

func (p *testCallbacks) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	return &plugin.DataRes{
		Data: &llx.Primitive{Type: string(types.Resource(req.Resource))},
	}, nil
}

func (p *testCallbacks) GetRecording(req *plugin.DataReq) (*plugin.ResourceData, error) {
	return &plugin.ResourceData{}, nil
}

func (p *testCallbacks) Collect(req *plugin.DataRes) error { return nil }
