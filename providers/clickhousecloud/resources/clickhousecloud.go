// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/clickhousecloud/connection"
	"go.mondoo.com/mql/types"
)

func (r *mqlClickhousecloud) id() (string, error) {
	return "clickhousecloud", nil
}

func clickhousecloudConn(runtime *plugin.Runtime) *connection.ClickhousecloudConnection {
	return runtime.Connection.(*connection.ClickhousecloudConnection)
}

// toAnySlice converts a string slice to []any for llx.
func toAnySlice(in []string) []any {
	out := make([]any, 0, len(in))
	for _, s := range in {
		out = append(out, s)
	}
	return out
}

// optionalStrings is a list the API may leave out. An absent list is null, an
// empty one stays empty.
func optionalStrings(in []string) *llx.RawData {
	if in == nil {
		return llx.NilData
	}
	return llx.ArrayData(toAnySlice(in), types.String)
}

// timeData parses an RFC3339 timestamp into llx time data, or a set-null value
// when the string is empty or unparseable.
func timeData(s string) *llx.RawData {
	if s == "" {
		return llx.NilData
	}
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return llx.NilData
	}
	return llx.TimeData(t)
}

// refusal classifies a ClickHouse Cloud authorization failure as an llx error
// kind: HTTP 401 is Unauthenticated, HTTP 403 is Forbidden. Any other error is
// returned unchanged.
func refusal(err error) error {
	var pe *connection.PermissionError
	if !errors.As(err, &pe) {
		return err
	}
	if pe.StatusCode == http.StatusUnauthorized {
		return llx.Unauthenticated(err)
	}
	return llx.Forbidden(err)
}

// pemCertificates parses a PEM bundle into network.certificate resources. An
// empty bundle is an empty list. A block that does not parse is skipped by the
// certificates resource rather than failing the list.
func pemCertificates(runtime *plugin.Runtime, pem string) ([]any, error) {
	pem = strings.TrimSpace(pem)
	if pem == "" {
		return []any{}, nil
	}
	certs, err := runtime.CreateSharedResource("certificates", map[string]*llx.RawData{
		"pem": llx.StringData(pem + "\n"),
	})
	if err != nil {
		return nil, err
	}
	list, err := runtime.GetSharedData("certificates", certs.MqlID(), "list")
	if err != nil {
		return nil, err
	}
	items, ok := list.Value.([]any)
	if !ok {
		return nil, errors.New("unexpected certificate list type")
	}
	return items, nil
}
