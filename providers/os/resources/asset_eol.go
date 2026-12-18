// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/providers-sdk/v1/upstream/mvd"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// FIXME: DEPRECATED, update in v10.0 vv
// This code moved to the core provider and is replaced by the code there
func initAssetEol(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(shared.Connection)
	platform := conn.Asset().Platform
	eolPlatform := mvd.NewMvdPlatform(platform)

	mcc := runtime.Upstream
	if mcc == nil || mcc.ApiEndpoint == "" {
		return nil, nil, resources.MissingUpstreamError{}
	}

	// get new mvd client
	scannerClient, err := mvd.NewAdvisoryScannerClient(mcc.ApiEndpoint, mcc.HttpClient, mcc.Plugins...)
	if err != nil {
		return nil, nil, err
	}

	eolInfo, err := scannerClient.IsEol(context.Background(), eolPlatform)
	if err != nil {
		return nil, nil, err
	}

	log.Debug().Str("name", eolPlatform.Name).Str("release", eolPlatform.Release).Str("title", eolPlatform.Title).Msg("search for eol information")
	eolDate, err := eolInfo.EolTime()
	if err != nil {
		return nil, nil, err
	}
	if eolDate == nil {
		eolDate = &llx.NeverFutureTime
	}

	res := mqlAssetEol{
		MqlRuntime: runtime,
		DocsUrl:    plugin.TValue[string]{Data: eolInfo.DocsUrl, State: plugin.StateIsSet},
		ProductUrl: plugin.TValue[string]{Data: eolInfo.ProductUrl, State: plugin.StateIsSet},
		Date:       plugin.TValue[*time.Time]{Data: eolDate, State: plugin.StateIsSet},
	}

	return nil, &res, nil
}

// ^^

// FIXME: DEPRECATED, update in v10.0 vv
func (s *mqlMondooEol) id() (string, error) {
	return "product:" + s.Product.Data + ":" + s.Version.Data, nil
}

func (s *mqlMondooEol) date() (*time.Time, error) {
	name := s.Product.Data
	version := s.Version.Data

	// Without a product and release there is nothing to look up.
	if name == "" {
		return nil, errors.New("mondoo.eol needs a product, for example mondoo.eol(product: \"debian\", version: \"12\")")
	}
	if version == "" {
		return nil, errors.New("mondoo.eol needs a version for product " + strconv.Quote(name))
	}

	mcc := s.MqlRuntime.Upstream
	if mcc == nil || mcc.ApiEndpoint == "" {
		return nil, resources.MissingUpstreamError{}
	}

	// get new mvd client
	scannerClient, err := mvd.NewAdvisoryScannerClient(mcc.ApiEndpoint, mcc.HttpClient, mcc.Plugins...)
	if err != nil {
		return nil, err
	}

	platformEolInfo, err := scannerClient.IsEol(context.Background(), &mvd.Platform{
		Name:    name,
		Release: version,
	})
	if err != nil {
		return nil, err
	}

	eolDate, err := platformEolInfo.EolTime()
	if err != nil {
		return nil, err
	}
	if eolDate == nil {
		eolDate = &llx.NeverFutureTime
	}

	return eolDate, nil
}

// ^^
