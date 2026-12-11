// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"strings"

	"github.com/microsoftgraph/msgraph-sdk-go/models"
	"github.com/microsoftgraph/msgraph-sdk-go/print"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/ms365/connection"
	"go.mondoo.com/mql/types"
)

// Graph application permissions the Universal Print inventories read with.
const (
	permPrinterReadAll      = "Printer.Read.All"
	permPrinterShareReadAll = "PrinterShare.Read.All"
)

// classifyPrintError classifies a failed Universal Print read. A tenant
// without a Universal Print license is NotApplicable; anything else goes
// through classifyGraphError.
func classifyPrintError(err error, permission string) error {
	if isGraphLicenseRefusal(err) {
		return llx.NotApplicable(transformError(err))
	}
	return classifyGraphError(err, permission)
}

// jobReleaseMethods splits the release methods flag set Graph reports into
// its members. No value reads as null.
func jobReleaseMethods(methods *models.PrintJobReleaseMethods) []any {
	if methods == nil {
		return nil
	}
	res := []any{}
	for _, m := range strings.Split(methods.String(), ",") {
		if m != "" {
			res = append(res, m)
		}
	}
	return res
}

func (a *mqlMicrosoft) printers() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	resp, err := graphClient.Print().Printers().Get(ctx, nil)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterReadAll)
	}
	if resp == nil {
		return []any{}, nil
	}
	printers, err := iterate[models.Printerable](ctx, resp, graphClient.GetAdapter(), models.CreatePrinterCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterReadAll)
	}
	res := []any{}
	for _, p := range printers {
		if p == nil || p.GetId() == nil {
			continue
		}
		mqlPrinter, err := CreateResource(a.MqlRuntime, ResourceMicrosoftPrinter, newPrinterArgs(p))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPrinter)
	}
	return res, nil
}

// newPrinterArgs maps one printer onto the arguments of the printer resource.
func newPrinterArgs(p models.Printerable) map[string]*llx.RawData {
	var pullPrintEnabled *bool
	releaseMethods := llx.NilData
	if support := p.GetPrinterProvidedReleaseSupport(); support != nil {
		pullPrintEnabled = support.GetIsPullPrintEnabled()
		if methods := jobReleaseMethods(support.GetJobReleaseMethods()); methods != nil {
			releaseMethods = llx.ArrayData(methods, types.String)
		}
	}
	return map[string]*llx.RawData{
		"__id":               llx.StringDataPtr(p.GetId()),
		"id":                 llx.StringDataPtr(p.GetId()),
		"displayName":        llx.StringDataPtr(p.GetDisplayName()),
		"manufacturer":       llx.StringDataPtr(p.GetManufacturer()),
		"model":              llx.StringDataPtr(p.GetModel()),
		"isShared":           llx.BoolDataPtr(p.GetIsShared()),
		"isAcceptingJobs":    llx.BoolDataPtr(p.GetIsAcceptingJobs()),
		"hasPhysicalDevice":  llx.BoolDataPtr(p.GetHasPhysicalDevice()),
		"registeredDateTime": graphTimeData(p.GetRegisteredDateTime()),
		"lastSeenDateTime":   graphTimeData(p.GetLastSeenDateTime()),
		"isPullPrintEnabled": llx.BoolDataPtr(pullPrintEnabled),
		"jobReleaseMethods":  releaseMethods,
	}
}

func (a *mqlMicrosoft) printerShares() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	resp, err := graphClient.Print().Shares().Get(ctx, nil)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterShareReadAll)
	}
	if resp == nil {
		return []any{}, nil
	}
	shares, err := iterate[models.PrinterShareable](ctx, resp, graphClient.GetAdapter(), models.CreatePrinterShareCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterShareReadAll)
	}
	res := []any{}
	for _, s := range shares {
		if s == nil || s.GetId() == nil {
			continue
		}
		mqlShare, err := CreateResource(a.MqlRuntime, ResourceMicrosoftPrinterShare, newPrinterShareArgs(s))
		if err != nil {
			return nil, err
		}
		res = append(res, mqlShare)
	}
	return res, nil
}

// newPrinterShareArgs maps one printer share onto the arguments of the share
// resource.
func newPrinterShareArgs(s models.PrinterShareable) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                     llx.StringDataPtr(s.GetId()),
		"id":                       llx.StringDataPtr(s.GetId()),
		"displayName":              llx.StringDataPtr(s.GetDisplayName()),
		"allowAllUsers":            llx.BoolDataPtr(s.GetAllowAllUsers()),
		"holdJobsForSecureRelease": llx.BoolDataPtr(s.GetHoldJobsForSecureRelease()),
		"createdDateTime":          graphTimeData(s.GetCreatedDateTime()),
	}
}

// printer resolves the printer the share publishes against the tenant's
// printer list. A share without a printer, or whose printer is not listed,
// reads null.
func (s *mqlMicrosoftPrinterShare) printer() (*mqlMicrosoftPrinter, error) {
	conn := s.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}
	p, err := graphClient.Print().Shares().ByPrinterShareId(s.Id.Data).Printer().Get(context.Background(),
		&print.SharesItemPrinterRequestBuilderGetRequestConfiguration{
			QueryParameters: &print.SharesItemPrinterRequestBuilderGetQueryParameters{Select: []string{"id"}},
		})
	if err != nil && graphStatusCode(err) != http.StatusNotFound {
		return nil, classifyPrintError(err, permPrinterShareReadAll)
	}
	var id string
	if p != nil {
		id = convert.ToValue(p.GetId())
	}
	printers, err := listedPrinters(s.MqlRuntime, []string{id})
	if err != nil {
		return nil, err
	}
	if len(printers) == 0 {
		s.Printer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return printers[0].(*mqlMicrosoftPrinter), nil
}

// listedPrinters returns the printers of the tenant's printer list whose id
// is in ids, in the order ids lists them.
func listedPrinters(runtime *plugin.Runtime, ids []string) ([]any, error) {
	res, err := CreateResource(runtime, "microsoft", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	all := res.(*mqlMicrosoft).GetPrinters()
	if all.Error != nil {
		return nil, all.Error
	}
	return selectByID(all.Data, convert.SliceAnyToInterface(ids), func(r any) string {
		if p, ok := r.(*mqlMicrosoftPrinter); ok {
			return p.Id.Data
		}
		return ""
	}), nil
}

func (a *mqlMicrosoft) pullPrintPrinters() ([]any, error) {
	conn := a.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	resp, err := graphClient.Print().PullPrintPrinters().Get(ctx, nil)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterReadAll)
	}
	if resp == nil {
		return []any{}, nil
	}
	pullPrinters, err := iterate[models.PullPrintPrinterable](ctx, resp, graphClient.GetAdapter(), models.CreatePullPrintPrinterCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterReadAll)
	}
	res := []any{}
	for _, p := range pullPrinters {
		if p == nil || p.GetId() == nil {
			continue
		}
		mqlPullPrinter, err := CreateResource(a.MqlRuntime, ResourceMicrosoftPullPrintPrinter, map[string]*llx.RawData{
			"__id":               llx.StringDataPtr(p.GetId()),
			"id":                 llx.StringDataPtr(p.GetId()),
			"displayName":        llx.StringDataPtr(p.GetDisplayName()),
			"includeAllPrinters": llx.BoolDataPtr(p.GetIncludeAllPrinters()),
			"registeredDateTime": graphTimeData(p.GetRegisteredDateTime()),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlPullPrinter)
	}
	return res, nil
}

// printers lists the member printers of the pull print printer, resolved
// against the tenant's printer list.
func (p *mqlMicrosoftPullPrintPrinter) printers() ([]any, error) {
	conn := p.MqlRuntime.Connection.(*connection.Ms365Connection)
	graphClient, err := conn.GraphClient()
	if err != nil {
		return nil, err
	}
	ctx := context.Background()
	resp, err := graphClient.Print().PullPrintPrinters().ByPullPrintPrinterId(p.Id.Data).Printers().Get(ctx,
		&print.PullPrintPrintersItemPrintersRequestBuilderGetRequestConfiguration{
			QueryParameters: &print.PullPrintPrintersItemPrintersRequestBuilderGetQueryParameters{Select: []string{"id"}},
		})
	if err != nil {
		return nil, classifyPrintError(err, permPrinterReadAll)
	}
	if resp == nil {
		return []any{}, nil
	}
	members, err := iterate[models.Printerable](ctx, resp, graphClient.GetAdapter(), models.CreatePrinterCollectionResponseFromDiscriminatorValue)
	if err != nil {
		return nil, classifyPrintError(err, permPrinterReadAll)
	}
	ids := make([]string, 0, len(members))
	for _, m := range members {
		if m != nil && m.GetId() != nil {
			ids = append(ids, *m.GetId())
		}
	}
	return listedPrinters(p.MqlRuntime, ids)
}
