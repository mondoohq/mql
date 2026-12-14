// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// Synthetic: an organization with two registered private endpoints and a
// service referencing one of them plus an ID the organization does not list.
func TestServicePrivateEndpoints(t *testing.T) {
	runtime := newFakeRuntime(t, map[string]string{
		"/organizations/org1": `{"result":{"id":"org1","name":"o","privateEndpoints":[
			{"id":"vpce-111","description":"prod vpc","cloudProvider":"aws","region":"us-east-1"},
			{"id":"vpce-222","description":"stage vpc","cloudProvider":"aws","region":"us-east-1"}]}}`,
		"/organizations/org1/services": `{"result":[{"id":"s1","name":"prod","privateEndpointIds":["vpce-111","vpce-999"]},
			{"id":"s2","name":"public","privateEndpointIds":[]}]}`,
	})
	org, err := NewResource(runtime, "clickhousecloud.organization", map[string]*llx.RawData{})
	if err != nil {
		t.Fatal(err)
	}
	services := org.(*mqlClickhousecloudOrganization).GetServices()
	if services.Error != nil || len(services.Data) != 2 {
		t.Fatalf("services = %v, %v", services.Data, services.Error)
	}

	s1 := services.Data[0].(*mqlClickhousecloudService)
	eps, err := s1.privateEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(eps) != 2 {
		t.Fatalf("got %d endpoints, want 2", len(eps))
	}
	known := eps[0].(*mqlClickhousecloudPrivateEndpoint)
	if known.Id.Data != "vpce-111" || known.Description.Data != "prod vpc" || known.Region.Data != "us-east-1" {
		t.Errorf("known endpoint = %+v", known)
	}
	unknown := eps[1].(*mqlClickhousecloudPrivateEndpoint)
	if unknown.Id.Data != "vpce-999" || !unknown.Description.IsNull() || !unknown.CloudProvider.IsNull() {
		t.Errorf("unlisted endpoint = %+v", unknown)
	}

	s2 := services.Data[1].(*mqlClickhousecloudService)
	if eps, err := s2.privateEndpoints(); err != nil || len(eps) != 0 {
		t.Errorf("service without endpoints = %v, %v", eps, err)
	}
}

// Synthetic: a service built without its organization (as a cached resource
// would be) still resolves its endpoints through the organization.
func TestServicePrivateEndpointsWithoutCachedOrg(t *testing.T) {
	runtime := newFakeRuntime(t, map[string]string{
		"/organizations/org1": `{"result":{"id":"org1","name":"o","privateEndpoints":[{"id":"pe-1","cloudProvider":"gcp","region":"us-east1"}]}}`,
	})
	svc, err := CreateResource(runtime, "clickhousecloud.service", map[string]*llx.RawData{
		"__id":               llx.StringData("org1/service/s1"),
		"id":                 llx.StringData("s1"),
		"privateEndpointIds": llx.ArrayData([]any{"pe-1"}, types.String),
	})
	if err != nil {
		t.Fatal(err)
	}
	eps, err := svc.(*mqlClickhousecloudService).privateEndpoints()
	if err != nil || len(eps) != 1 || eps[0].(*mqlClickhousecloudPrivateEndpoint).CloudProvider.Data != "gcp" {
		t.Errorf("endpoints = %v, %v", eps, err)
	}
}
