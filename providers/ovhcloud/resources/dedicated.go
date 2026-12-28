// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// dedicatedServerRecord is GET /dedicated/server/{serviceName}. The rescue
// SSH key and the boot script are left out of the struct: neither says
// anything about posture that the other fields do not.
type dedicatedServerRecord struct {
	Name             string       `json:"name"`
	ServerID         int64        `json:"serverId"`
	IP               string       `json:"ip"`
	Reverse          string       `json:"reverse"`
	OS               string       `json:"os"`
	State            string       `json:"state"`
	PowerState       string       `json:"powerState"`
	Monitoring       bool         `json:"monitoring"`
	NoIntervention   bool         `json:"noIntervention"`
	ProfessionalUse  bool         `json:"professionalUse"`
	SupportLevel     string       `json:"supportLevel"`
	Datacenter       string       `json:"datacenter"`
	Region           string       `json:"region"`
	AvailabilityZone string       `json:"availabilityZone"`
	CommercialRange  string       `json:"commercialRange"`
	Rack             string       `json:"rack"`
	LinkSpeed        *int64       `json:"linkSpeed"`
	RescueMail       string       `json:"rescueMail"`
	BootID           *int64       `json:"bootId"`
	IAM              *iamMetadata `json:"iam"`
}

type mqlOvhcloudDedicatedServerInternal struct {
	bootID *int64
}

func newDedicatedServer(runtime *plugin.Runtime, name string) (plugin.Resource, error) {
	var rec dedicatedServerRecord
	if err := apiGet(runtime, "/dedicated/server/"+esc(name), "dedicatedServer:apiovh:get", &rec); err != nil {
		return nil, err
	}
	if rec.Name == "" {
		rec.Name = name
	}
	s, err := newResource[*mqlOvhcloudDedicatedServer](runtime, ResourceOvhcloudDedicatedServer, map[string]*llx.RawData{
		"__id":              llx.StringData("dedicatedServer/" + rec.Name),
		"name":              llx.StringData(rec.Name),
		"displayName":       rec.IAM.displayName(),
		"serverId":          llx.IntData(rec.ServerID),
		"ip":                llx.StringData(rec.IP),
		"reverse":           llx.StringData(rec.Reverse),
		"os":                llx.StringData(rec.OS),
		"state":             llx.StringData(rec.State),
		"powerState":        llx.StringData(rec.PowerState),
		"monitoringEnabled": llx.BoolData(rec.Monitoring),
		"noIntervention":    llx.BoolData(rec.NoIntervention),
		"professionalUse":   llx.BoolData(rec.ProfessionalUse),
		"supportLevel":      llx.StringData(rec.SupportLevel),
		"datacenter":        llx.StringData(rec.Datacenter),
		"region":            llx.StringData(rec.Region),
		"availabilityZone":  llx.StringData(rec.AvailabilityZone),
		"commercialRange":   llx.StringData(rec.CommercialRange),
		"rack":              llx.StringData(rec.Rack),
		"linkSpeed":         llx.IntDataPtr(rec.LinkSpeed),
		"rescueMail":        llx.StringData(rec.RescueMail),
		"urn":               rec.IAM.urn(),
		"tags":              rec.IAM.tags(),
	})
	if err != nil {
		return nil, err
	}
	s.bootID = rec.BootID
	return s, nil
}

// bootType reads the server's boot entry: one call per server, made only
// when bootType or isInRescueMode is queried. The server record carries the
// boot id but not its type; whether a cheaper source exists (the boot list
// of a server, or netboot in the server record) needs a live account to
// confirm, so this stays per server.
func (r *mqlOvhcloudDedicatedServer) bootType() (string, error) {
	if r.bootID == nil {
		setNull(&r.BootType)
		return "", nil
	}
	var rec struct {
		BootType string `json:"bootType"`
	}
	path := "/dedicated/server/" + esc(r.Name.Data) + "/boot/" + strconv.FormatInt(*r.bootID, 10)
	if err := apiGet(r.MqlRuntime, path, "dedicatedServer:apiovh:boot/get", &rec); err != nil {
		return "", err
	}
	return rec.BootType, nil
}

func (r *mqlOvhcloudDedicatedServer) isInRescueMode() (bool, error) {
	t := r.GetBootType()
	if t.Error != nil {
		return false, t.Error
	}
	return t.Data == "rescue", nil
}

func (r *mqlOvhcloudDedicatedServer) basePath() string {
	return "/dedicated/server/" + esc(r.Name.Data)
}

func (r *mqlOvhcloudDedicatedServer) ips() ([]any, error) {
	var ips []string
	if err := apiGet(r.MqlRuntime, r.basePath()+"/ips", "dedicatedServer:apiovh:ips/get", &ips); err != nil {
		return nil, err
	}
	return strSlice(ips), nil
}

// networkInterfaceRecord is GET
// /dedicated/server/{serviceName}/networkInterfaceController/{mac}.
type networkInterfaceRecord struct {
	MAC                     string  `json:"mac"`
	LinkType                string  `json:"linkType"`
	VirtualNetworkInterface *string `json:"virtualNetworkInterface"`
}

func (r *mqlOvhcloudDedicatedServer) networkInterfaces() ([]any, error) {
	base := r.basePath() + "/networkInterfaceController"
	var macs []string
	if err := apiGet(r.MqlRuntime, base, "dedicatedServer:apiovh:networkInterfaceController/get", &macs); err != nil {
		return nil, err
	}
	perMAC := forEachConcurrent(macs, detailFetchConcurrency, func(mac string) (networkInterfaceRecord, error) {
		var rec networkInterfaceRecord
		err := apiGet(r.MqlRuntime, base+"/"+esc(mac), "dedicatedServer:apiovh:networkInterfaceController/get", &rec)
		return rec, err
	})
	recs := make([]networkInterfaceRecord, 0, len(macs))
	for i := range macs {
		if err := perMAC[i].err; err != nil {
			if isNotFoundErr(err) {
				continue
			}
			return nil, err
		}
		recs = append(recs, perMAC[i].value)
	}
	return toDictList(recs)
}
