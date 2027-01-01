// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// IAM actions of the server feature routes read here.
const (
	actionServerBackupStorageGet       = "dedicatedServer:apiovh:features/backupFTP/get"
	actionServerBackupStorageAccessGet = "dedicatedServer:apiovh:features/backupFTP/access/get"
	actionServerIpmiGet                = "dedicatedServer:apiovh:features/ipmi/get"
)

// dedicatedServerRecord is GET /dedicated/server/{serviceName}
// (dedicated.server.DedicatedWithIAM). rescueSshKey is the public key used
// in rescue mode, by the schema's description. The boot script is left out
// of the struct: its content is free text the account writes.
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
	RescueSSHKey     *string      `json:"rescueSshKey"`
	RootDevice       *string      `json:"rootDevice"`
	BootID           *int64       `json:"bootId"`
	IAM              *iamMetadata `json:"iam"`
}

type mqlOvhcloudDedicatedServerInternal struct {
	bootID *int64
	// backupStorage and ipmi each feed several fields from one call.
	backupStorage lazyFeature[backupStorageRecord]
	ipmi          lazyFeature[ipmiRecord]
}

// lazyFeature holds the record of an optional feature of a server, read at
// most once. A nil record after a read means the server does not have the
// feature. A failed read is not kept: the next call reads again.
type lazyFeature[T any] struct {
	mu   sync.Mutex
	done bool
	rec  *T
}

func (l *lazyFeature[T]) get(fetch func() (*T, error)) (*T, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.done {
		return l.rec, nil
	}
	rec, err := fetch()
	if err != nil {
		return nil, err
	}
	l.rec, l.done = rec, true
	return rec, nil
}

// publicKey is the stored rescue SSH key, or nil when the server has none.
// A key of whitespace only is none.
func (rec *dedicatedServerRecord) publicKey() *string {
	if rec.RescueSSHKey == nil || strings.TrimSpace(*rec.RescueSSHKey) == "" {
		return nil
	}
	return rec.RescueSSHKey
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
		"__id":                   llx.StringData("dedicatedServer/" + rec.Name),
		"name":                   llx.StringData(rec.Name),
		"displayName":            rec.IAM.displayName(),
		"serverId":               llx.IntData(rec.ServerID),
		"ip":                     llx.StringData(rec.IP),
		"reverse":                llx.StringData(rec.Reverse),
		"os":                     llx.StringData(rec.OS),
		"state":                  llx.StringData(rec.State),
		"powerState":             llx.StringData(rec.PowerState),
		"monitoringEnabled":      llx.BoolData(rec.Monitoring),
		"noIntervention":         llx.BoolData(rec.NoIntervention),
		"professionalUse":        llx.BoolData(rec.ProfessionalUse),
		"supportLevel":           llx.StringData(rec.SupportLevel),
		"datacenter":             llx.StringData(rec.Datacenter),
		"region":                 llx.StringData(rec.Region),
		"availabilityZone":       llx.StringData(rec.AvailabilityZone),
		"commercialRange":        llx.StringData(rec.CommercialRange),
		"rack":                   llx.StringData(rec.Rack),
		"linkSpeed":              llx.IntDataPtr(rec.LinkSpeed),
		"rescueMail":             llx.StringData(rec.RescueMail),
		"rescueSshKeyConfigured": llx.BoolData(rec.publicKey() != nil),
		"rescueSshKey":           llx.StringDataPtr(rec.publicKey()),
		"rootDevice":             llx.StringDataPtr(rec.RootDevice),
		"urn":                    rec.IAM.urn(),
		"tags":                   rec.IAM.tags(),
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

// readFeature reads the record of an optional feature of the server. The
// API answers 404 for an object that does not exist, so a 404 on a feature
// route is a server without the feature and reads as a nil record. Every
// other failure, a refusal included, is an error.
func readFeature[T any](r *mqlOvhcloudDedicatedServer, feature, action string) (*T, error) {
	var rec T
	if err := apiGet(r.MqlRuntime, r.basePath()+"/features/"+feature, action, &rec); err != nil {
		if isNotFoundErr(err) {
			return nil, nil
		}
		return nil, err
	}
	return &rec, nil
}

// backupStorageRecord is GET
// /dedicated/server/{serviceName}/features/backupFTP
// (dedicated.server.BackupFtp). quota and usage are left out: each carries
// its own unit, which the schema does not fix.
type backupStorageRecord struct {
	FTPBackupName string  `json:"ftpBackupName"`
	Type          string  `json:"type"`
	ReadOnlyDate  ovhTime `json:"readOnlyDate"`
}

func (r *mqlOvhcloudDedicatedServer) backupStorageRecord() (*backupStorageRecord, error) {
	return r.backupStorage.get(func() (*backupStorageRecord, error) {
		return readFeature[backupStorageRecord](r, "backupFTP", actionServerBackupStorageGet)
	})
}

func (r *mqlOvhcloudDedicatedServer) backupStorageEnabled() (bool, error) {
	rec, err := r.backupStorageRecord()
	if err != nil {
		return false, err
	}
	return rec != nil, nil
}

func (r *mqlOvhcloudDedicatedServer) backupStorageName() (string, error) {
	rec, err := r.backupStorageRecord()
	if err != nil {
		return "", err
	}
	if rec == nil || rec.FTPBackupName == "" {
		setNull(&r.BackupStorageName)
		return "", nil
	}
	return rec.FTPBackupName, nil
}

func (r *mqlOvhcloudDedicatedServer) backupStorageType() (string, error) {
	rec, err := r.backupStorageRecord()
	if err != nil {
		return "", err
	}
	if rec == nil || rec.Type == "" {
		setNull(&r.BackupStorageType)
		return "", nil
	}
	return rec.Type, nil
}

func (r *mqlOvhcloudDedicatedServer) backupStorageReadOnlyAt() (*time.Time, error) {
	rec, err := r.backupStorageRecord()
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.ReadOnlyDate.Time() == nil {
		setNull(&r.BackupStorageReadOnlyAt)
		return nil, nil
	}
	return rec.ReadOnlyDate.Time(), nil
}

// backupStorageAccessRecord is GET
// /dedicated/server/{serviceName}/features/backupFTP/access/{ipBlock}
// (dedicated.server.BackupFtpAcl).
type backupStorageAccessRecord struct {
	IPBlock    string  `json:"ipBlock"`
	FTP        *bool   `json:"ftp"`
	NFS        *bool   `json:"nfs"`
	CIFS       *bool   `json:"cifs"`
	IsApplied  *bool   `json:"isApplied"`
	LastUpdate ovhTime `json:"lastUpdate"`
}

// backupStorageAccessID carries the server as well as the block: two servers
// can each allow the same block.
func backupStorageAccessID(server, block string) string {
	return "dedicatedServer/" + server + "/backupStorageAccessRule/" + block
}

func (r *mqlOvhcloudDedicatedServer) backupStorageAccessRules() ([]any, error) {
	server := r.Name.Data
	base := r.basePath() + "/features/backupFTP/access"
	var blocks []string
	if err := apiGet(r.MqlRuntime, base, actionServerBackupStorageAccessGet, &blocks); err != nil {
		if isNotFoundErr(err) {
			// A server without backup storage has no access list.
			return []any{}, nil
		}
		return nil, err
	}
	return fetchEach(r.MqlRuntime, blocks, func(runtime *plugin.Runtime, block string) (plugin.Resource, error) {
		var rec backupStorageAccessRecord
		// The block is one path segment, so the slash of its CIDR notation
		// is escaped.
		if err := apiGet(runtime, base+"/"+esc(block), actionServerBackupStorageAccessGet, &rec); err != nil {
			return nil, err
		}
		if rec.IPBlock == "" {
			rec.IPBlock = block
		}
		return CreateResource(runtime, ResourceOvhcloudDedicatedServerBackupStorageAccessRule, map[string]*llx.RawData{
			"__id":        llx.StringData(backupStorageAccessID(server, rec.IPBlock)),
			"ipBlock":     llx.StringData(rec.IPBlock),
			"ftpEnabled":  llx.BoolDataPtr(rec.FTP),
			"nfsEnabled":  llx.BoolDataPtr(rec.NFS),
			"cifsEnabled": llx.BoolDataPtr(rec.CIFS),
			"applied":     llx.BoolDataPtr(rec.IsApplied),
			"updatedAt":   rec.LastUpdate.data(),
		})
	})
}

// ipmiRecord is GET /dedicated/server/{serviceName}/features/ipmi
// (dedicated.server.Ipmi). Only this route is read: /features/ipmi/access
// answers with the value of a console session and is never called.
type ipmiRecord struct {
	Activated         *bool                  `json:"activated"`
	SupportedFeatures *ipmiSupportedFeatures `json:"supportedFeatures"`
}

// ipmiSupportedFeatures is dedicated.server.IpmiSupportedFeatures.
type ipmiSupportedFeatures struct {
	KvmipHTML5URL       bool `json:"kvmipHtml5URL"`
	KvmipJnlp           bool `json:"kvmipJnlp"`
	SerialOverLanSSHKey bool `json:"serialOverLanSshKey"`
	SerialOverLanURL    bool `json:"serialOverLanURL"`
}

// methods names the supported access methods by their API property names,
// which are also the values of dedicated.server.IpmiAccessTypeEnum.
func (f ipmiSupportedFeatures) methods() []any {
	res := []any{}
	if f.KvmipHTML5URL {
		res = append(res, "kvmipHtml5URL")
	}
	if f.KvmipJnlp {
		res = append(res, "kvmipJnlp")
	}
	if f.SerialOverLanSSHKey {
		res = append(res, "serialOverLanSshKey")
	}
	if f.SerialOverLanURL {
		res = append(res, "serialOverLanURL")
	}
	return res
}

func (r *mqlOvhcloudDedicatedServer) ipmiRecord() (*ipmiRecord, error) {
	return r.ipmi.get(func() (*ipmiRecord, error) {
		return readFeature[ipmiRecord](r, "ipmi", actionServerIpmiGet)
	})
}

func (r *mqlOvhcloudDedicatedServer) ipmiEnabled() (bool, error) {
	rec, err := r.ipmiRecord()
	if err != nil {
		return false, err
	}
	if rec == nil || rec.Activated == nil {
		setNull(&r.IpmiEnabled)
		return false, nil
	}
	return *rec.Activated, nil
}

func (r *mqlOvhcloudDedicatedServer) ipmiAccessMethods() ([]any, error) {
	rec, err := r.ipmiRecord()
	if err != nil {
		return nil, err
	}
	if rec == nil || rec.SupportedFeatures == nil {
		setNull(&r.IpmiAccessMethods)
		return nil, nil
	}
	return rec.SupportedFeatures.methods(), nil
}
