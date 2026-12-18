// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"

	"github.com/IBM-Cloud/power-go-client/clients/instance"
	"github.com/IBM-Cloud/power-go-client/helpers"
	"github.com/IBM-Cloud/power-go-client/power/client/p_cloud_snapshots"
	"github.com/IBM-Cloud/power-go-client/power/models"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ibm/connection"
)

// ---- snapshots ----

type mqlIbmPowerSnapshotInternal struct {
	cacheWorkspace  *mqlIbmPowerWorkspace
	cacheInstanceID string
	cacheRemoteCrn  string
	cacheRemoteID   string
}

// snapshots lists the workspace's instance snapshots through the v2 snapshot
// API, which carries the remote peer snapshot of a replicated snapshot. The
// SDK's instance clients wrap only the v1 API, so this calls the generated
// client the wrappers are built on.
func (r *mqlIbmPowerWorkspace) snapshots() ([]any, error) {
	c := conn(r.MqlRuntime)
	sess, err := c.PowerSession(r.Zone.Data)
	if err != nil {
		return nil, err
	}
	params := p_cloud_snapshots.NewPcloudV2CloudinstancesSnapshotsGetallParams().
		WithTimeout(helpers.PIGetTimeOut).
		WithCloudInstanceID(r.Id.Data)
	resp, err := sess.Power.PCloudSnapshots.PcloudV2CloudinstancesSnapshotsGetallContext(connection.Context(), params, sess.AuthInfo(r.Id.Data))
	if err != nil {
		return nil, classifyError(err, "power-iaas.cloud-instance.read")
	}
	out := []any{}
	if resp == nil || resp.Payload == nil {
		return out, nil
	}
	for _, s := range resp.Payload.Snapshots {
		if s == nil {
			continue
		}
		res, err := CreateResource(r.MqlRuntime, "ibm.power.snapshot", powerSnapshotArgs(r.Id.Data, s))
		if err != nil {
			return nil, err
		}
		m := res.(*mqlIbmPowerSnapshot)
		m.cacheWorkspace = r
		m.cacheInstanceID = s.PvmInstanceID
		if p := s.RemotePeerSnapshot; p != nil {
			m.cacheRemoteID = derefStr(p.ID)
			if p.Crn != nil {
				m.cacheRemoteCrn = string(*p.Crn)
			}
		}
		out = append(out, m)
	}
	return out, nil
}

func powerSnapshotArgs(workspaceID string, s *models.SnapshotV2) map[string]*llx.RawData {
	crn := ""
	if s.Crn != nil {
		crn = string(*s.Crn)
	}
	args := map[string]*llx.RawData{
		"__id":                  llx.StringData("ibm.power.snapshot/" + workspaceID + "/" + derefStr(s.SnapshotID)),
		"id":                    strData(s.SnapshotID),
		"crn":                   llx.StringData(crn),
		"name":                  strData(s.Name),
		"description":           llx.StringData(s.Description),
		"type":                  strData(s.Type),
		"status":                llx.StringData(s.Status),
		"statusDetail":          llx.StringData(s.StatusDetail),
		"percentComplete":       llx.IntData(s.PercentComplete),
		"createdAt":             powerTime(s.CreationDate),
		"updatedAt":             dateTimeData(s.LastUpdateDate),
		"completedAt":           dateTimeData(s.CompletionDate),
		"zonalCompletedAt":      dateTimeData(s.ZonalCompletionDate),
		"tags":                  stringsData(s.UserTags),
		"remoteCopyStatus":      llx.StringData(""),
		"remoteCopyCompletedAt": llx.NilData,
	}
	if p := s.RemotePeerSnapshot; p != nil {
		args["remoteCopyStatus"] = strData(p.Status)
		args["remoteCopyCompletedAt"] = powerTime(p.CompletionDate)
	}
	return args
}

// crnServiceInstance returns the service-instance segment of a CRN, which
// for a Power Virtual Server resource is its workspace's GUID:
// crn:v1:<cloud>:<type>:power-iaas:<zone>:a/<account>:<workspace>:<resource-type>:<id>
func crnServiceInstance(crn string) string {
	parts := strings.Split(crn, ":")
	if len(parts) < 10 || parts[0] != "crn" {
		return ""
	}
	return parts[7]
}

func (r *mqlIbmPowerSnapshot) instance() (*mqlIbmPowerInstance, error) {
	if r.cacheWorkspace == nil || r.cacheInstanceID == "" {
		nullResource(&r.Instance)
		return nil, nil
	}
	return resolveOne(&r.Instance, r.cacheWorkspace.GetInstances(), r.cacheInstanceID, func(i *mqlIbmPowerInstance) string { return i.Id.Data })
}

// remoteCopy resolves the peer snapshot through the snapshots of the
// workspace its CRN names.
func (r *mqlIbmPowerSnapshot) remoteCopy() (*mqlIbmPowerSnapshot, error) {
	wsID := crnServiceInstance(r.cacheRemoteCrn)
	if wsID == "" || r.cacheRemoteID == "" {
		nullResource(&r.RemoteCopy)
		return nil, nil
	}
	all, err := allPowerWorkspaces(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	ws, ok := pickOneByID(all, wsID, func(w *mqlIbmPowerWorkspace) string { return w.Id.Data })
	if !ok {
		nullResource(&r.RemoteCopy)
		return nil, nil
	}
	return resolveOne(&r.RemoteCopy, ws.GetSnapshots(), r.cacheRemoteID, func(s *mqlIbmPowerSnapshot) string { return s.Id.Data })
}

func (r *mqlIbmPowerInstance) snapshots() ([]any, error) {
	if r.cacheWorkspace == nil {
		return []any{}, nil
	}
	list := r.cacheWorkspace.GetSnapshots()
	if list.Error != nil {
		return nil, list.Error
	}
	out := []any{}
	for _, e := range list.Data {
		if s := e.(*mqlIbmPowerSnapshot); s.cacheInstanceID == r.Id.Data {
			out = append(out, s)
		}
	}
	return out, nil
}

// ---- datacenter snapshot capabilities ----

// powerDatacenter reads the datacenter of the workspace's zone once per
// connection.
func (r *mqlIbmPowerWorkspace) powerDatacenter() (*models.Datacenter, error) {
	c := conn(r.MqlRuntime)
	v, err := c.Memo("power/datacenter/"+r.Zone.Data, func() (any, error) {
		sess, err := c.PowerSession(r.Zone.Data)
		if err != nil {
			return nil, err
		}
		return instance.NewIBMPIDatacenterClient(connection.Context(), sess, r.Id.Data).Get(r.Zone.Data)
	})
	if err != nil {
		return nil, classifyError(err, "")
	}
	return v.(*models.Datacenter), nil
}

// powerSnapshotSupport reads whether a datacenter supports zonal and
// regional snapshots; nil when it does not report the capability.
func powerSnapshotSupport(dc *models.Datacenter) (zonal, regional *bool) {
	if dc == nil || dc.CapabilitiesDetails == nil {
		return nil, nil
	}
	if z := dc.CapabilitiesDetails.ZonalSnapshots; z != nil {
		zonal = z.Enabled
	}
	if rs := dc.CapabilitiesDetails.RegionalSnapshots; rs != nil {
		regional = rs.Enabled
	}
	return zonal, regional
}

func boolOrNull(field *plugin.TValue[bool], v *bool) (bool, error) {
	if v == nil {
		nullResource(field)
		return false, nil
	}
	return *v, nil
}

func (r *mqlIbmPowerWorkspace) zonalSnapshotsSupported() (bool, error) {
	dc, err := r.powerDatacenter()
	if err != nil {
		return false, err
	}
	zonal, _ := powerSnapshotSupport(dc)
	return boolOrNull(&r.ZonalSnapshotsSupported, zonal)
}

func (r *mqlIbmPowerWorkspace) regionalSnapshotsSupported() (bool, error) {
	dc, err := r.powerDatacenter()
	if err != nil {
		return false, err
	}
	_, regional := powerSnapshotSupport(dc)
	return boolOrNull(&r.RegionalSnapshotsSupported, regional)
}

// ---- instance network boot ----

// powerNetboot is an instance's network boot configuration, flattened; an
// empty value is one the instance does not have.
type powerNetboot struct {
	bootMode, operatingMode                                    string
	iscsiTargetIPAddress, iscsiTargetName, iscsiTargetPort     string
	iscsiInitiatorName, nfsServerIPAddress, nfsServerDirectory string
}

func newPowerNetboot(cfg *models.PVMInstanceNetbootConfig) powerNetboot {
	var n powerNetboot
	if cfg == nil {
		return n
	}
	n.bootMode = cfg.BootMode
	n.operatingMode = cfg.OperatingMode
	if i := cfg.Iscsi; i != nil {
		n.iscsiTargetIPAddress = i.TargetIPAddress
		n.iscsiTargetName = i.TargetName
		n.iscsiTargetPort = i.TargetPort
		n.iscsiInitiatorName = i.InitiatorName
	}
	if f := cfg.Nfs; f != nil {
		n.nfsServerIPAddress = derefStr(f.ServerIPAddress)
		n.nfsServerDirectory = derefStr(f.ServerDirectory)
	}
	return n
}

// netboot reads the instance's network boot configuration, which only the
// per-instance read returns, once for all netboot fields.
func (r *mqlIbmPowerInstance) netboot() (powerNetboot, error) {
	if r.cacheWorkspace == nil {
		return powerNetboot{}, nil
	}
	c := conn(r.MqlRuntime)
	ws := r.cacheWorkspace
	v, err := c.Memo("power/instance/"+ws.Id.Data+"/"+r.Id.Data, func() (any, error) {
		sess, err := c.PowerSession(ws.Zone.Data)
		if err != nil {
			return nil, err
		}
		return instance.NewIBMPIInstanceClient(connection.Context(), sess, ws.Id.Data).Get(r.Id.Data)
	})
	if err != nil {
		return powerNetboot{}, classifyError(err, "power-iaas.cloud-instance.read")
	}
	p := v.(*models.PVMInstance)
	if p == nil {
		return powerNetboot{}, nil
	}
	return newPowerNetboot(p.NetBoot), nil
}

func (r *mqlIbmPowerInstance) netbootString(field *plugin.TValue[string], pick func(powerNetboot) string) (string, error) {
	n, err := r.netboot()
	if err != nil {
		return "", err
	}
	if v := pick(n); v != "" {
		return v, nil
	}
	nullResource(field)
	return "", nil
}

func (r *mqlIbmPowerInstance) netbootBootMode() (string, error) {
	return r.netbootString(&r.NetbootBootMode, func(n powerNetboot) string { return n.bootMode })
}

func (r *mqlIbmPowerInstance) netbootOperatingMode() (string, error) {
	return r.netbootString(&r.NetbootOperatingMode, func(n powerNetboot) string { return n.operatingMode })
}

func (r *mqlIbmPowerInstance) netbootIscsiTargetIpAddress() (string, error) {
	return r.netbootString(&r.NetbootIscsiTargetIpAddress, func(n powerNetboot) string { return n.iscsiTargetIPAddress })
}

func (r *mqlIbmPowerInstance) netbootIscsiTargetName() (string, error) {
	return r.netbootString(&r.NetbootIscsiTargetName, func(n powerNetboot) string { return n.iscsiTargetName })
}

func (r *mqlIbmPowerInstance) netbootIscsiTargetPort() (string, error) {
	return r.netbootString(&r.NetbootIscsiTargetPort, func(n powerNetboot) string { return n.iscsiTargetPort })
}

func (r *mqlIbmPowerInstance) netbootIscsiInitiatorName() (string, error) {
	return r.netbootString(&r.NetbootIscsiInitiatorName, func(n powerNetboot) string { return n.iscsiInitiatorName })
}

func (r *mqlIbmPowerInstance) netbootNfsServerIpAddress() (string, error) {
	return r.netbootString(&r.NetbootNfsServerIpAddress, func(n powerNetboot) string { return n.nfsServerIPAddress })
}

func (r *mqlIbmPowerInstance) netbootNfsServerDirectory() (string, error) {
	return r.netbootString(&r.NetbootNfsServerDirectory, func(n powerNetboot) string { return n.nfsServerDirectory })
}
