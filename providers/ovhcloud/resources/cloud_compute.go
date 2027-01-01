// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

// mqlOvhcloudCloudProjectInternal holds the indexes that resolve an
// instance's or a volume's references through the project's cached lists, so
// N instances cost one list call per kind, not N lookups.
type mqlOvhcloudCloudProjectInternal struct {
	flavorIndex   lazyIndex[any]
	imageIndex    lazyIndex[any]
	sshKeyIndex   lazyIndex[any]
	instanceIndex lazyIndex[any]
	volumesByInst lazyIndex[[]string]

	volumeIndex       lazyIndex[any]
	snapshotsByVolume lazyIndex[[]any]
	backupsByVolume   lazyIndex[[]any]
	// backupRefusals holds, per region, the refusal that left the region out
	// of volumeBackups. It is written before the list is returned.
	backupRefusalsMu sync.Mutex
	backupRefusals   map[string]error

	securityGroupIndex lazyIndex[any]
	instanceBindings   lazyIndex[instanceBinding]
	instancesByGroup   lazyIndex[[]any]

	floatingIPInstances lazyIndex[string]
	floatingIPsByInst   lazyIndex[[]any]

	listenersMu       sync.Mutex
	listenersByRegion map[string][]listenerRecord

	poolsByRegion          regionLists[poolRecord]
	healthMonitorsByRegion regionLists[healthMonitorRecord]
	l7PoliciesByRegion     regionLists[l7PolicyRecord]
}

// volumeRecord is one element of GET /cloud/project/{serviceName}/volume.
type volumeRecord struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Description      string   `json:"description"`
	Region           string   `json:"region"`
	AvailabilityZone string   `json:"availabilityZone"`
	Status           string   `json:"status"`
	Type             string   `json:"type"`
	Size             int64    `json:"size"`
	Bootable         bool     `json:"bootable"`
	AttachedTo       []string `json:"attachedTo"`
	PlanCode         string   `json:"planCode"`
	CreationDate     ovhTime  `json:"creationDate"`
}

// isEncryptedVolumeType reports whether a volume type encrypts data at rest.
// OVHcloud names its LUKS-encrypted types with a `-luks` suffix
// (classic-luks, high-speed-luks, high-speed-gen2-luks).
func isEncryptedVolumeType(t string) bool {
	return strings.HasSuffix(strings.ToLower(strings.TrimSpace(t)), "-luks")
}

type mqlOvhcloudCloudProjectVolumeInternal struct {
	projectID   string
	instanceIDs []string
}

func (r *mqlOvhcloudCloudProject) volumes() ([]any, error) {
	var recs []volumeRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/volume", "publicCloudProject:apiovh:volume/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		v, err := newResource[*mqlOvhcloudCloudProjectVolume](r.MqlRuntime, ResourceOvhcloudCloudProjectVolume, map[string]*llx.RawData{
			"__id":             llx.StringData("volume/" + r.Id.Data + "/" + rec.ID),
			"id":               llx.StringData(rec.ID),
			"name":             llx.StringData(rec.Name),
			"description":      llx.StringData(rec.Description),
			"region":           llx.StringData(rec.Region),
			"availabilityZone": llx.StringData(rec.AvailabilityZone),
			"status":           llx.StringData(rec.Status),
			"type":             llx.StringData(rec.Type),
			"sizeGb":           llx.IntData(rec.Size),
			"bootable":         llx.BoolData(rec.Bootable),
			"encrypted":        llx.BoolData(isEncryptedVolumeType(rec.Type)),
			"planCode":         llx.StringData(rec.PlanCode),
			"createdAt":        rec.CreationDate.data(),
		})
		if err != nil {
			return nil, err
		}
		v.projectID = r.Id.Data
		v.instanceIDs = rec.AttachedTo
		res = append(res, v)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectVolume) instances() ([]any, error) {
	if len(r.instanceIDs) == 0 {
		return []any{}, nil
	}
	p, err := projectByID(r.MqlRuntime, r.projectID)
	if err != nil {
		return nil, err
	}
	index, err := p.instanceIndex.get(func() (map[string]any, error) {
		list := p.GetInstances()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectInstance).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	return pick(index, r.instanceIDs), nil
}

// flavorRecord is one element of GET /cloud/project/{serviceName}/flavor.
type flavorRecord struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Region    string `json:"region"`
	Type      string `json:"type"`
	OSType    string `json:"osType"`
	VCPUs     int64  `json:"vcpus"`
	RAM       int64  `json:"ram"`
	Disk      int64  `json:"disk"`
	Available bool   `json:"available"`
}

func (r *mqlOvhcloudCloudProject) flavors() ([]any, error) {
	var recs []flavorRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/flavor", "publicCloudProject:apiovh:flavor/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		f, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectFlavor, map[string]*llx.RawData{
			// Flavor ids are unique per region, and a region lists each
			// flavor once.
			"__id":      llx.StringData("flavor/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
			"id":        llx.StringData(rec.ID),
			"name":      llx.StringData(rec.Name),
			"region":    llx.StringData(rec.Region),
			"type":      llx.StringData(rec.Type),
			"osType":    llx.StringData(rec.OSType),
			"vcpus":     llx.IntData(rec.VCPUs),
			"ramGb":     llx.IntData(rec.RAM),
			"diskGb":    llx.IntData(rec.Disk),
			"available": llx.BoolData(rec.Available),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

// imageRecord is one element of GET /cloud/project/{serviceName}/image.
type imageRecord struct {
	ID           string   `json:"id"`
	Name         string   `json:"name"`
	Region       string   `json:"region"`
	Type         string   `json:"type"`
	Visibility   string   `json:"visibility"`
	Status       string   `json:"status"`
	User         string   `json:"user"`
	MinDisk      int64    `json:"minDisk"`
	MinRAM       int64    `json:"minRam"`
	FlavorType   string   `json:"flavorType"`
	Tags         []string `json:"tags"`
	CreationDate ovhTime  `json:"creationDate"`
}

func (r *mqlOvhcloudCloudProject) images() ([]any, error) {
	var recs []imageRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/image", "publicCloudProject:apiovh:image/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		img, err := CreateResource(r.MqlRuntime, ResourceOvhcloudCloudProjectImage, map[string]*llx.RawData{
			"__id":       llx.StringData("image/" + r.Id.Data + "/" + rec.Region + "/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"name":       llx.StringData(rec.Name),
			"region":     llx.StringData(rec.Region),
			"type":       llx.StringData(rec.Type),
			"visibility": llx.StringData(rec.Visibility),
			"status":     llx.StringData(rec.Status),
			"user":       llx.StringData(rec.User),
			"minDiskGb":  llx.IntData(rec.MinDisk),
			"minRamMb":   llx.IntData(rec.MinRAM),
			"flavorType": llx.StringData(rec.FlavorType),
			"tags":       llx.ArrayData(strSlice(rec.Tags), types.String),
			"createdAt":  rec.CreationDate.data(),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, img)
	}
	return res, nil
}

// sshKeyRecord is one element of GET /cloud/project/{serviceName}/sshkey.
// The public key is read only to derive its type; the key itself is no field.
type sshKeyRecord struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	PublicKey string   `json:"publicKey"`
	Regions   []string `json:"regions"`
}

// sshKeyDetailRecord is GET /cloud/project/{serviceName}/sshkey/{keyId}. Only
// this route returns the fingerprint; the list leaves it out.
type sshKeyDetailRecord struct {
	Fingerprint string `json:"fingerPrint"`
}

type mqlOvhcloudCloudProjectSshKeyInternal struct {
	projectID string
}

// sshKeyType returns the key type of an OpenSSH public key line, such as
// ssh-ed25519, or "" when the line has no recognizable type.
func sshKeyType(publicKey string) string {
	fields := strings.Fields(publicKey)
	if len(fields) == 0 {
		return ""
	}
	t := fields[0]
	if strings.HasPrefix(t, "ssh-") || strings.HasPrefix(t, "ecdsa-") || strings.HasPrefix(t, "sk-") {
		return t
	}
	return ""
}

func (r *mqlOvhcloudCloudProject) sshKeys() ([]any, error) {
	var recs []sshKeyRecord
	if err := apiGet(r.MqlRuntime, r.basePath()+"/sshkey", "publicCloudProject:apiovh:sshkey/get", &recs); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		k, err := newResource[*mqlOvhcloudCloudProjectSshKey](r.MqlRuntime, ResourceOvhcloudCloudProjectSshKey, map[string]*llx.RawData{
			"__id":    llx.StringData("sshKey/" + r.Id.Data + "/" + rec.ID),
			"id":      llx.StringData(rec.ID),
			"name":    llx.StringData(rec.Name),
			"keyType": llx.StringData(sshKeyType(rec.PublicKey)),
			"regions": llx.ArrayData(strSlice(rec.Regions), types.String),
		})
		if err != nil {
			return nil, err
		}
		k.projectID = r.Id.Data
		res = append(res, k)
	}
	return res, nil
}

func (r *mqlOvhcloudCloudProjectSshKey) fingerprint() (string, error) {
	var rec sshKeyDetailRecord
	path := "/cloud/project/" + esc(r.projectID) + "/sshkey/" + esc(r.Id.Data)
	if err := apiGet(r.MqlRuntime, path, "publicCloudProject:apiovh:sshkey/get", &rec); err != nil {
		return "", err
	}
	return rec.Fingerprint, nil
}

// regionalKey keys a per-region object (flavors and images have ids that are
// unique only within a region).
func regionalKey(region, id string) string {
	return region + "/" + id
}

func (r *mqlOvhcloudCloudProjectInstance) project() (*mqlOvhcloudCloudProject, error) {
	return projectByID(r.MqlRuntime, r.projectID)
}

func (r *mqlOvhcloudCloudProjectInstance) flavor() (*mqlOvhcloudCloudProjectFlavor, error) {
	if r.FlavorId.Data == "" {
		setNull(&r.Flavor)
		return nil, nil
	}
	p, err := r.project()
	if err != nil {
		return nil, err
	}
	index, err := p.flavorIndex.get(func() (map[string]any, error) {
		list := p.GetFlavors()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string {
			f := x.(*mqlOvhcloudCloudProjectFlavor)
			return regionalKey(f.Region.Data, f.Id.Data)
		}), nil
	})
	if err != nil {
		return nil, err
	}
	if f, ok := index[regionalKey(r.Region.Data, r.FlavorId.Data)]; ok {
		return f.(*mqlOvhcloudCloudProjectFlavor), nil
	}
	// A retired flavor is no longer listed.
	setNull(&r.Flavor)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectInstance) image() (*mqlOvhcloudCloudProjectImage, error) {
	if r.ImageId.Data == "" {
		setNull(&r.Image)
		return nil, nil
	}
	p, err := r.project()
	if err != nil {
		return nil, err
	}
	index, err := p.imageIndex.get(func() (map[string]any, error) {
		list := p.GetImages()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string {
			img := x.(*mqlOvhcloudCloudProjectImage)
			return regionalKey(img.Region.Data, img.Id.Data)
		}), nil
	})
	if err != nil {
		return nil, err
	}
	if img, ok := index[regionalKey(r.Region.Data, r.ImageId.Data)]; ok {
		return img.(*mqlOvhcloudCloudProjectImage), nil
	}
	// An image that was deleted, or replaced by a newer public build, is no
	// longer listed.
	setNull(&r.Image)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectInstance) sshKey() (*mqlOvhcloudCloudProjectSshKey, error) {
	if r.SshKeyId.Data == "" {
		setNull(&r.SshKey)
		return nil, nil
	}
	p, err := r.project()
	if err != nil {
		return nil, err
	}
	index, err := p.sshKeyIndex.get(func() (map[string]any, error) {
		list := p.GetSshKeys()
		if list.Error != nil {
			return nil, list.Error
		}
		return indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectSshKey).Id.Data }), nil
	})
	if err != nil {
		return nil, err
	}
	if k, ok := index[r.SshKeyId.Data]; ok {
		return k.(*mqlOvhcloudCloudProjectSshKey), nil
	}
	// The key was deleted after the instance was created.
	setNull(&r.SshKey)
	return nil, nil
}

func (r *mqlOvhcloudCloudProjectInstance) volumes() ([]any, error) {
	p, err := r.project()
	if err != nil {
		return nil, err
	}
	list := p.GetVolumes()
	if list.Error != nil {
		return nil, list.Error
	}
	byInstance, err := p.volumesByInst.get(func() (map[string][]string, error) {
		return volumeIDsByInstance(list.Data), nil
	})
	if err != nil {
		return nil, err
	}
	index := indexBy(list.Data, func(x any) string { return x.(*mqlOvhcloudCloudProjectVolume).Id.Data })
	return pick(index, byInstance[r.Id.Data]), nil
}

// volumeIDsByInstance inverts the volumes' attachedTo lists: instance id to
// the ids of the volumes attached to it, in the order of the volume list.
func volumeIDsByInstance(volumes []any) map[string][]string {
	m := map[string][]string{}
	for _, x := range volumes {
		v := x.(*mqlOvhcloudCloudProjectVolume)
		for _, inst := range v.instanceIDs {
			m[inst] = append(m[inst], v.Id.Data)
		}
	}
	return m
}
