// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/digitalocean/godo"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/digitalocean/connection"
)

// mqlDigitaloceanInternal holds parent-resource caches that let
// typed-ref accessors avoid re-scanning the full droplet / firewall /
// vpc list on every call. Indexes are built lazily on first access
// via sync.Once.
type mqlDigitaloceanInternal struct {
	vpcIndexOnce sync.Once
	vpcIndex     map[string]*mqlDigitaloceanVpc
	vpcIndexErr  error

	dropletIndexOnce sync.Once
	dropletIndex     map[int64]*mqlDigitaloceanDroplet
	dropletIndexErr  error

	projectIndexOnce sync.Once
	projectIndex     map[string]*mqlDigitaloceanProject
	projectIndexErr  error

	// projectByURN maps the URN of every resource assigned to a project
	// (do:<type>:<id>) to that project, for resources whose own API does
	// not report the project they belong to.
	projectByURNOnce sync.Once
	projectByURN     map[string]*mqlDigitaloceanProject
	projectByURNErr  error

	databaseIndexOnce sync.Once
	databaseIndex     map[string]*mqlDigitaloceanDatabase
	databaseIndexErr  error

	vectorDatabaseIndexOnce sync.Once
	vectorDatabaseIndex     map[string]*mqlDigitaloceanVectorDatabase
	vectorDatabaseIndexErr  error

	certificateIndexOnce sync.Once
	certificateIndex     map[string]*mqlDigitaloceanCertificate
	certificateIndexErr  error

	k8sClusterIndexOnce sync.Once
	k8sClusterIndex     map[string]*mqlDigitaloceanKubernetesCluster
	k8sClusterIndexErr  error

	loadBalancerIndexOnce sync.Once
	loadBalancerIndex     map[string]*mqlDigitaloceanLoadBalancer
	loadBalancerIndexErr  error

	volumeIndexOnce sync.Once
	volumeIndex     map[string]*mqlDigitaloceanVolume
	volumeIndexErr  error

	snapshotIndexOnce sync.Once
	snapshotIndex     map[string]*mqlDigitaloceanSnapshot
	// snapshotsBySource groups the same snapshots by the resource they were
	// taken from, keyed "<resourceType>/<resourceId>", so a volume or droplet
	// can list its own snapshots without a per-resource API call.
	snapshotsBySource map[string][]any
	snapshotIndexErr  error

	imageIndexOnce sync.Once
	imageIndex     map[int64]*mqlDigitaloceanImage
	imageIndexErr  error

	firewallIndexOnce sync.Once
	firewallByDroplet map[int64][]*mqlDigitaloceanFirewall
	firewallByTag     map[string][]*mqlDigitaloceanFirewall
	firewallIndexErr  error

	partnerAttachmentIndexOnce sync.Once
	partnerAttachmentIndex     map[string]*mqlDigitaloceanPartnerAttachment
	partnerAttachmentIndexErr  error

	sizeIndexOnce sync.Once
	sizeIndex     map[string]*mqlDigitaloceanSize
	sizeIndexErr  error

	// backupPolicyIndex maps droplet id to its automated-backup schedule.
	// Droplets without a policy are absent from the map rather than
	// present with a zero value, so callers can tell "no policy" from
	// "policy with zero retention". See digitalocean_droplet_backup.go.
	backupPolicyIndexOnce sync.Once
	backupPolicyIndex     map[int64]dropletBackupPolicy
	backupPolicyIndexErr  error

	// spacesBucketIndex maps bucket name to bucket so a Spaces key grant
	// resolves through the account's bucket listing instead of one lookup
	// per grant.
	spacesBucketIndexOnce sync.Once
	spacesBucketIndex     map[string]*mqlDigitaloceanSpacesBucket
	spacesBucketIndexErr  error

	// databaseByNameIndex maps cluster name to cluster. App Platform names
	// an OpenSearch log destination by cluster name rather than by id, so
	// that edge cannot go through databaseIndex.
	databaseByNameIndexOnce sync.Once
	databaseByNameIndex     map[string]*mqlDigitaloceanDatabase
	databaseByNameIndexErr  error

	// subnetIndex maps subnet id to subnet across every VPC, so a droplet,
	// load balancer, or cluster resolves its subnet from the VPCs' subnet
	// lists instead of one lookup per resource.
	subnetIndexOnce sync.Once
	subnetIndex     map[string]*mqlDigitaloceanVpcSubnet
	subnetIndexErr  error

	// signalsConsents is the team's Signals consent listing, read once and
	// shared by every hosted agent config and the team-level inference
	// consent.
	signalsConsentsOnce sync.Once
	signalsConsents     *godo.SignalsListConsentsResponse
	signalsConsentsErr  error

	// actionGatewayCredentialIndex maps provider credential id to credential,
	// so a connection resolves its credential from the listing.
	actionGatewayCredentialIndexOnce sync.Once
	actionGatewayCredentialIndex     map[string]*mqlDigitaloceanActionGatewayProviderCredential
	actionGatewayCredentialIndexErr  error

	// insightsChannelIndex maps notification channel id to channel, so an
	// alert rule resolves its channels from the listing.
	insightsChannelIndexOnce sync.Once
	insightsChannelIndex     map[string]*mqlDigitaloceanInsightsNotificationChannel
	insightsChannelIndexErr  error

	// logExportDestinationIndex maps log export destination id to
	// destination, so a policy resolves its destination from the listing.
	logExportDestinationIndexOnce sync.Once
	logExportDestinationIndex     map[string]*mqlDigitaloceanInsightsLogExportDestination
	logExportDestinationIndexErr  error

	// insightsAlertRuleIndex maps alert rule id to rule, so an alert instance
	// resolves the rule that fired from the listing.
	insightsAlertRuleIndexOnce sync.Once
	insightsAlertRuleIndex     map[string]*mqlDigitaloceanInsightsAlertRule
	insightsAlertRuleIndexErr  error

	// hostedAgentConfigIndex maps hosted agent config id to config, so a
	// resource naming a config resolves it from the listing.
	hostedAgentConfigIndexOnce sync.Once
	hostedAgentConfigIndex     map[string]*mqlDigitaloceanHostedAgentConfig
	hostedAgentConfigIndexErr  error

	// pendingReclaimIndex maps droplet id to the time a scheduled spot
	// reclaim is estimated to happen. Droplets with nothing scheduled are
	// absent from the map.
	pendingReclaimIndexOnce sync.Once
	pendingReclaimIndex     map[int64]time.Time
	pendingReclaimIndexErr  error

	// hostedAgentSessionIndex maps hosted agent session id to session, so a
	// config, trigger, workspace, or forked session resolves the sessions it
	// names from the listing.
	hostedAgentSessionIndexOnce sync.Once
	hostedAgentSessionIndex     map[string]*mqlDigitaloceanHostedAgentSession
	hostedAgentSessionIndexErr  error

	// hostedAgentWorkspaceIndex maps persistent workspace id to workspace, so
	// a session resolves the workspace it attaches from the listing.
	hostedAgentWorkspaceIndexOnce sync.Once
	hostedAgentWorkspaceIndex     map[string]*mqlDigitaloceanHostedAgentWorkspace
	hostedAgentWorkspaceIndexErr  error

	// agentDataRegions is the set of regions Agent Data Services is offered
	// in, read once and shared by the workspace and token listings.
	agentDataRegionsOnce sync.Once
	agentDataRegions     []string
	agentDataRegionsErr  error

	// agentDataWorkspaceIndex maps workspace uuid to workspace, so a token
	// resolves the workspaces it is bound to from the listing.
	agentDataWorkspaceIndexOnce sync.Once
	agentDataWorkspaceIndex     map[string]*mqlDigitaloceanAgentDataWorkspace
	agentDataWorkspaceIndexErr  error

	// appIndex maps App Platform app id to app, so a database trusted source
	// resolves the app it admits from the listing.
	appIndexOnce sync.Once
	appIndex     map[string]*mqlDigitaloceanApp
	appIndexErr  error

	// tagIndex maps tag name to tag, so a database trusted source resolves
	// the tag it admits from the listing.
	tagIndexOnce sync.Once
	tagIndex     map[string]*mqlDigitaloceanTag
	tagIndexErr  error

	// sshKeyIndex maps both the id and the fingerprint of each SSH key to
	// the key, because an autoscale template may name a key either way.
	sshKeyIndexOnce sync.Once
	sshKeyIndex     map[string]*mqlDigitaloceanSshKey
	sshKeyIndexErr  error
}

// appByID resolves an App Platform app by id from the account's app list.
func (r *mqlDigitalocean) appByID(id string) (*mqlDigitaloceanApp, error) {
	r.appIndexOnce.Do(func() {
		apps := r.GetApps()
		if apps.Error != nil {
			r.appIndexErr = apps.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanApp, len(apps.Data))
		for _, a := range apps.Data {
			if ma, ok := a.(*mqlDigitaloceanApp); ok {
				idx[ma.Id.Data] = ma
			}
		}
		r.appIndex = idx
	})
	if r.appIndexErr != nil {
		return nil, r.appIndexErr
	}
	return r.appIndex[id], nil
}

// tagByName resolves a tag by name from the account's tag list.
func (r *mqlDigitalocean) tagByName(name string) (*mqlDigitaloceanTag, error) {
	r.tagIndexOnce.Do(func() {
		tags := r.GetTags()
		if tags.Error != nil {
			r.tagIndexErr = tags.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanTag, len(tags.Data))
		for _, t := range tags.Data {
			if mt, ok := t.(*mqlDigitaloceanTag); ok {
				idx[mt.Name.Data] = mt
			}
		}
		r.tagIndex = idx
	})
	if r.tagIndexErr != nil {
		return nil, r.tagIndexErr
	}
	return r.tagIndex[name], nil
}

// sshKeysByRef resolves SSH keys named by id or fingerprint from the
// account's key list, skipping any that are not found.
func (r *mqlDigitalocean) sshKeysByRef(refs []string) ([]any, error) {
	if len(refs) == 0 {
		return []any{}, nil
	}
	r.sshKeyIndexOnce.Do(func() {
		keys := r.GetSshKeys()
		if keys.Error != nil {
			r.sshKeyIndexErr = keys.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanSshKey, len(keys.Data))
		for _, k := range keys.Data {
			mk, ok := k.(*mqlDigitaloceanSshKey)
			if !ok {
				continue
			}
			idx[strconv.FormatInt(mk.Id.Data, 10)] = mk
			if mk.Fingerprint.Data != "" {
				idx[mk.Fingerprint.Data] = mk
			}
		}
		r.sshKeyIndex = idx
	})
	if r.sshKeyIndexErr != nil {
		return nil, r.sshKeyIndexErr
	}
	out := make([]any, 0, len(refs))
	seen := map[*mqlDigitaloceanSshKey]struct{}{}
	for _, ref := range refs {
		k, ok := r.sshKeyIndex[strings.TrimSpace(ref)]
		if !ok {
			continue
		}
		if _, dup := seen[k]; dup {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, k)
	}
	return out, nil
}

// partnerAttachmentByID resolves a partner attachment by its ID from the
// account-wide list, caching the index. Partner attachments reference
// their parent and children by UUID, which matches the attachment ID.
func (r *mqlDigitalocean) partnerAttachmentByID(id string) (*mqlDigitaloceanPartnerAttachment, error) {
	r.partnerAttachmentIndexOnce.Do(func() {
		attachments := r.GetPartnerAttachments()
		if attachments.Error != nil {
			r.partnerAttachmentIndexErr = attachments.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanPartnerAttachment, len(attachments.Data))
		for _, a := range attachments.Data {
			ma := a.(*mqlDigitaloceanPartnerAttachment)
			idx[ma.Id.Data] = ma
		}
		r.partnerAttachmentIndex = idx
	})
	if r.partnerAttachmentIndexErr != nil {
		return nil, r.partnerAttachmentIndexErr
	}
	return r.partnerAttachmentIndex[id], nil
}

func parentDigitalocean(runtime *plugin.Runtime) (*mqlDigitalocean, error) {
	parent, err := CreateResource(runtime, "digitalocean", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	return parent.(*mqlDigitalocean), nil
}

func (r *mqlDigitalocean) vpcByID(uuid string) (*mqlDigitaloceanVpc, error) {
	r.vpcIndexOnce.Do(func() {
		vpcs := r.GetVpcs()
		if vpcs.Error != nil {
			r.vpcIndexErr = vpcs.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanVpc, len(vpcs.Data))
		for _, v := range vpcs.Data {
			mv := v.(*mqlDigitaloceanVpc)
			idx[mv.Id.Data] = mv
		}
		r.vpcIndex = idx
	})
	if r.vpcIndexErr != nil {
		return nil, r.vpcIndexErr
	}
	return r.vpcIndex[uuid], nil
}

func (r *mqlDigitalocean) projectByID(id string) (*mqlDigitaloceanProject, error) {
	r.projectIndexOnce.Do(func() {
		projects := r.GetProjects()
		if projects.Error != nil {
			r.projectIndexErr = projects.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanProject, len(projects.Data))
		for _, p := range projects.Data {
			mp := p.(*mqlDigitaloceanProject)
			idx[mp.Id.Data] = mp
		}
		r.projectIndex = idx
	})
	if r.projectIndexErr != nil {
		return nil, r.projectIndexErr
	}
	return r.projectIndex[id], nil
}

func (r *mqlDigitalocean) databaseByID(id string) (*mqlDigitaloceanDatabase, error) {
	r.databaseIndexOnce.Do(func() {
		databases := r.GetDatabases()
		if databases.Error != nil {
			r.databaseIndexErr = databases.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanDatabase, len(databases.Data))
		for _, d := range databases.Data {
			md := d.(*mqlDigitaloceanDatabase)
			idx[md.Id.Data] = md
		}
		r.databaseIndex = idx
	})
	if r.databaseIndexErr != nil {
		return nil, r.databaseIndexErr
	}
	return r.databaseIndex[id], nil
}

func (r *mqlDigitalocean) vectorDatabaseByID(id string) (*mqlDigitaloceanVectorDatabase, error) {
	r.vectorDatabaseIndexOnce.Do(func() {
		vdbs := r.GetVectorDatabases()
		if vdbs.Error != nil {
			r.vectorDatabaseIndexErr = vdbs.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanVectorDatabase, len(vdbs.Data))
		for _, v := range vdbs.Data {
			mv := v.(*mqlDigitaloceanVectorDatabase)
			idx[mv.Id.Data] = mv
		}
		r.vectorDatabaseIndex = idx
	})
	if r.vectorDatabaseIndexErr != nil {
		return nil, r.vectorDatabaseIndexErr
	}
	return r.vectorDatabaseIndex[id], nil
}

func (r *mqlDigitalocean) certificateByID(id string) (*mqlDigitaloceanCertificate, error) {
	r.certificateIndexOnce.Do(func() {
		certs := r.GetCertificates()
		if certs.Error != nil {
			r.certificateIndexErr = certs.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanCertificate, len(certs.Data))
		for _, c := range certs.Data {
			mc := c.(*mqlDigitaloceanCertificate)
			idx[mc.Id.Data] = mc
		}
		r.certificateIndex = idx
	})
	if r.certificateIndexErr != nil {
		return nil, r.certificateIndexErr
	}
	return r.certificateIndex[id], nil
}

func (r *mqlDigitalocean) ensureK8sClusterIndex() error {
	r.k8sClusterIndexOnce.Do(func() {
		clusters := r.GetKubernetesClusters()
		if clusters.Error != nil {
			r.k8sClusterIndexErr = clusters.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanKubernetesCluster, len(clusters.Data))
		for _, c := range clusters.Data {
			mc := c.(*mqlDigitaloceanKubernetesCluster)
			idx[mc.Id.Data] = mc
		}
		r.k8sClusterIndex = idx
	})
	return r.k8sClusterIndexErr
}

func (r *mqlDigitalocean) kubernetesClusterByID(id string) (*mqlDigitaloceanKubernetesCluster, error) {
	if err := r.ensureK8sClusterIndex(); err != nil {
		return nil, err
	}
	return r.k8sClusterIndex[id], nil
}

func (r *mqlDigitalocean) dropletByIDs(ids []any) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r.dropletIndexOnce.Do(func() {
		droplets := r.GetDroplets()
		if droplets.Error != nil {
			r.dropletIndexErr = droplets.Error
			return
		}
		idx := make(map[int64]*mqlDigitaloceanDroplet, len(droplets.Data))
		for _, d := range droplets.Data {
			md := d.(*mqlDigitaloceanDroplet)
			idx[md.Id.Data] = md
		}
		r.dropletIndex = idx
	})
	if r.dropletIndexErr != nil {
		return nil, r.dropletIndexErr
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		i, ok := id.(int64)
		if !ok {
			continue
		}
		if d, ok := r.dropletIndex[i]; ok {
			out = append(out, d)
		}
	}
	return out, nil
}

func (r *mqlDigitalocean) loadBalancerByUIDs(uids []any) ([]any, error) {
	if len(uids) == 0 {
		return []any{}, nil
	}
	r.loadBalancerIndexOnce.Do(func() {
		lbs := r.GetLoadBalancers()
		if lbs.Error != nil {
			r.loadBalancerIndexErr = lbs.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanLoadBalancer, len(lbs.Data))
		for _, lb := range lbs.Data {
			mlb := lb.(*mqlDigitaloceanLoadBalancer)
			idx[mlb.Id.Data] = mlb
		}
		r.loadBalancerIndex = idx
	})
	if r.loadBalancerIndexErr != nil {
		return nil, r.loadBalancerIndexErr
	}
	out := make([]any, 0, len(uids))
	for _, uid := range uids {
		s, ok := uid.(string)
		if !ok {
			continue
		}
		if lb, ok := r.loadBalancerIndex[s]; ok {
			out = append(out, lb)
		}
	}
	return out, nil
}

func (r *mqlDigitalocean) volumesByIDs(ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r.volumeIndexOnce.Do(func() {
		volumes := r.GetVolumes()
		if volumes.Error != nil {
			r.volumeIndexErr = volumes.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanVolume, len(volumes.Data))
		for _, v := range volumes.Data {
			mv := v.(*mqlDigitaloceanVolume)
			idx[mv.Id.Data] = mv
		}
		r.volumeIndex = idx
	})
	if r.volumeIndexErr != nil {
		return nil, r.volumeIndexErr
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		if v, ok := r.volumeIndex[id]; ok {
			out = append(out, v)
		}
	}
	return out, nil
}

// snapshotsByIDs resolves snapshot string IDs to digitalocean.snapshot
// resources from the account-wide snapshot list, skipping any not found.
// A droplet snapshot's string id equals the image id it was saved as.
func (r *mqlDigitalocean) snapshotsByIDs(ids []string) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	if err := r.ensureSnapshotIndex(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		if s, ok := r.snapshotIndex[id]; ok {
			out = append(out, s)
		}
	}
	return out, nil
}

// ensureSnapshotIndex fetches the account-wide snapshot list once and indexes
// it both by snapshot id and by the resource each snapshot was taken from.
func (r *mqlDigitalocean) ensureSnapshotIndex() error {
	r.snapshotIndexOnce.Do(func() {
		snapshots := r.GetSnapshots()
		if snapshots.Error != nil {
			r.snapshotIndexErr = snapshots.Error
			return
		}
		idx := make(map[string]*mqlDigitaloceanSnapshot, len(snapshots.Data))
		bySource := make(map[string][]any, len(snapshots.Data))
		for _, s := range snapshots.Data {
			ms := s.(*mqlDigitaloceanSnapshot)
			idx[ms.Id.Data] = ms
			key := ms.ResourceType.Data + "/" + ms.ResourceId.Data
			bySource[key] = append(bySource[key], ms)
		}
		r.snapshotIndex = idx
		r.snapshotsBySource = bySource
	})
	return r.snapshotIndexErr
}

// snapshotsForSource returns the snapshots taken from one resource, read out
// of the account-wide snapshot list. Going through the shared index keeps
// this to a single API call for the whole account: the per-resource endpoints
// would cost one call per volume.
func (r *mqlDigitalocean) snapshotsForSource(resourceType, resourceID string) ([]any, error) {
	if resourceID == "" {
		return []any{}, nil
	}
	if err := r.ensureSnapshotIndex(); err != nil {
		return nil, err
	}
	found := r.snapshotsBySource[resourceType+"/"+resourceID]
	out := make([]any, len(found))
	copy(out, found)
	return out, nil
}

// imagesByIDs resolves image IDs to digitalocean.image resources from the
// account's own image list (which includes backups and snapshots saved as
// images), skipping any not found.
func (r *mqlDigitalocean) imagesByIDs(ids []int) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	r.imageIndexOnce.Do(func() {
		images := r.GetImages()
		if images.Error != nil {
			r.imageIndexErr = images.Error
			return
		}
		idx := make(map[int64]*mqlDigitaloceanImage, len(images.Data))
		for _, img := range images.Data {
			mi := img.(*mqlDigitaloceanImage)
			idx[mi.Id.Data] = mi
		}
		r.imageIndex = idx
	})
	if r.imageIndexErr != nil {
		return nil, r.imageIndexErr
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		if img, ok := r.imageIndex[int64(id)]; ok {
			out = append(out, img)
		}
	}
	return out, nil
}

func (r *mqlDigitalocean) kubernetesClustersByIDs(ids []any) ([]any, error) {
	if len(ids) == 0 {
		return []any{}, nil
	}
	if err := r.ensureK8sClusterIndex(); err != nil {
		return nil, err
	}
	out := make([]any, 0, len(ids))
	for _, id := range ids {
		s, ok := id.(string)
		if !ok {
			continue
		}
		if c, ok := r.k8sClusterIndex[s]; ok {
			out = append(out, c)
		}
	}
	return out, nil
}

// firewallsCovering returns firewalls that cover a given droplet via
// direct droplet-id assignment or tag intersection. Both indexes are
// built once on first call so subsequent droplet→firewall lookups are
// O(droplet_tags + matches) instead of O(firewalls × droplet_tags).
func (r *mqlDigitalocean) firewallsCovering(dropletID int64, dropletTags []any) ([]any, error) {
	r.firewallIndexOnce.Do(func() {
		fws := r.GetFirewalls()
		if fws.Error != nil {
			r.firewallIndexErr = fws.Error
			return
		}
		byDroplet := map[int64][]*mqlDigitaloceanFirewall{}
		byTag := map[string][]*mqlDigitaloceanFirewall{}
		for _, f := range fws.Data {
			fw := f.(*mqlDigitaloceanFirewall)
			for _, id := range fw.cacheDropletIDs {
				if i, ok := id.(int64); ok {
					byDroplet[i] = append(byDroplet[i], fw)
				}
			}
			for _, t := range fw.Tags.Data {
				if s, ok := t.(string); ok {
					byTag[s] = append(byTag[s], fw)
				}
			}
		}
		r.firewallByDroplet = byDroplet
		r.firewallByTag = byTag
	})
	if r.firewallIndexErr != nil {
		return nil, r.firewallIndexErr
	}

	seen := map[*mqlDigitaloceanFirewall]struct{}{}
	out := make([]any, 0)
	for _, fw := range r.firewallByDroplet[dropletID] {
		if _, ok := seen[fw]; ok {
			continue
		}
		seen[fw] = struct{}{}
		out = append(out, fw)
	}
	for _, t := range dropletTags {
		s, ok := t.(string)
		if !ok {
			continue
		}
		for _, fw := range r.firewallByTag[s] {
			if _, ok := seen[fw]; ok {
				continue
			}
			seen[fw] = struct{}{}
			out = append(out, fw)
		}
	}
	return out, nil
}

// resolveVpcRef sets the StateIsSet|StateIsNull bookkeeping on the
// target field so callers can't forget it. The VPC lookup is served
// from the parent resource's cached index.
func resolveVpcRef(runtime *plugin.Runtime, target *plugin.TValue[*mqlDigitaloceanVpc], vpcID string) (*mqlDigitaloceanVpc, error) {
	if strings.TrimSpace(vpcID) == "" {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(runtime)
	if err != nil {
		return nil, err
	}
	vpc, err := parent.vpcByID(vpcID)
	if err != nil {
		return nil, err
	}
	if vpc == nil {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return vpc, nil
}

// projectRef sets the StateIsSet|StateIsNull bookkeeping on the target
// field and resolves the project from the parent resource's cached index.
func projectRef(runtime *plugin.Runtime, projectID string, target *plugin.TValue[*mqlDigitaloceanProject]) (*mqlDigitaloceanProject, error) {
	if strings.TrimSpace(projectID) == "" {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(runtime)
	if err != nil {
		return nil, err
	}
	project, err := parent.projectByID(projectID)
	if err != nil {
		return nil, err
	}
	if project == nil {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return project, nil
}

// dropletRef resolves a single droplet by id from the parent's cached
// index, setting StateIsSet|StateIsNull when the id is unset or unknown.
func dropletRef(runtime *plugin.Runtime, dropletID int64, target *plugin.TValue[*mqlDigitaloceanDroplet]) (*mqlDigitaloceanDroplet, error) {
	if dropletID == 0 {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	parent, err := parentDigitalocean(runtime)
	if err != nil {
		return nil, err
	}
	droplets, err := parent.dropletByIDs([]any{dropletID})
	if err != nil {
		return nil, err
	}
	if len(droplets) == 0 {
		target.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return droplets[0].(*mqlDigitaloceanDroplet), nil
}

// --- Droplet typed refs / computed fields ---

func (r *mqlDigitaloceanDroplet) vpc() (*mqlDigitaloceanVpc, error) {
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, r.cacheVPCUUID)
}

// baseImage resolves the droplet's image to a typed digitalocean.image. The
// godo image is cached from the droplet list response, so no refetch happens.
func (r *mqlDigitaloceanDroplet) baseImage() (*mqlDigitaloceanImage, error) {
	if r.image == nil || r.image.ID == 0 {
		r.BaseImage.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlDigitaloceanImage(r.MqlRuntime, *r.image)
}

func (r *mqlDigitaloceanDroplet) firewalls() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.firewallsCovering(r.Id.Data, r.Tags.Data)
}

// dropletHasPublicAddress reports whether a droplet has any public-facing
// IP — IPv4 or IPv6. Extracted so the IPv6 branch is unit-testable
// without spinning up a full plugin runtime.
func dropletHasPublicAddress(publicIPv4, publicIPv6 string) bool {
	return publicIPv4 != "" || publicIPv6 != ""
}

// missingFirewall reports whether the droplet has any public-facing
// IP address (IPv4 or IPv6) yet no firewall covering it. Internal-only
// droplets are not considered missing-firewall regardless of coverage.
func (r *mqlDigitaloceanDroplet) missingFirewall() (bool, error) {
	if !dropletHasPublicAddress(r.PublicIpv4.Data, r.PublicIpv6.Data) {
		return false, nil
	}
	covers := r.GetFirewalls()
	if covers.Error != nil {
		return false, covers.Error
	}
	return len(covers.Data) == 0, nil
}

// --- Firewall typed refs ---

// droplets returns the droplets a firewall covers, either by direct
// droplet-id assignment or by tag intersection.
func (r *mqlDigitaloceanFirewall) droplets() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	direct, err := parent.dropletByIDs(r.cacheDropletIDs)
	if err != nil {
		return nil, err
	}

	tagSet := make(map[string]struct{}, len(r.Tags.Data))
	for _, t := range r.Tags.Data {
		if s, ok := t.(string); ok {
			tagSet[s] = struct{}{}
		}
	}
	if len(tagSet) == 0 {
		return direct, nil
	}

	droplets := parent.GetDroplets()
	if droplets.Error != nil {
		return nil, droplets.Error
	}

	seen := make(map[int64]struct{}, len(direct))
	for _, d := range direct {
		seen[d.(*mqlDigitaloceanDroplet).Id.Data] = struct{}{}
	}
	out := append([]any(nil), direct...)
	for _, d := range droplets.Data {
		dr := d.(*mqlDigitaloceanDroplet)
		if _, ok := seen[dr.Id.Data]; ok {
			continue
		}
		for _, t := range dr.Tags.Data {
			s, ok := t.(string)
			if !ok {
				continue
			}
			if _, ok := tagSet[s]; ok {
				out = append(out, dr)
				seen[dr.Id.Data] = struct{}{}
				break
			}
		}
	}
	return out, nil
}

// --- Database typed refs ---

func (r *mqlDigitaloceanDatabase) vpc() (*mqlDigitaloceanVpc, error) {
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, r.PrivateNetworkUuid.Data)
}

// evictionPolicy returns the key eviction policy for Redis/Valkey clusters.
// Other engines have no eviction policy — the field is marked null on those
// so users can filter with `where(evictionPolicy != null)`.
//
// This issues one GetEvictionPolicy call per Redis/Valkey cluster — DigitalOcean
// exposes no batch endpoint — so querying it across many cache clusters results
// in N serial API calls. Non-cache engines short-circuit before any call.
func (r *mqlDigitaloceanDatabase) evictionPolicy() (string, error) {
	if engine := r.Engine.Data; engine != "redis" && engine != "valkey" {
		r.EvictionPolicy.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	policy, _, err := conn.Client().Databases.GetEvictionPolicy(context.Background(), r.Id.Data)
	if err != nil {
		return "", err
	}
	return policy, nil
}

// sqlMode returns the cluster's SQL mode flags. It is a MySQL-only setting,
// so for any other engine the field is resolved to null without an API call.
func (r *mqlDigitaloceanDatabase) sqlMode() (string, error) {
	if r.Engine.Data != "mysql" {
		r.SqlMode.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	conn := r.MqlRuntime.Connection.(*connection.DigitaloceanConnection)
	mode, _, err := conn.Client().Databases.GetSQLMode(context.Background(), r.Id.Data)
	if err != nil {
		return "", err
	}
	return mode, nil
}

// --- LoadBalancer typed refs ---

func (r *mqlDigitaloceanLoadBalancer) vpc() (*mqlDigitaloceanVpc, error) {
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, r.cacheVPCUUID)
}

func (r *mqlDigitaloceanLoadBalancer) droplets() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.dropletByIDs(r.cacheDropletIDs)
}

// --- Volume typed refs ---

func (r *mqlDigitaloceanVolume) droplets() ([]any, error) {
	parent, err := parentDigitalocean(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	return parent.dropletByIDs(r.cacheDropletIDs)
}

// --- Kubernetes typed refs ---

func (r *mqlDigitaloceanKubernetesCluster) vpc() (*mqlDigitaloceanVpc, error) {
	return resolveVpcRef(r.MqlRuntime, &r.Vpc, r.cacheVPCUUID)
}
