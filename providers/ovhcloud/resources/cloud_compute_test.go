// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// computeRoutes adds volumes, flavors, images and SSH keys to cloudRoutes.
// i-web uses flavor f-b3-8 and image img-1 in GRA11 and key key-1; i-db uses
// flavor f-b3-16, which is no longer listed, and has no key. The same flavor
// id f-b3-8 is also listed in SBG5 with another size, so a lookup that
// ignored the region would pick the wrong one.
// Synthetic: from https://eu.api.ovh.com/1.0/cloud.json (cloud.volume.Volume,
// cloud.flavor.Flavor, cloud.image.Image, cloud.sshkey.SshKey for the key list
// and cloud.sshkey.SshKeyDetail for one key); no target showed this.
func computeRoutes() map[string]apiRoute {
	r := cloudRoutes()
	p := "/cloud/project/" + testProject
	r[p+"/volume"] = ok(`[
		{"id":"v-boot","name":"web-boot","description":"","region":"GRA11","availabilityZone":null,"status":"in-use",
		 "type":"high-speed-gen2","size":50,"bootable":true,"attachedTo":["i-web"],"planCode":null,"creationDate":"2024-01-01T00:00:00+01:00"},
		{"id":"v-data","name":"web-data","description":"data","region":"GRA11","status":"in-use",
		 "type":"high-speed-gen2-luks","size":200,"bootable":false,"attachedTo":["i-web","i-gone"],"creationDate":"2024-02-01T00:00:00+01:00"},
		{"id":"v-spare","name":"spare","description":"","region":"SBG5","status":"available",
		 "type":"classic","size":10,"bootable":false,"attachedTo":[],"creationDate":"2024-03-01T00:00:00+01:00"}]`)
	r[p+"/flavor"] = ok(`[
		{"id":"f-b3-8","name":"b3-8","region":"GRA11","type":"ovh.ssd.cpu","osType":"linux","vcpus":2,"ram":8,"disk":50,"available":true,
		 "capabilities":[],"planCodes":{"hourly":"b3-8.consumption","monthly":null,"license":null},"quota":10},
		{"id":"f-b3-8","name":"b3-8-sbg","region":"SBG5","type":"ovh.ssd.cpu","osType":"linux","vcpus":4,"ram":16,"disk":100,"available":false}]`)
	r[p+"/image"] = ok(`[
		{"id":"img-1","name":"Ubuntu 24.04","region":"GRA11","type":"linux","visibility":"public","status":"active","user":"ubuntu",
		 "minDisk":10,"minRam":512,"flavorType":null,"tags":["ubuntu"],"size":2.5,"planCode":null,"creationDate":"2024-04-25T00:00:00Z"}]`)
	r[p+"/sshkey"] = ok(`[
		{"id":"key-1","name":"ops","publicKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial ops@example","regions":["GRA11","SBG5"]}]`)
	r[p+"/sshkey/key-1"] = ok(`{"id":"key-1","name":"ops","publicKey":"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyMaterial ops@example",
		"fingerPrint":"SHA256:examplefingerprint","regions":["GRA11","SBG5"]}`)
	return r
}

func TestVolumes(t *testing.T) {
	runtime, _ := newTestRuntime(t, computeRoutes())
	vols := newProject(t, runtime).GetVolumes()
	require.NoError(t, vols.Error)
	require.Len(t, vols.Data, 3)

	boot := vols.Data[0].(*mqlOvhcloudCloudProjectVolume)
	assert.Equal(t, int64(50), boot.SizeGb.Data)
	assert.True(t, boot.Bootable.Data)
	assert.False(t, boot.Encrypted.Data)

	data := vols.Data[1].(*mqlOvhcloudCloudProjectVolume)
	assert.True(t, data.Encrypted.Data)
	insts := data.GetInstances()
	require.NoError(t, insts.Error)
	require.Len(t, insts.Data, 1, "i-gone is not an instance of the project and is left out")
	assert.Equal(t, "web-1", insts.Data[0].(*mqlOvhcloudCloudProjectInstance).Name.Data)

	spare := vols.Data[2].(*mqlOvhcloudCloudProjectVolume)
	insts = spare.GetInstances()
	require.NoError(t, insts.Error)
	assert.Empty(t, insts.Data)
}

func TestIsEncryptedVolumeType(t *testing.T) {
	// Synthetic: cloud.volume.VolumeTypeEnum values (cloud.json); no target showed this.
	for _, enc := range []string{"classic-luks", "high-speed-luks", "high-speed-gen2-luks"} {
		assert.True(t, isEncryptedVolumeType(enc), enc)
	}
	for _, plain := range []string{"classic", "classic-multiattach", "high-speed", "high-speed-gen2", ""} {
		assert.False(t, isEncryptedVolumeType(plain), plain)
	}
}

func TestInstanceTypedReferences(t *testing.T) {
	runtime, api := newTestRuntime(t, computeRoutes())
	insts := newProject(t, runtime).GetInstances()
	require.NoError(t, insts.Error)
	web := insts.Data[0].(*mqlOvhcloudCloudProjectInstance)
	db := insts.Data[1].(*mqlOvhcloudCloudProjectInstance)

	flavor := web.GetFlavor()
	require.NoError(t, flavor.Error)
	require.NotNil(t, flavor.Data)
	assert.Equal(t, "GRA11", flavor.Data.Region.Data, "the flavor of the instance's own region")
	assert.Equal(t, int64(8), flavor.Data.RamGb.Data)

	image := web.GetImage()
	require.NoError(t, image.Error)
	require.NotNil(t, image.Data)
	assert.Equal(t, "public", image.Data.Visibility.Data)
	assert.Equal(t, int64(512), image.Data.MinRamMb.Data)

	key := web.GetSshKey()
	require.NoError(t, key.Error)
	require.NotNil(t, key.Data)
	assert.Equal(t, "ssh-ed25519", key.Data.KeyType.Data)
	assert.Equal(t, 0, api.hitCount("/cloud/project/"+testProject+"/sshkey/key-1"), "the detail is read only for the fingerprint")
	fp := key.Data.GetFingerprint()
	require.NoError(t, fp.Error)
	assert.Equal(t, "SHA256:examplefingerprint", fp.Data)

	vols := web.GetVolumes()
	require.NoError(t, vols.Error)
	require.Len(t, vols.Data, 2)
	assert.Equal(t, "web-boot", vols.Data[0].(*mqlOvhcloudCloudProjectVolume).Name.Data)
	assert.Equal(t, "web-data", vols.Data[1].(*mqlOvhcloudCloudProjectVolume).Name.Data)

	// f-b3-16 is not listed (a retired flavor) and i-db has no key: both null.
	flavor = db.GetFlavor()
	require.NoError(t, flavor.Error)
	assert.True(t, db.Flavor.IsNull())
	key = db.GetSshKey()
	require.NoError(t, key.Error)
	assert.True(t, db.SshKey.IsNull())
	vols = db.GetVolumes()
	require.NoError(t, vols.Error)
	assert.Empty(t, vols.Data)

	// Both instances resolved through one read of each list.
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/flavor"))
	assert.Equal(t, 1, api.hitCount("/cloud/project/"+testProject+"/volume"))
}

func TestInstanceDeletedKeyAndImage(t *testing.T) {
	// Synthetic: the key and the image an instance was created with were
	// deleted since, so neither list has them; no target showed this.
	routes := computeRoutes()
	routes["/cloud/project/"+testProject+"/sshkey"] = ok(`[]`)
	routes["/cloud/project/"+testProject+"/image"] = ok(`[]`)
	runtime, _ := newTestRuntime(t, routes)
	insts := newProject(t, runtime).GetInstances()
	require.NoError(t, insts.Error)
	web := insts.Data[0].(*mqlOvhcloudCloudProjectInstance)

	require.NoError(t, web.GetSshKey().Error)
	assert.True(t, web.SshKey.IsNull())
	require.NoError(t, web.GetImage().Error)
	assert.True(t, web.Image.IsNull())
}

func TestSSHKeyFingerprintRefused(t *testing.T) {
	// Synthetic: a consumer key without the detail route; the refusal is an
	// error, never an empty fingerprint. No target showed this.
	routes := computeRoutes()
	routes["/cloud/project/"+testProject+"/sshkey/key-1"] = status(403, `{"class":"Client::Forbidden","message":"This call has not been granted"}`)
	runtime, _ := newTestRuntime(t, routes)
	keys := newProject(t, runtime).GetSshKeys()
	require.NoError(t, keys.Error)
	require.Len(t, keys.Data, 1)
	fp := keys.Data[0].(*mqlOvhcloudCloudProjectSshKey).GetFingerprint()
	assert.ErrorIs(t, fp.Error, llx.ErrForbidden)
}

func TestSSHKeyType(t *testing.T) {
	// Synthetic: OpenSSH public key lines; no target showed this.
	assert.Equal(t, "ssh-rsa", sshKeyType("ssh-rsa AAAAB3Nza user@host"))
	assert.Equal(t, "ecdsa-sha2-nistp256", sshKeyType("ecdsa-sha2-nistp256 AAAAE2Vj"))
	assert.Equal(t, "sk-ssh-ed25519@openssh.com", sshKeyType("sk-ssh-ed25519@openssh.com AAAAGnNr"))
	assert.Equal(t, "", sshKeyType(""))
	assert.Equal(t, "", sshKeyType("not-a-key AAAA"))
}

func TestVolumeIDsByInstance(t *testing.T) {
	runtime, _ := newTestRuntime(t, computeRoutes())
	vols := newProject(t, runtime).GetVolumes()
	require.NoError(t, vols.Error)
	got := volumeIDsByInstance(vols.Data)
	assert.Equal(t, []string{"v-boot", "v-data"}, got["i-web"])
	assert.Equal(t, []string{"v-data"}, got["i-gone"])
	assert.NotContains(t, got, "i-db")
}
