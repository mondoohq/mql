// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"sync"

	"github.com/cosi-project/runtime/pkg/resource"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/talos/connection"
	"go.mondoo.com/mql/types"
	"go.yaml.in/yaml/v4"
)

const (
	volumeStatusType = "VolumeStatuses.block.talos.dev"
	// volumeConfigType is sensitive: the Talos API serves it only to the
	// os:admin role, since a static key carries its passphrase.
	volumeConfigType = "VolumeConfigs.block.talos.dev"
	blockNamespace   = "runtime"
)

// volumeStatusSpec is the part of a VolumeStatus spec talos.volume reads.
// Talos omits zero values, so an absent enum decodes to its zero name below.
type volumeStatusSpec struct {
	Phase                    string   `yaml:"phase"`
	Type                     string   `yaml:"type"`
	Location                 string   `yaml:"location"`
	Filesystem               string   `yaml:"filesystem"`
	Size                     int64    `yaml:"size"`
	EncryptionProvider       string   `yaml:"encryptionProvider"`
	ConfiguredEncryptionKeys []string `yaml:"configuredEncryptionKeys"`
	EncryptionSlot           *int64   `yaml:"encryptionSlot"`
}

// volumeEncryption is the encryption part of a VolumeConfig spec.
type volumeEncryption struct {
	Provider string                `yaml:"provider"`
	Keys     []volumeEncryptionKey `yaml:"keys"`
	Cipher   string                `yaml:"cipher"`
	KeySize  int64                 `yaml:"keySize"`
}

// volumeEncryptionKey is a key slot of a VolumeConfig. It deliberately has no
// field for staticPassphrase, so the passphrase of a static key is never
// decoded.
type volumeEncryptionKey struct {
	Slot                             int64   `yaml:"slot"`
	Type                             string  `yaml:"type"`
	LockToState                      bool    `yaml:"lockToState"`
	KMSEndpoint                      string  `yaml:"kmsEndpoint"`
	TPMCheckSecurebootStatusOnEnroll bool    `yaml:"tpmCheckSecurebootStatusOnEnroll"`
	TPMPCRs                          []int64 `yaml:"pcrs"`
	TPMPubKeyPCRs                    []int64 `yaml:"pubKeyPcrs"`
}

// decodeSpec decodes the spec of a Talos API resource into out.
func decodeSpec(r resource.Resource, out any) error {
	m, err := connection.Marshal(r)
	if err != nil {
		return err
	}
	data, err := yaml.Marshal(m["spec"])
	if err != nil {
		return err
	}
	return yaml.Unmarshal(data, out)
}

func decodeVolumeStatus(r resource.Resource) (volumeStatusSpec, error) {
	var s volumeStatusSpec
	if err := decodeSpec(r, &s); err != nil {
		return s, fmt.Errorf("talos: decode volume status %s: %w", r.Metadata().ID(), err)
	}
	// The zero value of each enum is omitted from the YAML.
	if s.Phase == "" {
		s.Phase = "waiting"
	}
	if s.Type == "" {
		s.Type = "partition"
	}
	if s.Filesystem == "" {
		s.Filesystem = "none"
	}
	if s.EncryptionProvider == "" {
		s.EncryptionProvider = "none"
	}
	return s, nil
}

func decodeVolumeEncryption(r resource.Resource) (volumeEncryption, error) {
	var s struct {
		Encryption volumeEncryption `yaml:"encryption"`
	}
	if err := decodeSpec(r, &s); err != nil {
		return s.Encryption, fmt.Errorf("talos: decode volume config %s: %w", r.Metadata().ID(), err)
	}
	if s.Encryption.Provider == "" {
		s.Encryption.Provider = "none"
	}
	for i := range s.Encryption.Keys {
		if s.Encryption.Keys[i].Type == "" {
			s.Encryption.Keys[i].Type = "static"
		}
	}
	return s.Encryption, nil
}

func (r *mqlTalos) volumes() ([]any, error) {
	items, err := talosConnection(r.MqlRuntime).List(blockNamespace, volumeStatusType)
	if err != nil {
		return nil, refused(err)
	}
	list := make([]any, 0, len(items))
	for _, item := range items {
		s, err := decodeVolumeStatus(item)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(r.MqlRuntime, "talos.volume", volumeArgs(item.Metadata().ID(), s))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func volumeArgs(id string, s volumeStatusSpec) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":               llx.StringData("talos.volume/" + id),
		"id":                 llx.StringData(id),
		"type":               llx.StringData(s.Type),
		"phase":              llx.StringData(s.Phase),
		"location":           llx.StringData(s.Location),
		"filesystem":         llx.StringData(s.Filesystem),
		"size":               llx.IntData(s.Size),
		"encryptionProvider": llx.StringData(s.EncryptionProvider),
		"encryptionKeyTypes": llx.ArrayData(llx.TArr2Raw(s.ConfiguredEncryptionKeys), types.String),
		"encryptionSlot":     llx.IntDataPtr(s.EncryptionSlot),
	}
}

type mqlTalosVolumeInternal struct {
	lock       sync.Mutex
	fetched    bool
	encryption *volumeEncryption
	fetchErr   error
}

// volumeEncryption reads the volume's configuration once. It returns nil
// without an error when the volume has no configuration.
func (r *mqlTalosVolume) volumeEncryption() (*volumeEncryption, error) {
	r.lock.Lock()
	defer r.lock.Unlock()
	if r.fetched {
		return r.encryption, r.fetchErr
	}
	r.fetched = true

	item, err := talosConnection(r.MqlRuntime).Get(blockNamespace, volumeConfigType, r.Id.Data)
	if err != nil {
		if connection.IsNotFound(err) {
			return nil, nil
		}
		r.fetchErr = refused(err)
		return nil, r.fetchErr
	}
	enc, err := decodeVolumeEncryption(item)
	if err != nil {
		r.fetchErr = err
		return nil, err
	}
	r.encryption = &enc
	return r.encryption, nil
}

func (r *mqlTalosVolume) encryptionCipher() (string, error) {
	enc, err := r.volumeEncryption()
	if err != nil {
		return "", err
	}
	if enc == nil {
		r.EncryptionCipher.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return enc.Cipher, nil
}

func (r *mqlTalosVolume) encryptionKeySize() (int64, error) {
	enc, err := r.volumeEncryption()
	if err != nil {
		return 0, err
	}
	if enc == nil {
		r.EncryptionKeySize.State = plugin.StateIsSet | plugin.StateIsNull
		return 0, nil
	}
	return enc.KeySize, nil
}

func (r *mqlTalosVolume) encryptionKeys() ([]any, error) {
	enc, err := r.volumeEncryption()
	if err != nil {
		return nil, err
	}
	if enc == nil {
		r.EncryptionKeys.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list := make([]any, 0, len(enc.Keys))
	for _, k := range enc.Keys {
		res, err := CreateResource(r.MqlRuntime, "talos.volume.encryptionKey", encryptionKeyArgs(r.Id.Data, k))
		if err != nil {
			return nil, err
		}
		list = append(list, res)
	}
	return list, nil
}

func encryptionKeyArgs(volumeID string, k volumeEncryptionKey) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":                       llx.StringData(fmt.Sprintf("talos.volume/%s/key/%d", volumeID, k.Slot)),
		"slot":                       llx.IntData(k.Slot),
		"type":                       llx.StringData(k.Type),
		"kmsEndpoint":                llx.StringData(k.KMSEndpoint),
		"tpmPcrs":                    llx.ArrayData(llx.TArr2Raw(k.TPMPCRs), types.Int),
		"tpmPubKeyPcrs":              llx.ArrayData(llx.TArr2Raw(k.TPMPubKeyPCRs), types.Int),
		"tpmCheckSecureBootOnEnroll": llx.BoolData(k.TPMCheckSecurebootStatusOnEnroll),
		"lockToState":                llx.BoolData(k.LockToState),
	}
}
