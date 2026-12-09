// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/siderolabs/talos/pkg/machinery/resources/block"
)

func eq(t *testing.T, name string, got, want any) {
	t.Helper()
	if !reflect.DeepEqual(got, want) {
		t.Errorf("%s = %#v, want %#v", name, got, want)
	}
}

func TestDecodeVolumeStatusEncrypted(t *testing.T) {
	// Measured: a Talos v1.14.4 metal node in QEMU, 2026-12-09, with
	// EPHEMERAL encrypted by a nodeID key in slot 0 and a static key in
	// slot 1, as `talosctl get volumestatus EPHEMERAL` served it. Built with
	// the Talos machinery types, so the YAML is the encoding the API serves.
	vs := block.NewVolumeStatus(block.NamespaceName, "EPHEMERAL")
	spec := vs.TypedSpec()
	spec.Phase = block.VolumePhaseReady
	spec.Type = block.VolumeTypePartition
	spec.Location = "/dev/vda4"
	spec.Filesystem = block.FilesystemTypeXFS
	spec.Size = 10573840384
	spec.EncryptionProvider = block.EncryptionProviderLUKS2
	spec.ConfiguredEncryptionKeys = []string{"nodeID", "static"}
	spec.EncryptionSlot = new(0)

	s, err := decodeVolumeStatus(vs)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, `s.Phase`, s.Phase, "ready")
	eq(t, `s.Type`, s.Type, "partition")
	eq(t, `s.Location`, s.Location, "/dev/vda4")
	eq(t, `s.Filesystem`, s.Filesystem, "xfs")
	eq(t, `s.Size`, s.Size, int64(10573840384))
	eq(t, `s.EncryptionProvider`, s.EncryptionProvider, "luks2")
	eq(t, `s.ConfiguredEncryptionKeys`, s.ConfiguredEncryptionKeys, []string{"nodeID", "static"})
	if s.EncryptionSlot == nil {
		t.Fatal("encryptionSlot is nil")
	}
	eq(t, `*s.EncryptionSlot`, *s.EncryptionSlot, int64(0))

	args := volumeArgs("EPHEMERAL", s)
	eq(t, `args["__id"].Value`, args["__id"].Value, "talos.volume/EPHEMERAL")
	eq(t, `args["encryptionSlot"].Value`, args["encryptionSlot"].Value, int64(0))
}

func TestDecodeVolumeStatusZeroValues(t *testing.T) {
	// Measured: a Talos v1.14.4 node in container mode, 2026-12-09, served
	// the /var/lib directory volume with no type-zero fields: no
	// encryptionProvider, no filesystem, no location. Talos omits each
	// enum's zero value, so a partition in phase waiting omits those too.
	vs := block.NewVolumeStatus(block.NamespaceName, "/var/lib")
	vs.TypedSpec().Phase = block.VolumePhaseReady
	vs.TypedSpec().Type = block.VolumeTypeDirectory

	s, err := decodeVolumeStatus(vs)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, `s.Type`, s.Type, "directory")
	eq(t, `s.EncryptionProvider`, s.EncryptionProvider, "none")
	eq(t, `s.Filesystem`, s.Filesystem, "none")
	eq(t, "location", s.Location, "")
	if s.EncryptionSlot != nil {
		t.Errorf("encryptionSlot = %d, want nil", *s.EncryptionSlot)
	}
	if v := volumeArgs("/var/lib", s)["encryptionSlot"].Value; v != nil {
		t.Errorf("encryptionSlot arg = %#v, want null, not 0", v)
	}

	// Synthetic: the zero values of every enum.
	s, err = decodeVolumeStatus(block.NewVolumeStatus(block.NamespaceName, "x"))
	if err != nil {
		t.Fatal(err)
	}
	eq(t, `s.Phase`, s.Phase, "waiting")
	eq(t, `s.Type`, s.Type, "partition")
}

func TestDecodeVolumeEncryption(t *testing.T) {
	// Synthetic: one key of each type, including a static passphrase that
	// must never be decoded; the QEMU node above had only nodeID and static
	// keys, and no TPM or KMS.
	const passphrase = "correct-horse-battery-staple"
	vc := block.NewVolumeConfig(block.NamespaceName, "STATE")
	vc.TypedSpec().Encryption = block.EncryptionSpec{
		Provider: block.EncryptionProviderLUKS2,
		Cipher:   "xchacha20,aes-adiantum-plain64",
		KeySize:  256,
		Keys: []block.EncryptionKey{
			{Slot: 0, Type: block.EncryptionKeyStatic, StaticPassphrase: []byte(passphrase)},
			{Slot: 1, Type: block.EncryptionKeyNodeID, LockToSTATE: true},
			{Slot: 2, Type: block.EncryptionKeyKMS, KMSEndpoint: "grpc://kms.example.com:4050"},
			{Slot: 3, Type: block.EncryptionKeyTPM, TPMPCRs: []int{0, 7}, TPMPubKeyPCRs: []int{11}, TPMCheckSecurebootStatusOnEnroll: true},
		},
	}

	enc, err := decodeVolumeEncryption(vc)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, `enc.Provider`, enc.Provider, "luks2")
	eq(t, `enc.Cipher`, enc.Cipher, "xchacha20,aes-adiantum-plain64")
	eq(t, `enc.KeySize`, enc.KeySize, int64(256))
	if len(enc.Keys) != 4 {
		t.Fatalf("keys = %d, want 4", len(enc.Keys))
	}
	eq(t, `enc.Keys[0].Type`, enc.Keys[0].Type, "static")
	eq(t, `enc.Keys[1].Type`, enc.Keys[1].Type, "nodeID")
	eq(t, "keys[1].lockToState", enc.Keys[1].LockToState, true)
	eq(t, "keys[0].lockToState", enc.Keys[0].LockToState, false)
	eq(t, `enc.Keys[2].Slot`, enc.Keys[2].Slot, int64(2))
	eq(t, `enc.Keys[2].Type`, enc.Keys[2].Type, "kms")
	eq(t, `enc.Keys[2].KMSEndpoint`, enc.Keys[2].KMSEndpoint, "grpc://kms.example.com:4050")
	eq(t, `enc.Keys[3].Type`, enc.Keys[3].Type, "tpm")
	eq(t, `enc.Keys[3].TPMPCRs`, enc.Keys[3].TPMPCRs, []int64{0, 7})
	eq(t, `enc.Keys[3].TPMPubKeyPCRs`, enc.Keys[3].TPMPubKeyPCRs, []int64{11})
	eq(t, "keys[3].tpmCheckSecureBoot", enc.Keys[3].TPMCheckSecurebootStatusOnEnroll, true)

	keyArgs := encryptionKeyArgs("STATE", enc.Keys[3])
	eq(t, `keyArgs["__id"].Value`, keyArgs["__id"].Value, "talos.volume/STATE/key/3")
	eq(t, `keyArgs["tpmPcrs"].Value`, keyArgs["tpmPcrs"].Value, []any{int64(0), int64(7)})

	for _, k := range enc.Keys {
		for name, v := range encryptionKeyArgs("STATE", k) {
			data, _ := json.Marshal(v.Value)
			if strings.Contains(string(data), passphrase) {
				t.Errorf("slot %d field %s holds the passphrase", k.Slot, name)
			}
		}
	}
	data, _ := json.Marshal(enc)
	if strings.Contains(string(data), passphrase) {
		t.Errorf("decoded encryption holds the passphrase: %s", data)
	}
}

func TestDecodeVolumeEncryptionNone(t *testing.T) {
	// Measured: a Talos v1.14.4 node in container mode, 2026-12-09, served
	// VolumeConfigs without an encryption block; unset cipher and key size
	// stay empty and 0 so the Talos defaults are not invented.
	vc := block.NewVolumeConfig(block.NamespaceName, "/var/lib")
	vc.TypedSpec().Type = block.VolumeTypeDirectory

	enc, err := decodeVolumeEncryption(vc)
	if err != nil {
		t.Fatal(err)
	}
	eq(t, `enc.Provider`, enc.Provider, "none")
	eq(t, "cipher", enc.Cipher, "")
	eq(t, "keySize", enc.KeySize, int64(0))
	if len(enc.Keys) != 0 {
		t.Errorf("keys = %v, want none", enc.Keys)
	}
}
