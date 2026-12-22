// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/stmcginnis/gofish/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

func eqArg(t *testing.T, args map[string]*llx.RawData, key string, want any) {
	t.Helper()
	got, ok := args[key]
	if !ok {
		t.Errorf("%s missing", key)
		return
	}
	if !reflect.DeepEqual(got.Value, want) {
		t.Errorf("%s = %#v, want %#v", key, got.Value, want)
	}
}

func decodeDrive(t *testing.T, payload string) *schemas.Drive {
	t.Helper()
	var d schemas.Drive
	if err := json.Unmarshal([]byte(payload), &d); err != nil {
		t.Fatal(err)
	}
	return &d
}

func TestDriveArgsSelfEncryptingSSD(t *testing.T) {
	// Synthetic: shaped like the DMTF public-rackmount1 mockup drive, with
	// the encryption and wear properties set; not read from a BMC.
	d := decodeDrive(t, `{
		"@odata.id": "/redfish/v1/Systems/437XR1138R2/Storage/1/Drives/35D38F11ACEF7BD3",
		"Id": "35D38F11ACEF7BD3",
		"Name": "SimpleStorage Drive",
		"Manufacturer": "Contoso",
		"Model": "3000GT8",
		"SerialNumber": "72D3E1F9",
		"PartNumber": "SSD-3000",
		"FirmwareVersion": "1.2.3",
		"Revision": "100A",
		"CapacityBytes": 899527000000,
		"MediaType": "SSD",
		"Protocol": "SAS",
		"EncryptionAbility": "SelfEncryptingDrive",
		"EncryptionStatus": "Unlocked",
		"FailurePredicted": true,
		"PredictedMediaLifeLeftPercent": 17.5,
		"HotspareType": "None",
		"CapableSpeedGbs": 12,
		"NegotiatedSpeedGbs": 6,
		"Status": {"State": "Enabled", "Health": "Warning"}
	}`)
	args := driveArgs(d)
	want := map[string]any{
		"__id":                          "/redfish/v1/Systems/437XR1138R2/Storage/1/Drives/35D38F11ACEF7BD3",
		"id":                            "35D38F11ACEF7BD3",
		"serialNumber":                  "72D3E1F9",
		"firmwareVersion":               "1.2.3",
		"capacityBytes":                 int64(899527000000),
		"mediaType":                     "SSD",
		"protocol":                      "SAS",
		"encryptionAbility":             "SelfEncryptingDrive",
		"encryptionStatus":              "Unlocked",
		"failurePredicted":              true,
		"predictedMediaLifeLeftPercent": 17.5,
		"hotspareType":                  "None",
		"capableSpeedGbs":               float64(12),
		"negotiatedSpeedGbs":            float64(6),
		"health":                        "Warning",
		"state":                         "Enabled",
	}
	for k, v := range want {
		eqArg(t, args, k, v)
	}
}

func TestDriveArgsAbsentProperties(t *testing.T) {
	// Synthetic: a controller that reports only identity and the older
	// Revision property.
	d := decodeDrive(t, `{
		"@odata.id": "/redfish/v1/Systems/1/Storage/RAID/Drives/0",
		"Id": "0",
		"Model": "ST4000NM",
		"Revision": "SN04"
	}`)
	args := driveArgs(d)
	eqArg(t, args, "firmwareVersion", "SN04")
	eqArg(t, args, "failurePredicted", false)
	for _, k := range []string{
		"capacityBytes", "mediaType", "protocol", "encryptionAbility", "encryptionStatus",
		"predictedMediaLifeLeftPercent", "hotspareType", "capableSpeedGbs", "negotiatedSpeedGbs",
		"health", "state",
	} {
		if args[k].Value != nil {
			t.Errorf("%s = %#v, want null when the controller does not report it", k, args[k].Value)
		}
	}
}

func TestStorageArgs(t *testing.T) {
	// Synthetic: a RAID subsystem with local-key encryption.
	var s schemas.Storage
	if err := json.Unmarshal([]byte(`{
		"@odata.id": "/redfish/v1/Systems/1/Storage/RAID",
		"Id": "RAID",
		"Name": "RAID Controller",
		"EncryptionMode": "UseLocalKey",
		"Drives": [{"@odata.id": "/redfish/v1/Systems/1/Storage/RAID/Drives/0"}, {"@odata.id": "/redfish/v1/Systems/1/Storage/RAID/Drives/1"}],
		"Drives@odata.count": 2,
		"Status": {"State": "Enabled", "Health": "OK"}
	}`), &s); err != nil {
		t.Fatal(err)
	}
	args := storageArgs(&s)
	eqArg(t, args, "__id", "/redfish/v1/Systems/1/Storage/RAID")
	eqArg(t, args, "id", "RAID")
	eqArg(t, args, "encryptionMode", "UseLocalKey")
	eqArg(t, args, "drivesCount", int64(2))
	eqArg(t, args, "health", "OK")

	var bare schemas.Storage
	if err := json.Unmarshal([]byte(`{"@odata.id": "/redfish/v1/Systems/1/Storage/1", "Id": "1"}`), &bare); err != nil {
		t.Fatal(err)
	}
	if v := storageArgs(&bare)["encryptionMode"].Value; v != nil {
		t.Errorf("encryptionMode = %#v, want null when not reported", v)
	}
}

func TestDriveArgsStringSpeeds(t *testing.T) {
	// Synthetic: speeds sent as JSON strings, which the Redfish schema types
	// as numbers; gofish v0.29 decodes them leniently (stmcginnis/gofish#598)
	// and the fields must still read as numbers.
	d := decodeDrive(t, `{
		"@odata.id": "/redfish/v1/Systems/1/Storage/1/Drives/0",
		"Id": "0",
		"CapableSpeedGbs": "12",
		"NegotiatedSpeedGbs": "6"
	}`)
	args := driveArgs(d)
	eqArg(t, args, "capableSpeedGbs", float64(12))
	eqArg(t, args, "negotiatedSpeedGbs", float64(6))
}

// Synthetic: the drive count is an optional annotation of the drive links; no
// target showed a subsystem without it.
func TestDrivesCount(t *testing.T) {
	count := func(doc string) int64 {
		var s schemas.Storage
		require.NoError(t, json.Unmarshal([]byte(doc), &s))
		return drivesCount(&s)
	}
	assert.Equal(t, int64(2), count(`{"Drives": [{"@odata.id": "/d/1"}, {"@odata.id": "/d/2"}]}`))
	assert.Equal(t, int64(4), count(`{"Drives": [{"@odata.id": "/d/1"}], "Drives@odata.count": 4}`))
	assert.Equal(t, int64(0), count(`{"Drives": [], "Drives@odata.count": 0}`))
}
