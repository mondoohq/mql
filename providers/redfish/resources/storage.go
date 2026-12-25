// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"github.com/stmcginnis/gofish/schemas"
	"go.mondoo.com/mql/llx"
)

// mqlRedfishStorageInternal keeps the source subsystem, to list its drives,
// and the system it was listed from, so system() needs no lookup.
type mqlRedfishStorageInternal struct {
	storage   *schemas.Storage
	parentSys *mqlRedfishSystem
}

// mqlRedfishDriveInternal keeps the subsystem the drive was listed from.
type mqlRedfishDriveInternal struct {
	parentStorage *mqlRedfishStorage
}

func (r *mqlRedfishSystem) storage() ([]any, error) {
	if r.sys == nil {
		return nil, errors.New("redfish.system is missing its source system reference")
	}
	subsystems, err := r.sys.Storage()
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(subsystems))
	for _, s := range subsystems {
		if s == nil {
			continue
		}
		o, err := CreateResource(r.MqlRuntime, "redfish.storage", storageArgs(s))
		if err != nil {
			return nil, err
		}
		st := o.(*mqlRedfishStorage)
		st.storage = s
		st.parentSys = r
		res = append(res, st)
	}
	return res, nil
}

func storageArgs(s *schemas.Storage) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":           llx.StringData(s.ODataID),
		"id":             llx.StringData(s.ID),
		"name":           llx.StringData(s.Name),
		"encryptionMode": llx.StringDataPtr(nonEmpty(string(s.EncryptionMode))),
		"drivesCount":    llx.IntData(drivesCount(s)),
		"health":         llx.StringDataPtr(nonEmpty(string(s.Status.Health))),
		"state":          llx.StringDataPtr(nonEmpty(string(s.Status.State))),
	}
}

// drivesCount returns the number of drives of a subsystem. The count is an
// optional annotation, so without it the drive links are counted.
func drivesCount(s *schemas.Storage) int64 {
	if s.DrivesCount == 0 {
		if links := reported[[]odataRef](s.RawData, "Drives"); links != nil {
			return int64(len(*links))
		}
	}
	return int64(s.DrivesCount)
}

func (r *mqlRedfishStorage) system() (*mqlRedfishSystem, error) {
	if r.parentSys == nil {
		return nil, errors.New("redfish.storage is missing its source system reference")
	}
	return r.parentSys, nil
}

func (r *mqlRedfishStorage) drives() ([]any, error) {
	if r.storage == nil {
		return nil, errors.New("redfish.storage is missing its source storage reference")
	}
	drives, err := r.storage.Drives()
	if err != nil {
		return nil, err
	}

	res := make([]any, 0, len(drives))
	for _, d := range drives {
		if d == nil {
			continue
		}
		o, err := CreateResource(r.MqlRuntime, "redfish.drive", driveArgs(d))
		if err != nil {
			return nil, err
		}
		drive := o.(*mqlRedfishDrive)
		drive.parentStorage = r
		res = append(res, drive)
	}
	return res, nil
}

func driveArgs(d *schemas.Drive) map[string]*llx.RawData {
	firmware := d.FirmwareVersion
	if firmware == "" {
		firmware = d.Revision
	}
	return map[string]*llx.RawData{
		"__id":                          llx.StringData(d.ODataID),
		"id":                            llx.StringData(d.ID),
		"name":                          llx.StringData(d.Name),
		"manufacturer":                  llx.StringData(d.Manufacturer),
		"model":                         llx.StringData(d.Model),
		"serialNumber":                  llx.StringData(d.SerialNumber),
		"partNumber":                    llx.StringData(d.PartNumber),
		"firmwareVersion":               llx.StringData(firmware),
		"capacityBytes":                 llx.IntDataPtr(d.CapacityBytes),
		"mediaType":                     llx.StringDataPtr(nonEmpty(string(d.MediaType))),
		"protocol":                      llx.StringDataPtr(nonEmpty(string(d.Protocol))),
		"encryptionAbility":             llx.StringDataPtr(nonEmpty(string(d.EncryptionAbility))),
		"encryptionStatus":              llx.StringDataPtr(nonEmpty(string(d.EncryptionStatus))),
		"failurePredicted":              llx.BoolData(d.FailurePredicted),
		"predictedMediaLifeLeftPercent": llx.FloatDataPtr(d.PredictedMediaLifeLeftPercent),
		"hotspareType":                  llx.StringDataPtr(nonEmpty(string(d.HotspareType))),
		"capableSpeedGbs":               llx.FloatDataPtr(d.CapableSpeedGbs),
		"negotiatedSpeedGbs":            llx.FloatDataPtr(d.NegotiatedSpeedGbs),
		"health":                        llx.StringDataPtr(nonEmpty(string(d.Status.Health))),
		"state":                         llx.StringDataPtr(nonEmpty(string(d.Status.State))),
	}
}

func (r *mqlRedfishDrive) storage() (*mqlRedfishStorage, error) {
	if r.parentStorage == nil {
		return nil, errors.New("redfish.drive is missing its source storage reference")
	}
	return r.parentStorage, nil
}
