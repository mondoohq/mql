// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// errRecordedOnly is the value of every field when there is no recording.
// The provider has no live data source yet: every value comes from recorded
// data that is replayed into the runtime.
var errRecordedOnly = errors.New("the wordpress provider reads only recorded data")

// Each wordpress resource is a singleton whose id is its own resource name.

func (r *mqlWordpress) id() (string, error) {
	return ResourceWordpress, nil
}

func (r *mqlWordpressConfig) id() (string, error) {
	return ResourceWordpressConfig, nil
}

func (r *mqlWordpressSettings) id() (string, error) {
	return ResourceWordpressSettings, nil
}

func (r *mqlWordpressPhp) id() (string, error) {
	return ResourceWordpressPhp, nil
}

func (r *mqlWordpressUsers) id() (string, error) {
	return ResourceWordpressUsers, nil
}

// recordedFields lists the data fields of each resource. Without a recording
// they are set to errRecordedOnly, so a live query says why it has no values.
// A recorded value always wins: the runtime reads fields from the recording
// before it asks the provider.
var recordedFields = map[string][]string{
	ResourceWordpress: {"url", "version", "multisite"},
	ResourceWordpressConfig: {
		"debug", "debugDisplay", "debugLog", "scriptDebug", "disallowFileEdit", "disallowFileMods",
		"forceSslAdmin", "authKeysSet", "tablePrefix", "autoUpdateCore", "environmentType",
	},
	ResourceWordpressSettings: {
		"siteUrl", "homeUrl", "usersCanRegister", "defaultRole", "xmlrpcEnabled",
		"applicationPasswordsEnabled", "pluginsWithoutAutoUpdate", "inactivePlugins", "inactiveThemes",
	},
	ResourceWordpressPhp:   {"version", "displayErrors", "exposePhp", "allowUrlInclude"},
	ResourceWordpressUsers: {"administrators", "adminLoginExists"},
}

// liveArgs fills the unset data fields of a resource with errRecordedOnly when
// the runtime has no recording.
func liveArgs(runtime *plugin.Runtime, name string, args map[string]*llx.RawData) map[string]*llx.RawData {
	if runtime.HasRecording {
		return args
	}
	if args == nil {
		args = map[string]*llx.RawData{}
	}
	for _, field := range recordedFields[name] {
		if _, ok := args[field]; !ok {
			args[field] = &llx.RawData{Error: errRecordedOnly}
		}
	}
	return args
}

// singleton creates the named child resource. With a recording, the generated
// create function fills its fields from the recorded resource of the same id.
func singleton[T plugin.Resource](runtime *plugin.Runtime, name string) (T, error) {
	var zero T
	res, err := CreateResource(runtime, name, liveArgs(runtime, name, nil))
	if err != nil {
		return zero, err
	}
	return res.(T), nil
}

func (r *mqlWordpress) config() (*mqlWordpressConfig, error) {
	return singleton[*mqlWordpressConfig](r.MqlRuntime, ResourceWordpressConfig)
}

func (r *mqlWordpress) settings() (*mqlWordpressSettings, error) {
	return singleton[*mqlWordpressSettings](r.MqlRuntime, ResourceWordpressSettings)
}

func (r *mqlWordpress) php() (*mqlWordpressPhp, error) {
	return singleton[*mqlWordpressPhp](r.MqlRuntime, ResourceWordpressPhp)
}

func (r *mqlWordpress) users() (*mqlWordpressUsers, error) {
	return singleton[*mqlWordpressUsers](r.MqlRuntime, ResourceWordpressUsers)
}

func initWordpress(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	return liveArgs(runtime, ResourceWordpress, args), nil, nil
}
