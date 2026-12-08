// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package shared

import "go.mondoo.com/mql/providers-sdk/v1/plugin"

// DockerfilePlatform is the platform of a Dockerfile asset. A Dockerfile is
// not an operating system, so the detector tree does not have it. The
// Dockerfile connection sets it, and the provider config lists it next to the
// catalog of the operating systems.
var DockerfilePlatform = &plugin.PlatformInfo{
	Name:    "dockerfile",
	Title:   "Dockerfile",
	Family:  []string{"docker"},
	Kind:    []string{"code"},
	Runtime: []string{"docker"},
}
