// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	ipmiTransport "github.com/vmware/goipmi"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/ipmi/connection/client"
)

// Synthetic: no target refused every channel.
func TestRefusedChannels(t *testing.T) {
	t.Cleanup(func() { plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)})) })
	refusal := fmt.Errorf("no channel: %w", ipmiTransport.ErrPrivLevel)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.ResourceContext)}))
	var field plugin.TValue[[]any]
	_, err := refusedChannels(refusal, &field)
	require.NoError(t, err)
	assert.True(t, field.IsNull())
	_, err = refusedChannels(errors.New("i/o timeout"), &plugin.TValue[[]any]{})
	assert.Error(t, err)

	plugin.ReadFeatures([]byte(mql.Features{byte(mql.StructuredErrors)}))
	_, err = refusedChannels(refusal, &plugin.TValue[[]any]{})
	assert.ErrorIs(t, err, llx.ErrForbidden)
}

// Synthetic: a channel the controller did not describe reports null, never no.
func TestSetChannelAuthArgs(t *testing.T) {
	args := map[string]*llx.RawData{}
	setChannelAuthArgs(args, nil)
	setChannelAccessArgs(args, nil, "accessMode", "privilegeLimit", "alertingEnabled")
	assert.Len(t, args, 12)
	for field, value := range args {
		assert.Equal(t, llx.NilData, value, field)
	}

	args = map[string]*llx.RawData{}
	setChannelAuthArgs(args, &client.ChannelAuthCapabilities{SupportsIpmi15: true})
	assert.Nil(t, args["kgConfigured"].Value)
	assert.Equal(t, false, args["anonymousLoginEnabled"].Value)
}
