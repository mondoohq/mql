// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/id/awsec2"
	"go.mondoo.com/mql/providers/os/resources/cloud"
)

func (c *mqlCloud) provider() (string, error) {
	conn := c.MqlRuntime.Connection.(shared.Connection)
	osCloud, err := cloud.Resolve(conn)
	if err != nil {
		return "", err
	}
	return string(osCloud.Provider()), nil
}

func (c *mqlCloud) instance() (*mqlCloudInstance, error) {
	log.Debug().Msg("os.cloud> instance")
	raw, err := NewResource(c.MqlRuntime, "cloudInstance", nil)
	if err != nil {
		return nil, err
	}

	conn := c.MqlRuntime.Connection.(shared.Connection)
	osCloud, err := cloud.Resolve(conn)
	if err != nil {
		return nil, err
	}
	instanceMd, err := osCloud.Instance()
	if err != nil {
		return nil, err
	}

	cloudInstance := raw.(*mqlCloudInstance)
	cloudInstance.instanceMd = instanceMd
	cloudInstance.provider = osCloud.Provider()
	return cloudInstance, nil
}

type mqlCloudInstanceInternal struct {
	instanceMd *cloud.InstanceMetadata
	provider   cloud.Provider
}

func (i *mqlCloudInstance) id() (string, error) {
	if i.instanceMd != nil {
		return i.instanceMd.MqlID(), nil
	}
	return "", nil
}

func (i *mqlCloudInstance) publicHostname() (value string, err error) {
	if i.instanceMd != nil {
		value = i.instanceMd.PublicHostname
	}
	return
}

func (i *mqlCloudInstance) privateHostname() (value string, err error) {
	if i.instanceMd != nil {
		value = i.instanceMd.PrivateHostname
	}
	return
}

func (i *mqlCloudInstance) privateIpv4() (value []any, err error) {
	if i.instanceMd != nil {
		var resource plugin.Resource
		for _, ipaddress := range i.instanceMd.PrivateIpv4 {
			resource, err = NewResource(i.MqlRuntime, "ipAddress", map[string]*llx.RawData{
				"__id":      llx.StringData(ipaddress.IP),
				"ip":        llx.IPData(llx.ParseIP(ipaddress.IP)),
				"subnet":    llx.IPData(llx.ParseIP(ipaddress.Subnet)),
				"cidr":      llx.IPData(llx.ParseIP(ipaddress.CIDR)),
				"broadcast": llx.IPData(llx.ParseIP(ipaddress.Broadcast)),
				"gateway":   llx.IPData(llx.ParseIP(ipaddress.Gateway)),
			})
			if err != nil {
				return
			}
			value = append(value, resource)
		}
	}
	return
}

func (i *mqlCloudInstance) publicIpv4() (value []any, err error) {
	if i.instanceMd != nil {
		var resource plugin.Resource
		for _, ipaddress := range i.instanceMd.PublicIpv4 {
			resource, err = NewResource(i.MqlRuntime, "ipAddress", map[string]*llx.RawData{
				"__id":      llx.StringData(ipaddress.IP),
				"ip":        llx.IPData(llx.ParseIP(ipaddress.IP)),
				"subnet":    llx.IPData(llx.ParseIP(ipaddress.Subnet)),
				"cidr":      llx.IPData(llx.ParseIP(ipaddress.CIDR)),
				"broadcast": llx.IPData(llx.ParseIP(ipaddress.Broadcast)),
				"gateway":   llx.IPData(llx.ParseIP(ipaddress.Gateway)),
			})
			if err != nil {
				return
			}
			value = append(value, resource)
		}
	}
	return
}

func (i *mqlCloudInstance) metadata() (value any, err error) {
	if i.instanceMd != nil {
		value, err = convert.JsonToDict(i.instanceMd.Metadata)
	}
	return
}

// imdsProbeConnections are the connection types whose commands run on the
// host itself. On a container, image, snapshot or mounted filesystem the
// probe would not describe the host, or could not run at all.
var imdsProbeConnections = map[shared.ConnectionType]struct{}{
	shared.Type_Local:   {},
	shared.Type_SSH:     {},
	shared.Type_Vagrant: {},
}

// imdsProbeApplies decides whether the instance metadata probe runs. It
// returns false without an error when the host is not on AWS (the field is
// null), and an error when the connection cannot answer for the host.
func imdsProbeApplies(connType shared.ConnectionType, caps shared.Capabilities, provider cloud.Provider) (bool, error) {
	if _, ok := imdsProbeConnections[connType]; !ok {
		return false, fmt.Errorf("the instance metadata probe does not describe the host over a %s connection", connType)
	}
	if !caps.Has(shared.Capability_RunCommand) {
		return false, fmt.Errorf("the instance metadata probe needs a connection that runs commands, %s does not", connType)
	}
	if provider != cloud.AWS {
		return false, nil
	}
	return true, nil
}

func (i *mqlCloudInstance) imds() (*mqlCloudInstanceImdsProbe, error) {
	conn := i.MqlRuntime.Connection.(shared.Connection)

	provider := i.provider
	if provider == "" {
		osCloud, err := cloud.Resolve(conn)
		if err != nil {
			return nil, err
		}
		provider = osCloud.Provider()
	}

	ok, err := imdsProbeApplies(conn.Type(), conn.Capabilities(), provider)
	if err != nil {
		return nil, err
	}
	if !ok {
		i.Imds.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	probe, err := awsec2.ProbeIMDS(conn, conn.Asset().GetPlatform())
	if err != nil {
		return nil, err
	}

	tokenRequired := llx.BoolData(probe.TokenRequired)
	if !probe.Reachable {
		// nothing answered, so whether a token is required is unknown
		tokenRequired = llx.BoolDataPtr(nil)
	}
	res, err := CreateResource(i.MqlRuntime, "cloudInstance.imdsProbe", map[string]*llx.RawData{
		"__id":          llx.StringData("aws"),
		"provider":      llx.StringData("aws"),
		"reachable":     llx.BoolData(probe.Reachable),
		"tokenRequired": tokenRequired,
		"version":       llx.StringData(probe.Version),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlCloudInstanceImdsProbe), nil
}
