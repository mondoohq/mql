// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"sync"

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

	// one probe of the instance metadata endpoint feeds every imds field
	imdsLock   sync.Mutex
	imdsProbed bool
	imdsProbe  *awsec2.IMDSProbe
	imdsErr    error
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

// imdsProbeConnections are the connection types whose commands run on a
// host. A local connection inside a container is one of them: the probe
// then says what that container reaches. On an image, snapshot, mounted
// filesystem or a container entered from outside, the probe would not
// describe a host, or could not run at all.
var imdsProbeConnections = map[shared.ConnectionType]struct{}{
	shared.Type_Local:   {},
	shared.Type_SSH:     {},
	shared.Type_Vagrant: {},
}

// imdsProbeApplies decides whether the instance metadata probe runs. It
// returns false without an error when the host is not on AWS (the fields
// are null), whatever the connection, and an error when the host is on AWS
// and the connection cannot answer for it.
func imdsProbeApplies(connType shared.ConnectionType, caps shared.Capabilities, provider cloud.Provider) (bool, error) {
	if provider != cloud.AWS {
		return false, nil
	}
	if _, ok := imdsProbeConnections[connType]; !ok {
		return false, llx.NotApplicable(fmt.Errorf("the instance metadata probe does not describe a host over a %s connection", connType))
	}
	if !caps.Has(shared.Capability_RunCommand) {
		return false, llx.NotApplicable(fmt.Errorf("the instance metadata probe needs a connection that runs commands, %s does not", connType))
	}
	return true, nil
}

// classifyIMDSProbeError gives a probe failure its error kind. A target the
// probe cannot run on is not applicable. A pair of answers that leaves the
// question open is unavailable when a request timed out or the endpoint
// failed, and malformed otherwise. Anything else stays unclassified.
func classifyIMDSProbeError(err error) error {
	if errors.Is(err, awsec2.ErrIMDSProbeUnsupported) {
		return llx.NotApplicable(err)
	}
	var answer *awsec2.IMDSProbeAnswerError
	if errors.As(err, &answer) {
		if answer.Token == 0 || answer.Index == 0 || answer.Token >= 500 || answer.Index >= 500 {
			return llx.Unavailable(err)
		}
		return llx.MalformedData(err)
	}
	return err
}

// imds probes the instance metadata endpoint once and keeps the outcome,
// an error included, for every field that reads it. A nil probe without an
// error means the host is not on AWS.
func (i *mqlCloudInstance) imds() (*awsec2.IMDSProbe, error) {
	i.imdsLock.Lock()
	defer i.imdsLock.Unlock()
	if i.imdsProbed {
		return i.imdsProbe, i.imdsErr
	}
	i.imdsProbe, i.imdsErr = i.runIMDSProbe()
	i.imdsProbed = true
	return i.imdsProbe, i.imdsErr
}

func (i *mqlCloudInstance) runIMDSProbe() (*awsec2.IMDSProbe, error) {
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
	if err != nil || !ok {
		return nil, err
	}

	probe, err := awsec2.ProbeIMDS(conn, conn.Asset().GetPlatform())
	if err != nil {
		return nil, classifyIMDSProbeError(err)
	}
	return &probe, nil
}

func (i *mqlCloudInstance) imdsReachable() (bool, error) {
	probe, err := i.imds()
	if err != nil {
		return false, err
	}
	if probe == nil {
		i.ImdsReachable.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return probe.Reachable, nil
}

func (i *mqlCloudInstance) imdsTokenRequired() (bool, error) {
	probe, err := i.imds()
	if err != nil {
		return false, err
	}
	if probe == nil || probe.TokenRequired == nil {
		i.ImdsTokenRequired.State = plugin.StateIsSet | plugin.StateIsNull
		return false, nil
	}
	return *probe.TokenRequired, nil
}

func (i *mqlCloudInstance) imdsVersions() ([]any, error) {
	probe, err := i.imds()
	if err != nil {
		return nil, err
	}
	if probe == nil {
		i.ImdsVersions.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return convert.SliceAnyToInterface(probe.Versions), nil
}
