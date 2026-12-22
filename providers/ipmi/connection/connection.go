// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"net"
	"strconv"
	"sync"

	"github.com/rs/zerolog/log"
	ipmiTransport "github.com/vmware/goipmi"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"
	impi_client "go.mondoo.com/mql/providers/ipmi/connection/client"
)

const (
	defaultPort      = 623
	platformIDPrefix = "//platformid.api.mondoo.app/runtime/ipmi/"
)

type IpmiConnection struct {
	plugin.Connection
	Conf  *inventory.Config
	asset *inventory.Asset
	//  custom connection fields
	client   *impi_client.IpmiClient
	guidLock sync.Mutex
	guid     *impi_client.DeviceGUID
}

func NewIpmiConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*IpmiConnection, error) {
	conn := &IpmiConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	// initialize connection
	if conf == nil || conf.Type != "ipmi" {
		return nil, errors.New("provider type does not match") // TODO: use plugin.ErrProviderTypeDoesNotMatch
	}

	port := conf.Port
	if port == 0 {
		port = defaultPort
	}

	// search for password secret
	c, err := vault.GetPassword(conf.Credentials)
	if err != nil {
		return nil, errors.New("missing password for ipmi provider")
	}

	client, err := impi_client.NewIpmiClient(&impi_client.Connection{
		Hostname:  conf.Host,
		Port:      port,
		Username:  c.User,
		Password:  string(c.Secret),
		Interface: "lan",
	})
	if err != nil {
		return nil, err
	}

	err = client.Open()
	if err != nil {
		_ = client.Close()
		return nil, err
	}

	conn.client = client
	return conn, nil
}

func (c *IpmiConnection) Name() string {
	return "ipmi"
}

func (c *IpmiConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *IpmiConnection) Client() *impi_client.IpmiClient {
	return c.client
}

// Close ends the session with the controller.
func (c *IpmiConnection) Close() {
	if err := c.client.Close(); err != nil {
		log.Debug().Err(err).Msg("ipmi: could not close the session")
	}
}

// Identifier returns the platform ID of the controller. It is built from the
// GUID, or from the address for a controller that has none.
func (c *IpmiConnection) Identifier() (string, error) {
	guid, err := c.deviceGUID()
	if err != nil {
		// Get System GUID is optional. Any other failure says nothing about
		// the controller, and another ID would turn it into a second asset.
		var code ipmiTransport.CompletionCode
		if !errors.As(err, &code) {
			return "", err
		}
	} else if guid.IsSet() {
		return platformIDPrefix + "deviceid/" + guid.GUID, nil
	}

	host := c.Conf.Host
	if c.Conf.Port != 0 && c.Conf.Port != defaultPort {
		host = net.JoinHostPort(host, strconv.Itoa(int(c.Conf.Port)))
	}
	return platformIDPrefix + "host/" + host, nil
}

// Guid returns the GUID of the controller.
func (c *IpmiConnection) Guid() (string, error) {
	guid, err := c.deviceGUID()
	if err != nil {
		return "", err
	}
	return guid.GUID, nil
}

func (c *IpmiConnection) deviceGUID() (*impi_client.DeviceGUID, error) {
	c.guidLock.Lock()
	defer c.guidLock.Unlock()

	if c.guid == nil {
		guid, err := c.client.DeviceGUID()
		if err != nil {
			return nil, err
		}
		c.guid = guid
	}
	return c.guid, nil
}
