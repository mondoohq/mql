// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"time"

	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/vault"

	"github.com/rs/zerolog/log"
	"github.com/vmware/govmomi"
	"github.com/vmware/govmomi/ssoadmin"
	"github.com/vmware/govmomi/sts"
	"github.com/vmware/govmomi/vapi/rest"
	"github.com/vmware/govmomi/vim25/soap"
	"github.com/vmware/govmomi/vsan"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

type VsphereConnection struct {
	plugin.Connection
	Conf               *inventory.Config
	asset              *inventory.Asset
	client             *govmomi.Client
	selectedPlatformID string

	restMu     sync.Mutex
	restClient *rest.Client

	ssoMu     sync.Mutex
	ssoClient *ssoadmin.Client

	vsanMu     sync.Mutex
	vsanClient *vsan.Client
}

func vSphereConnectionURL(hostname string, port int32, user string, password string) (*url.URL, error) {
	host := hostname
	if port > 0 {
		host = hostname + ":" + strconv.Itoa(int(port))
	}

	u, err := url.Parse("https://" + host + "/sdk")
	if err != nil {
		return nil, err
	}
	u.User = url.UserPassword(user, password)
	return u, nil
}

// connectTimeout bounds one connection attempt, including the TLS handshake.
//
// vCenter announces its lookup service under its own hostname, which may not be
// reachable from here. govmomi falls back to the address of the API, but only
// after the attempt failed, which takes the operating system over a minute, and
// it does so for every SSO service it looks up.
const connectTimeout = 10 * time.Second

// limitConnectTime bounds the time a transport spends on establishing a
// connection. All service clients of a vSphere client share its transport. The
// dial function govmomi sets ignores its context, so it is replaced.
//
// Like govmomi's, it accepts a certificate that no trusted authority signed
// when thumbprint knows it for the address. vCenter's lookup service, itself
// reached over a verified connection, names the thumbprints of the SSO
// services, which may run on another host.
func limitConnectTime(t *http.Transport, timeout time.Duration, thumbprint func(addr string) string) {
	t.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		ctx, cancel := context.WithTimeout(ctx, timeout)
		defer cancel()
		conn, err := (&tls.Dialer{Config: t.TLSClientConfig}).DialContext(ctx, network, addr)
		if err == nil || !soap.IsCertificateUntrusted(err) {
			return conn, err
		}
		known := thumbprint(addr)
		if known == "" {
			return nil, err
		}
		// The thumbprint replaces the verification that is skipped here.
		return (&tls.Dialer{Config: &tls.Config{
			InsecureSkipVerify: true,
			VerifyConnection: func(cs tls.ConnectionState) error {
				cert := cs.PeerCertificates[0]
				if known != soap.ThumbprintSHA256(cert) && known != soap.ThumbprintSHA1(cert) {
					return fmt.Errorf("the certificate of %s does not have the thumbprint %s", addr, known)
				}
				return nil
			},
		}}).DialContext(ctx, network, addr)
	}
}

func NewVsphereConnection(id uint32, asset *inventory.Asset, conf *inventory.Config) (*VsphereConnection, error) {
	conn := &VsphereConnection{
		Connection: plugin.NewConnection(id, asset),
		Conf:       conf,
		asset:      asset,
	}

	// initialize vSphere connection
	if conf.Type != "vsphere" {
		return nil, plugin.ErrUnsupportedProvider
	}

	// search for password secret
	c, err := vault.GetPassword(conf.Credentials)
	if err != nil {
		return nil, errors.New("missing password for vSphere transport")
	}

	// derive vsphere connection url from Provider Config
	vsphereUrl, err := vSphereConnectionURL(conf.Host, conf.Port, c.User, string(c.Secret))
	if err != nil {
		return nil, err
	}

	ctx := context.Background()
	client, err := govmomi.NewClient(ctx, vsphereUrl, conf.Insecure)
	if err != nil {
		if soap.IsCertificateUntrusted(err) {
			return nil, fmt.Errorf("%w (for a host with a self-signed certificate use --insecure, or `insecure: true` in an inventory)", err)
		}
		return nil, err
	}
	limitConnectTime(client.DefaultTransport(), connectTimeout, client.Client.Thumbprint)
	conn.client = client
	conn.selectedPlatformID = conf.PlatformId

	return conn, nil
}

func (c *VsphereConnection) Name() string {
	return "vsphere"
}

func (c *VsphereConnection) Asset() *inventory.Asset {
	return c.asset
}

func (c *VsphereConnection) Client() *govmomi.Client {
	return c.client
}

// RestClient returns a logged-in vAPI REST client for this connection,
// creating it on the first call. The same client is reused for every
// vAPI request from this connection (tag lookups, etc.), so a single
// `mql run` doesn't pay the ~800ms vAPI login cost more than once per
// connection.
func (c *VsphereConnection) RestClient(ctx context.Context) (*rest.Client, error) {
	c.restMu.Lock()
	defer c.restMu.Unlock()
	if c.restClient != nil {
		return c.restClient, nil
	}
	creds, err := vault.GetPassword(c.Conf.Credentials)
	if err != nil {
		return nil, err
	}
	rc := rest.NewClient(c.client.Client)
	if err := rc.Login(ctx, url.UserPassword(creds.User, string(creds.Secret))); err != nil {
		return nil, err
	}
	c.restClient = rc
	return rc, nil
}

// SsoAdminClient returns a logged-in SSO admin client for this connection,
// creating it on the first call. SSO admin uses its own session manager
// (not the SOAP cookie), so we issue an STS bearer token signed with the
// vSphere host certificate and use that to authenticate. The same client
// is reused for the lifetime of the connection.
func (c *VsphereConnection) SsoAdminClient(ctx context.Context) (*ssoadmin.Client, error) {
	c.ssoMu.Lock()
	defer c.ssoMu.Unlock()
	if c.ssoClient != nil {
		return c.ssoClient, nil
	}
	creds, err := vault.GetPassword(c.Conf.Credentials)
	if err != nil {
		return nil, err
	}

	vc := c.client.Client
	admin, err := ssoadmin.NewClient(ctx, vc)
	if err != nil {
		return nil, err
	}

	tokens, err := sts.NewClient(ctx, vc)
	if err != nil {
		return nil, err
	}
	signer, err := tokens.Issue(ctx, sts.TokenRequest{
		Certificate: vc.Certificate(),
		Userinfo:    url.UserPassword(creds.User, string(creds.Secret)),
	})
	if err != nil {
		return nil, err
	}

	header := soap.Header{Security: signer}
	if err := admin.Login(admin.WithHeader(ctx, header)); err != nil {
		return nil, err
	}

	c.ssoClient = admin
	return admin, nil
}

// VsanClient returns a vSAN management client for this connection, creating
// it on the first call. The vSAN API lives at a separate (/vsanHealth) SOAP
// endpoint but reuses the existing vim25 session, so there's no extra login
// and nothing to log out — the client is just memoized to avoid rebuilding
// the SOAP stub on every cluster/host lookup.
func (c *VsphereConnection) VsanClient(ctx context.Context) (*vsan.Client, error) {
	c.vsanMu.Lock()
	defer c.vsanMu.Unlock()
	if c.vsanClient != nil {
		return c.vsanClient, nil
	}
	vc, err := vsan.NewClient(ctx, c.client.Client)
	if err != nil {
		return nil, err
	}
	c.vsanClient = vc
	return vc, nil
}

func (c *VsphereConnection) Close() {
	c.restMu.Lock()
	rc := c.restClient
	c.restClient = nil
	c.restMu.Unlock()
	if rc != nil {
		if err := rc.Logout(context.Background()); err != nil {
			log.Error().Err(err).Msg("failed to logout from vSphere REST session")
		}
	}

	c.ssoMu.Lock()
	sc := c.ssoClient
	c.ssoClient = nil
	c.ssoMu.Unlock()
	if sc != nil {
		if err := sc.Logout(context.Background()); err != nil {
			log.Error().Err(err).Msg("failed to logout from vSphere SSO admin session")
		}
	}

	if c.client != nil {
		if err := c.client.Logout(context.Background()); err != nil {
			log.Error().Err(err).Msg("failed to logout from vSphere connection")
		}
	}
}
