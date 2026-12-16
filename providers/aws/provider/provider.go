// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package provider

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/upstream"
	"go.mondoo.com/mql/providers/aws/connection"
	"go.mondoo.com/mql/providers/aws/connection/awsec2ebsconn"
	ebstypes "go.mondoo.com/mql/providers/aws/connection/awsec2ebsconn/types"
	"go.mondoo.com/mql/providers/aws/connection/shared"
	"go.mondoo.com/mql/providers/aws/resources"
)

const DefaultConnectionType = "aws"

var (
	cacheExpirationTime = 3 * time.Hour
	cacheCleanupTime    = 6 * time.Hour
)

type Service struct {
	*plugin.Service
}

func Init() *Service {
	return &Service{
		plugin.NewService(),
	}
}

func (s *Service) ParseCLI(req *plugin.ParseCLIReq) (*plugin.ParseCLIRes, error) {
	flags := req.Flags
	if flags == nil {
		flags = map[string]*llx.Primitive{}
	}
	opts := parseFlagsToOptions(flags)
	if err := validateWafScope(opts["scope"]); err != nil {
		return nil, err
	}

	// handle aws subcommands. Any positional argument selects one, so an
	// argument that names none is an error instead of an account scan.
	if len(req.Args) > 0 {
		if err := validateArgs(req.Args); err != nil {
			return nil, err
		}
		asset, err := handleAwsEc2Subcommands(req.Args, opts)
		if err != nil {
			return nil, err
		}
		return &plugin.ParseCLIRes{Asset: asset}, nil
	}

	// discovery flags
	discoverTargets := []string{}
	if x, ok := flags["discover"]; ok && len(x.Array) != 0 {
		for i := range x.Array {
			entry := string(x.Array[i].Value)
			discoverTargets = append(discoverTargets, entry)
		}
	}
	filterOpts := parseFlagsToFiltersOpts(flags)

	if len(discoverTargets) == 0 {
		discoverTargets = []string{resources.DiscoveryAuto}
	}

	inventoryConfig := &inventory.Config{
		Type:     req.Connector,
		Discover: &inventory.Discovery{Targets: discoverTargets, Filter: filterOpts},
	}
	asset := inventory.Asset{
		Connections: []*inventory.Config{inventoryConfig},
		Options:     opts,
	}
	return &plugin.ParseCLIRes{Asset: &asset}, nil
}

// validateWafScope rejects a --scope that names neither WAF scope. aws.waf
// lists both scopes for any other value, so a typo would otherwise widen the
// query instead of narrowing it.
func validateWafScope(scope string) error {
	switch scope {
	case "", "CLOUDFRONT", "REGIONAL":
		return nil
	default:
		return fmt.Errorf("invalid --scope %q, valid values are CLOUDFRONT and REGIONAL", scope)
	}
}

// validCommandForms lists every positional argument form the aws connector
// accepts, for the error a wrong form returns.
const validCommandForms = "aws, " +
	"aws ec2 instance-connect <user@host>, " +
	"aws ec2 ssm <user@host>, " +
	"aws ec2 ebs <instance-id>, " +
	"aws ec2 ebs instance <instance-id>, " +
	"aws ec2 ebs volume <volume-id>, " +
	"aws ec2 ebs snapshot <snapshot-id>"

// validateArgs checks the positional arguments after `aws` against the forms
// in validCommandForms.
func validateArgs(args []string) error {
	invalid := func(reason string) error {
		return fmt.Errorf("%s in 'aws %s', valid forms are: %s", reason, strings.Join(args, " "), validCommandForms)
	}
	if args[0] != "ec2" {
		return invalid(fmt.Sprintf("unknown command %q", args[0]))
	}
	if len(args) < 2 {
		return invalid("missing ec2 subcommand")
	}
	switch args[1] {
	case "instance-connect", "ssm":
		if len(args) != 3 {
			return invalid(fmt.Sprintf("ec2 %s takes exactly one <user@host> argument", args[1]))
		}
		user, host, ok := strings.Cut(args[2], "@")
		if !ok || user == "" || host == "" {
			return invalid(fmt.Sprintf("expected <user@host>, got %q", args[2]))
		}
	case "ebs":
		switch len(args) {
		case 3:
			if isEbsTargetType(args[2]) {
				return invalid(fmt.Sprintf("missing id after %q", args[2]))
			}
		case 4:
			if !isEbsTargetType(args[2]) {
				return invalid(fmt.Sprintf("unknown ebs target type %q", args[2]))
			}
		default:
			return invalid("ec2 ebs takes an <instance-id> or a target type and id")
		}
	default:
		return invalid(fmt.Sprintf("unknown ec2 subcommand %q", args[1]))
	}
	return nil
}

func isEbsTargetType(s string) bool {
	switch s {
	case ebstypes.EBSTargetInstance, ebstypes.EBSTargetVolume, ebstypes.EBSTargetSnapshot:
		return true
	}
	return false
}

func handleAwsEc2Subcommands(args []string, opts map[string]string) (*inventory.Asset, error) {
	switch args[1] {
	case "instance-connect":
		return resources.InstanceConnectAsset(args, opts)
	case "ssm":
		return resources.SSMConnectAsset(args, opts)
	case "ebs":
		return resources.EbsConnectAsset(args, opts)
	}
	return nil, fmt.Errorf("unknown ec2 subcommand %q", args[1])
}

func parseFlagsToFiltersOpts(m map[string]*llx.Primitive) map[string]string {
	o := make(map[string]string, 0)

	if x, ok := m["filters"]; ok && len(x.Map) != 0 {
		knownTagPrefixes := []string{
			// general filters
			"regions",
			"exclude:regions",
			"tag:",
			"exclude:tag:",
			// ec2 filters
			"ec2:tag:",         // kept for backward compatibility
			"ec2:exclude:tag:", // kept for backward compatibility
			"ec2:instance-ids",
			"ec2:exclude:instance-ids",
			// ecr filters
			"ecr:tags",
			"ecr:exclude:tags",
			"ecr:private-repository-names",
			"ecr:public-repository-names",
			"ecr:scope",
			// s3 filters
			"s3:bucket-names",
			"s3:exclude:bucket-names",
			// ecs filters
			"ecs:only-running-containers",
			"ecs:discover-instances",
			// account-level filters
			"propagate-account-tags",
		}
		for k, v := range x.Map {
			for _, prefix := range knownTagPrefixes {
				if strings.HasPrefix(k, prefix) {
					o[k] = string(v.Value)
					break
				}
			}
		}
	}

	return o
}

func parseFlagsToOptions(m map[string]*llx.Primitive) map[string]string {
	o := make(map[string]string, 0)
	for k, v := range m {
		switch k {
		case "profile", "region", "role", "endpoint-url", "no-setup":
			if val := string(v.Value); val != "" {
				o[k] = val
			}
		case "scope":
			if val := strings.ToUpper(string(v.Value)); val != "" {
				o[k] = val
			}
		case resources.OptionSshAgent:
			if b, ok := v.RawData().Value.(bool); ok && b {
				o[k] = "true"
			}
		}
	}
	return o
}

func (s *Service) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}

	asset := &inventory.Asset{
		PlatformIds: req.Asset.PlatformIds,
		Platform:    req.Asset.Platform,
		Connections: []*inventory.Config{{
			Type: "mock",
		}},
	}

	conn, err := s.connect(&plugin.ConnectReq{
		Features: req.Features,
		Upstream: req.Upstream,
		Asset:    asset,
	}, callback)
	if err != nil {
		return nil, err
	}

	return &plugin.ConnectRes{
		Id:        uint32(conn.ID()),
		Name:      conn.Name(),
		Asset:     asset,
		Inventory: nil,
	}, nil
}

func (s *Service) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil || req.Asset == nil {
		return nil, errors.New("no connection data provided")
	}

	conn, err := s.connect(req, callback)
	if err != nil {
		return nil, err
	}

	// We only need to run the detection step when we don't have any asset information yet.
	if req.Asset.Platform == nil {
		if err := s.detect(req.Asset, conn); err != nil {
			return nil, err
		}
	}
	inventory := &inventory.Inventory{
		Spec: &inventory.InventorySpec{
			Assets: []*inventory.Asset{req.Asset},
		},
	}

	if c, ok := conn.(*connection.AwsConnection); ok {
		if req.Asset.Platform != nil {
			c.PlatformOverride = req.Asset.Platform.Name
		}
		inventory, err = s.discover(c)
		if err != nil {
			return nil, err
		}
	}

	return &plugin.ConnectRes{
		Id:        uint32(conn.(shared.Connection).ID()),
		Name:      conn.(shared.Connection).Name(),
		Asset:     req.Asset,
		Inventory: inventory,
	}, nil
}

func (s *Service) connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (shared.Connection, error) {
	if len(req.Asset.Connections) == 0 {
		return nil, errors.New("no connection options for asset")
	}
	asset := req.Asset
	conf := asset.Connections[0]

	runtime, err := s.AddRuntime(conf, func(connId uint32) (*plugin.Runtime, error) {
		var conn shared.Connection
		var err error

		switch conf.Type {
		case "mock":
			conn = connection.NewMockConnection(connId, asset, conf)

		case string(awsec2ebsconn.EBSConnectionType):
			// An EBS connection is a wrapper around a FilesystemConnection
			// To make sure the connection is later handled by the os provider, override the type
			conf.Type = "filesystem"
			conn, err = awsec2ebsconn.NewAwsEbsConnection(connId, conf, asset)
		default:
			conn, err = connection.NewAwsConnection(connId, asset, conf)
		}
		if err != nil {
			return nil, err
		}

		// verify the connection only once
		accountId, _, err := s.Memoize(fmt.Sprintf("conn_%d", conn.Hash()), func() (any, error) {
			log.Info().Str("type", string(conn.Type())).Msg("verifying connection client")
			return conn.Verify()
		})
		if err != nil {
			return nil, err
		}

		conn.SetAccountId(accountId.(string))

		var upstreamClient *upstream.UpstreamClient
		if req.Upstream != nil && !req.Upstream.Incognito {
			data, _, err := s.Memoize(fmt.Sprintf("upstream_%d", req.Upstream.Hash()), func() (any, error) {
				return req.Upstream.InitClient(context.Background())
			})
			if err != nil {
				return nil, err
			}
			upstreamClient = data.(*upstream.UpstreamClient)
		}

		asset.Connections[0].Id = connId
		return plugin.NewRuntime(
			conn,
			callback,
			req.HasRecording,
			resources.CreateResource,
			resources.NewResource,
			resources.GetData,
			resources.SetData,
			upstreamClient), nil
	})
	if err != nil {
		return nil, err
	}

	return runtime.Connection.(shared.Connection), nil
}

func (s *Service) detect(asset *inventory.Asset, conn plugin.Connection) error {
	if len(asset.Connections) > 0 && asset.Connections[0].Type == "ssh" {
		// workaround to make sure we don't assign the aws platform to ec2 instances
		return nil
	}
	if c, ok := conn.(*connection.AwsConnection); ok {
		asset.Name = c.Conf.Host
		asset.Platform = c.PlatformInfo()
	}
	if c, ok := conn.(*awsec2ebsconn.AwsEbsConnection); ok {
		asset.Platform = c.PlatformInfo()
	}
	return nil
}

func (s *Service) discover(conn *connection.AwsConnection) (*inventory.Inventory, error) {
	if len(conn.Conf.GetDiscover().GetTargets()) == 0 {
		return nil, nil
	}

	runtime, err := s.GetRuntime(conn.ID())
	if err != nil {
		return nil, err
	}

	return resources.Discover(runtime)
}
