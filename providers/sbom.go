// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package providers

import (
	"bytes"
	"context"
	"os"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/google/uuid"
	"go.mondoo.com/mql"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/recording"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/sbom"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/ranger-rpc/codes"
	"go.mondoo.com/ranger-rpc/status"
)

var sbomProvider = Provider{
	Provider: &plugin.Provider{
		Name:    "sbom",
		ID:      "go.mondoo.com/mql/providers/sbom",
		Version: mql.GetVersion(),
		Connectors: []plugin.Connector{
			{
				Name:    "sbom",
				Use:     "sbom [flags]",
				Short:   "read SBOM file on disk",
				MinArgs: 1,
				MaxArgs: 1,
				Flags: []plugin.Flag{
					{
						Long:    "format",
						Type:    plugin.FlagType_String,
						Default: "",
						Desc:    "Format of the sbom file: " + strings.Join(sbom.ParseFormats, ", ") + " (default is auto-detect).",
					},
				},
			},
		},
	},
}

type sbomProviderService struct {
	initialized bool
	recording   *recording.Asset
}

func (s *sbomProviderService) Heartbeat(req *plugin.HeartbeatReq) (*plugin.HeartbeatRes, error) {
	return nil, nil
}

// Translations: the sbom provider bridges no shapes.
func (s *sbomProviderService) Translations(req *plugin.TranslationsReq) (*plugin.TranslationsRes, error) {
	return &plugin.TranslationsRes{}, nil
}

func (s *sbomProviderService) ParseCLI(req *plugin.ParseCLIReq) (*plugin.ParseCLIRes, error) {
	filePath := req.Args[0]

	conf := &inventory.Config{
		Type: "sbom",
		Path: filePath,
	}

	if x, ok := req.Flags["format"]; ok {
		format := strings.ToLower(strings.TrimSpace(string(x.Value)))
		if format != "" {
			// Reject an unknown format here, before the file is read.
			if _, err := sbom.DecoderForFormat(format); err != nil {
				return nil, err
			}
			conf.Options = map[string]string{sbomFormatOption: format}
		}
	}

	return &plugin.ParseCLIRes{
		Asset: &inventory.Asset{
			Connections: []*inventory.Config{conf},
		},
	}, nil
}

// sbomFormatOption is the connection option carrying --format.
const sbomFormatOption = "format"

// parseSbom decodes an SBOM document with the decoder for the given format, or
// auto-detects the format when it is empty.
func parseSbom(data []byte, format string) (*sbom.Sbom, error) {
	decoder, err := sbom.DecoderForFormat(format)
	if err != nil {
		return nil, err
	}
	report, err := decoder.Parse(bytes.NewReader(data))
	if err != nil {
		if format != "" {
			return nil, errors.Wrapf(err, "failed to parse sbom file as %s", format)
		}
		return nil, errors.Wrap(err, "failed to parse sbom file")
	}
	return report, nil
}

func (s *sbomProviderService) Connect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	if req == nil {
		return nil, status.Error(codes.InvalidArgument, "missing config")
	}

	// This service instance is shared by every runtime in the process, so the
	// runtime to work against comes from the callback of this connect and never
	// from the service. See runtimeFromCallback.
	runtime, err := runtimeFromCallback(callback)
	if err != nil {
		return nil, err
	}

	// load file
	// TODO: make more robust
	asset := req.Asset
	conf := req.Asset.Connections[0]

	// convert sbom to recording
	data, err := os.ReadFile(conf.Path)
	if err != nil {
		return nil, err
	}

	sbomReport, err := parseSbom(data, conf.Options[sbomFormatOption])
	if err != nil {
		return nil, err
	}

	// Platform need to be set, otherwise it will panic
	asset.Platform = &inventory.Platform{}
	if sbomReport.Asset.Platform != nil {
		asset.Name = sbomReport.Asset.Name
		asset.PlatformIds = sbomReport.Asset.PlatformIds
		asset.Platform = &inventory.Platform{
			Title:   sbomReport.Asset.Platform.Title,
			Name:    sbomReport.Asset.Platform.Name,
			Version: sbomReport.Asset.Platform.Version,
			Build:   sbomReport.Asset.Platform.Build,
			Arch:    sbomReport.Asset.Platform.Arch,
			Family:  sbomReport.Asset.Platform.Family,
			Labels:  sbomReport.Asset.Platform.Labels,
		}
		// Keep the identity the SBOM declares (e.g. the hostname / bios-uuid
		// platform ids a live scan emits) so re-importing the same document
		// updates the same asset instead of spawning a new one on every run.
		// Only fall back to a random UUID when the document carries no
		// identity at all.
		if len(asset.PlatformIds) == 0 {
			asset.PlatformIds = []string{"//platformid.api.mondoo.app/runtime/sbom/uuid/" + uuid.New().String()}
		}
	}

	// generate recording from sbom and store it into the provider
	s.recording, err = newRecording(asset, sbomReport)
	if err != nil {
		return nil, err
	}

	// set the recording
	ctx := context.Background()
	urecording, err := recording.NewUpstreamRecording(ctx, s, req.Asset.Mrn)
	if err != nil {
		return nil, err
	}

	providerName := "os"
	provider := Coordinator.Providers().Lookup(ProviderLookup{ProviderName: providerName})
	if provider == nil {
		return nil, errors.New("failed to look up provider for upstream recording with name=" + providerName)
	}

	addedProvider, err := runtime.addProvider(provider.ID)
	if err != nil {
		return nil, errors.Wrap(err, "failed to init provider for connection in recording")
	}

	conn, err := addedProvider.Instance.Plugin.MockConnect(&plugin.ConnectReq{
		Asset:    asset,
		Features: req.Features,
		Upstream: req.Upstream,
	}, callback)
	if err != nil {
		return nil, errors.Wrap(err, "failed to init referenced provider")
	}

	// overwrite the mock type
	conn.Asset.Connections[0].Type = "sbom"
	addedProvider.Connection = conn
	err = runtime.SetRecording(urecording)
	return conn, err
}

func (s *sbomProviderService) MockConnect(req *plugin.ConnectReq, callback plugin.ProviderCallback) (*plugin.ConnectRes, error) {
	// Should never happen: the mock provider should not be called with MockConnect.
	// It is the only thing that should ever call MockConnect to other providers
	// (outside of tests).
	return nil, errors.New("the sbom provider does not support the mock connect call, this is an internal error")
}

func (s *sbomProviderService) Disconnect(req *plugin.DisconnectReq) (*plugin.DisconnectRes, error) {
	// Nothing to do yet...
	return nil, nil
}

// ResolveAsset: this service owns no resources of its own - it replays or
// wraps another provider's - so there is no anchor here to stand for an asset.
func (s *sbomProviderService) ResolveAsset(req *plugin.ResolveAssetReq) (*plugin.ResolveAssetRes, error) {
	return &plugin.ResolveAssetRes{}, nil
}

func (s *sbomProviderService) Shutdown(req *plugin.ShutdownReq) (*plugin.ShutdownRes, error) {
	// Nothing to do yet...
	return nil, nil
}

func (s *sbomProviderService) GetData(req *plugin.DataReq) (*plugin.DataRes, error) {
	panic("NO")
}

func (s *sbomProviderService) StoreData(req *plugin.StoreReq) (*plugin.StoreRes, error) {
	panic("NO")
}

func (s *sbomProviderService) Init(running *RunningProvider) {
	if s.initialized {
		return
	}
	s.initialized = true

	// TODO: Currently not needed, as the coordinator loads all schemas right now.
	// Once it doesn't do that anymore, remember to load all schemas here
	// rt.schema.unsafeLoadAll()
	// rt.schema.unsafeRefresh()
}

// implement resource explorer interface
func (s *sbomProviderService) GetResourcesData(ctx context.Context, req *recording.EntityResourcesReq) (*recording.EntityResourcesRes, error) {
	list := []*llx.ResourceRecording{}
	for i := range req.Resources {
		request := req.Resources[i]

		resource, ok := s.recording.GetResource(request.Resource, request.Id)
		if ok {
			res := &llx.ResourceRecording{
				Resource: request.Resource,
				Id:       request.Id,
				Fields:   make(map[string]*llx.Result, len(resource.Fields)),
			}

			for k, v := range resource.Fields {
				res.Fields[k] = v.Result()
			}
			list = append(list, res)
		}
	}

	return &recording.EntityResourcesRes{
		EntityMrn: req.EntityMrn,
		Resources: list,
	}, nil
}

func (s *sbomProviderService) ListResources(ctx context.Context, req *recording.ListResourcesReq) (*recording.ListResourcesRes, error) {
	list := make([]*llx.ResourceRecording, len(s.recording.Resources))
	for i := range s.recording.Resources {
		cur := s.recording.Resources[i]
		list[i] = &llx.ResourceRecording{
			Resource: cur.Resource,
			Id:       cur.ID,
		}
	}
	return &recording.ListResourcesRes{
		EntityMrn: req.EntityMrn,
		Resources: list,
	}, nil
}

func newRecording(asset *inventory.Asset, s *sbom.Sbom) (*recording.Asset, error) {
	r := recording.NewAssetRecording(asset)

	// add assetRecording resource information
	r.Resources = append(r.Resources, recording.Resource{
		Resource: "asset",
		ID:       "",
		Fields: map[string]*llx.RawData{
			"name": {
				Type:  types.String,
				Value: s.Asset.Name,
			},
			"title": {
				Type:  types.String,
				Value: s.Asset.Platform.Title,
			},
			"platform": {
				Type:  types.String,
				Value: s.Asset.Platform.Name,
			},
			"version": {
				Type:  types.String,
				Value: s.Asset.Platform.Version,
			},
			"build": {
				Type:  types.String,
				Value: s.Asset.Platform.Build,
			},
			"arch": {
				Type:  types.String,
				Value: s.Asset.Platform.Arch,
			},
			"family": {
				Type:  types.Array(types.String),
				Value: convert.SliceAnyToInterface(s.Asset.Platform.Family),
			},
			"kind": {
				Type:  types.String,
				Value: "container-image", // TODO: adjust based on device type
			},
			"runtime": {
				Type:  types.String,
				Value: "container", // TODO: adjust based on device type
			},
		},
	})

	osPackageReferences := []any{}
	npmPackageReferences := []any{}
	pythonPackageReferences := []any{}

	for i := range s.Packages {
		pkg := s.Packages[i]

		switch pkg.Type {
		case "npm":
			pkgResource := newNpmPackage(pkg)
			r.Resources = append(r.Resources, pkgResource)
			npmPackageReferences = append(npmPackageReferences, &llx.MockResource{
				Name: "package",
				ID:   pkgResource.ID,
			})

		case "pypi":
			pkgResource := newPythonPackage(pkg)
			r.Resources = append(r.Resources, pkgResource)
			pythonPackageReferences = append(pythonPackageReferences, &llx.MockResource{
				Name: "package",
				ID:   pkgResource.ID,
			})

		case "":
			// A component with no package type names nothing to match, such
			// as the operating system a foreign document lists among its
			// components. It is described by the platform instead.

		default:
			// Every other package goes into packages, with its type as the
			// format: the OS packages (deb, rpm, apk, yocto), the Windows
			// applications and hotfixes a live scan lists there, and the
			// language packages that have no resource of their own here
			// (maven, golang, nuget, cargo, gem, ...). The platform does the
			// same with an SBOM uploaded to it.
			//
			// Language packages used to be dropped. The SBOM packs read
			// packages, python.packages and npm.packages, so a Trivy SBOM of a
			// Java image reached vulnerability analysis without a single one
			// of its jars.
			pkgResource, otherResources := newOsPackage(pkg)
			r.Resources = append(r.Resources, pkgResource)
			r.Resources = append(r.Resources, otherResources...)
			osPackageReferences = append(osPackageReferences, &llx.MockResource{
				Name: "package",
				ID:   pkgResource.ID,
			})
		}
	}

	r.Resources = append(r.Resources, recording.Resource{
		Resource: "packages",
		ID:       "",
		Fields: map[string]*llx.RawData{
			"list": {
				Type:  types.Array(types.Resource("package")),
				Value: osPackageReferences,
			},
		},
	})

	// npm packages
	r.Resources = append(r.Resources, recording.Resource{
		Resource: "npm.packages",
		ID:       "npm.packages",
		Fields: map[string]*llx.RawData{
			"list": {
				Type:  types.Array(types.Resource("npm.package")),
				Value: npmPackageReferences,
			},
		},
	})

	// python packages
	r.Resources = append(r.Resources, recording.Resource{
		Resource: "python",
		ID:       "python",
		Fields: map[string]*llx.RawData{
			"packages": {
				Type:  types.Array(types.Resource("python.package")),
				Value: pythonPackageReferences,
			},
		},
	})

	r.Resources = append(r.Resources, recording.Resource{
		Resource: "kernel",
		ID:       "",
		Fields: map[string]*llx.RawData{
			"installed": {
				Type:  types.Array(types.Dict),
				Error: errors.New("could not determine kernel version"),
			},
		},
	})

	r.RefreshCache()
	return r, nil
}

func newOsPackage(pkg *sbom.Package) (recording.Resource, []recording.Resource) {
	resources := []recording.Resource{}
	cpeReferences := []any{}

	for _, cpe := range pkg.Cpes {
		cpeResource := newCpeResource(cpe)
		resources = append(resources, cpeResource)
		cpeReferences = append(cpeReferences, &llx.MockResource{
			Name: "cpe",
			ID:   cpeResource.ID,
		})
	}

	// Some package types carry no purl (e.g. windows/hotfix). Fall back to
	// the package name so each recording resource keeps a unique, stable id
	// instead of all colliding on "".
	id := pkg.Purl
	if id == "" {
		id = pkg.Name
	}

	return recording.Resource{
		Resource: "package",
		ID:       id,
		Fields: map[string]*llx.RawData{
			"name": {
				Type:  types.String,
				Value: pkg.Name,
			},
			"version": {
				Type:  types.String,
				Value: pkg.Version,
			},
			"purl": {
				Type:  types.String,
				Value: pkg.Purl,
			},
			"arch": {
				Type:  types.String,
				Value: pkg.Architecture,
			},
			"format": {
				Type:  types.String,
				Value: pkg.Type,
			},
			"origin": {
				Type:  types.String,
				Value: pkg.Origin,
			},
			// The platform's SBOM pack asks for status, vendor and description
			// with name and version, and for license and installDate in a
			// projection of their own. A field the recording lacks comes back
			// as an error. In vendor and description the platform stores the
			// text "Error: ... doesn't exist"; in license or installDate it
			// fails the whole projection, and the platform then calls the scan
			// degraded: it adds packages but removes none, so a package a later
			// upload no longer lists keeps its CVEs open. Empty (null for the
			// date) when the document does not say.
			"status": {
				Type:  types.String,
				Value: pkg.Status,
			},
			"vendor": {
				Type:  types.String,
				Value: pkg.Vendor,
			},
			"description": {
				Type:  types.String,
				Value: pkg.Description,
			},
			"license": {
				Type:  types.String,
				Value: pkg.License, //nolint:staticcheck // SA1019: every importer fills the scalar with the one license to show, declared else concluded
			},
			"installDate": recordedInstallDate(pkg.InstallDate),
			"cpes": {
				Type:  types.Array(types.Resource("cpe")),
				Value: cpeReferences,
			},
			"files": {
				Type:  types.Array(types.Resource("pkgFileInfo")),
				Value: []any{},
			},
		},
	}, resources
}

// recordedInstallDate is a package's install_date as package.installDate holds
// it: null when the document gives none, or none in RFC 3339.
func recordedInstallDate(date string) *llx.RawData {
	t, err := time.Parse(time.RFC3339, date)
	if err != nil {
		return &llx.RawData{Type: types.Time}
	}
	return llx.TimeData(t)
}

func newNpmPackage(pkg *sbom.Package) recording.Resource {
	// Whether the package is a direct dependency is recorded as the SBOM
	// stated it. Unset there is null here, typed so a query reads null instead
	// of an error.
	direct := &llx.RawData{Type: types.Bool}
	if pkg.Direct != nil {
		direct.Value = pkg.GetDirect()
	}
	return recording.Resource{
		Resource: "npm.package",
		ID:       pkg.Purl,
		Fields: map[string]*llx.RawData{
			"id": {
				Type:  types.String,
				Value: pkg.Purl,
			},
			"name": {
				Type:  types.String,
				Value: pkg.Name,
			},
			"version": {
				Type:  types.String,
				Value: pkg.Version,
			},
			"purl": {
				Type:  types.String,
				Value: pkg.Purl,
			},
			"cpes": {
				Type: types.Array(types.Resource("cpe")),
				// TODO: add support for CPEs
				Value: []any{},
			},
			"files": {
				Type:  types.Array(types.Resource("pkgFileInfo")),
				Value: []any{},
			},
			// The platform's SBOM pack reads description, author and license
			// from package.json. Missing here, each comes back as an error that
			// fails the whole projection, and the platform calls the scan
			// degraded (see newOsPackage). The platform maps author to the
			// package's vendor, so vendor is what it reads back as.
			"description": {
				Type:  types.String,
				Value: pkg.Description,
			},
			"author": {
				Type:  types.String,
				Value: pkg.Vendor,
			},
			"license": {
				Type:  types.String,
				Value: pkg.License, //nolint:staticcheck // SA1019: every importer fills the scalar with the one license to show, declared else concluded
			},
			"scope": {
				Type:  types.String,
				Value: pkg.Scope,
			},
			"direct": direct,
		},
	}
}

func newPythonPackage(pkg *sbom.Package) recording.Resource {
	return recording.Resource{
		Resource: "python.package",
		// TODO: we should use the purl as the ID in the resource as well
		ID: pkg.Purl,
		Fields: map[string]*llx.RawData{
			"id": {
				Type:  types.String,
				Value: pkg.Purl,
			},
			"file": {
				Type:  types.Resource("file"),
				Value: nil,
			},
			"name": {
				Type:  types.String,
				Value: pkg.Name,
			},
			"version": {
				Type:  types.String,
				Value: pkg.Version,
			},
			"license": {
				Type:  types.String,
				Value: "",
			},
			"author": {
				Type:  types.String,
				Value: "",
			},
			"authorEmail": {
				Type:  types.String,
				Value: "",
			},
			"summary": {
				Type:  types.String,
				Value: "",
			},
			"purl": {
				Type:  types.String,
				Value: pkg.Purl,
			},
			"cpes": {
				Type: types.Array(types.Resource("cpe")),
				// TODO: add support for CPEs
				Value: []any{},
			},
			"files": {
				Type:  types.Array(types.Resource("pkgFileInfo")),
				Value: []any{},
			},
			"dependencies": {
				Type:  types.Array(types.Resource("python.package")),
				Value: []any{},
			},
			// The platform's SBOM pack reads which operating system package
			// owns a Python package. A document does not say, which is the
			// schema's null ("cannot be told"); missing, the fields come back as
			// errors instead.
			"osOwned": {
				Type: types.Bool,
			},
			"osPackage": {
				Type: types.Resource("package"),
			},
		},
	}
}

func newCpeResource(cpe string) recording.Resource {
	return recording.Resource{
		Resource: "cpe",
		ID:       cpe,
		Fields: map[string]*llx.RawData{
			"uri": {
				Type:  types.String,
				Value: cpe,
			},
		},
	}
}
