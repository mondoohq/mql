// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package config

import (
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/detector"
	"go.mondoo.com/mql/providers/os/resources/discovery/docker_engine"
	"go.mondoo.com/mql/providers/os/resources/discovery/mcp_servers"
	"go.mondoo.com/mql/providers/os/resources/discovery/websites"
)

var Config = plugin.Provider{
	Name:    "os",
	ID:      "go.mondoo.com/mql/providers/os",
	Version: "14.80.0",
	Requires: []plugin.ProviderDep{
		{ID: "go.mondoo.com/mql/providers/core", Name: "core", MinVersion: "13.0.0"},
		{ID: "go.mondoo.com/mql/providers/network", Name: "network", MinVersion: "13.4.0"},
	},
	// Every connection this provider serves - a host over SSH, a container
	// image, a mounted filesystem - exposes an OS, so `_` answers with the
	// operating system of whatever the query runs against (ADR 031).
	//
	// The root is `os.any`, the union of the OS roots, because the platform is
	// only known after connecting while this declaration is read at compile
	// time. The universal surface arrives through the embedded `os.base` and
	// the family-specific surface through aliases on the union, so a query
	// compiles against any platform and the compiler narrows the requirement to
	// the roots it actually touched.
	Root: "os.any",
	// A local or SSH root with --discover container or all hands its children
	// to one container engine and one disk: each running container is read
	// through the engine's exec API, and each image is saved into temporary
	// files on the scanning machine. Kept below the cloud providers so that
	// load stays modest. Hosts from an inventory are independent targets.
	DefaultParallelism: 4,
	ConnectionTypes: []string{
		shared.Type_Local.String(),
		shared.Type_SSH.String(),
		shared.Type_Tar.String(),
		shared.Type_DockerSnapshot.String(),
		shared.Type_Vagrant.String(),
		shared.Type_DockerContainer.String(),
		shared.Type_DockerImage.String(),
		shared.Type_DockerFile.String(),
		shared.Type_DockerRegistry.String(),
		shared.Type_ContainerRegistry.String(),
		shared.Type_RegistryImage.String(),
		shared.Type_FileSystem.String(),
		shared.Type_Winrm.String(),
		shared.Type_Device.String(),
	},
	Connectors: []plugin.Connector{
		{
			Name:  "local",
			Use:   "local",
			Short: "your local system",
			Long: `Use the local provider to query your local system. This is the default provider. There's no need to specify local in a command.  

Examples:
  cnspec shell
  cnspec scan
  cnspec scan -o json > FILENAME.json
`,
			MinArgs: 0,
			MaxArgs: 0,
			Discovery: []string{
				docker_engine.DiscoveryContainerRunning,
				docker_engine.DiscoveryContainerImages,
				// advertising the target in --discover help does NOT enable it
				// (opt-in only).
				mcp_servers.DiscoveryMCPServers,
				websites.DiscoveryWebsites,
			},
			Flags: []plugin.Flag{
				{
					Long:        "sudo",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Elevate privileges with sudo",
					ConfigEntry: "sudo.active",
				},
				{
					Long:    "id-detector",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "User override for platform ID detection mechanism, as one detector or a comma-separated list; default stands for the detectors used when none are given",
					Option:  plugin.FlagOption_Hidden,
				},
			},
		},
		{
			Name:  "ssh",
			Use:   "ssh user@host",
			Short: "a remote system via SSH",
			Long: `Use the ssh provider to query remote systems using SSH.  

Examples:
  cnspec scan ssh USER@IP-ADDRESS --ask-pass
  cnspec shell ssh USER@IP-ADDRESS --ask-pass
`,
			MinArgs: 1,
			MaxArgs: 1,
			Discovery: []string{
				websites.DiscoveryWebsites,
			},
			Flags: []plugin.Flag{
				{
					Long:    "sudo",
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Elevate privileges with sudo",
				},
				{
					Long:    "insecure",
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Disable SSH hostkey verification",
				},
				{
					Long:        "ask-pass",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Prompt for connection password",
					ConfigEntry: "-",
				},
				{
					Long:        "password",
					Short:       "p",
					Type:        plugin.FlagType_String,
					Default:     "",
					Desc:        "Set the connection password for SSH",
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:    "identity-file",
					Short:   "i",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Select a file from which to read the identity (private key) for public key authentication",
				},
				{
					Long:    "id-detector",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "User override for platform ID detection mechanism, as one detector or a comma-separated list; default stands for the detectors used when none are given",
					Option:  plugin.FlagOption_Hidden,
				},
			},
		},
		{
			Name:  "winrm",
			Use:   "winrm user@host",
			Short: "a remote system via WinRM",
			Long: `Use the winrm provider to query remote systems using WinRM.  

Examples:
  cnspec scan winrm USER@HOST --ask-pass
  cnspec shell winrm USER@HOST --ask-pass

Domain accounts use the down-level logon name or the user principal name:
  cnspec scan winrm 'DOMAIN\USER@HOST' --ask-pass
  cnspec scan winrm USER@DOMAIN.EXAMPLE@HOST --ask-pass
`,
			MinArgs: 1,
			MaxArgs: 1,
			Discovery: []string{
				websites.DiscoveryWebsites,
			},
			Flags: []plugin.Flag{
				{
					Long:    "insecure",
					Default: "false",
					Desc:    "Disable TLS/SSL checks",
					Type:    plugin.FlagType_Bool,
				},
				{
					Long:    "ask-pass",
					Default: "false",
					Desc:    "Prompt for connection password",
					Type:    plugin.FlagType_Bool,
				},
				{
					Long:        "password",
					Short:       "p",
					Default:     "false",
					Desc:        "Set the connection password for SSH",
					Type:        plugin.FlagType_String,
					Option:      plugin.FlagOption_Password,
					ConfigEntry: "-",
				},
				{
					Long:    "id-detector",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "User override for platform ID detection mechanism, as one detector or a comma-separated list; default stands for the detectors used when none are given",
					Option:  plugin.FlagOption_Hidden,
				},
			},
		},
		{
			Name:  "vagrant",
			Use:   "vagrant host",
			Short: "a Vagrant host",
			Long: `Use the vagrant provider to query Vagrant virtual machines.  

Examples:
  cnspec scan vagrant HOST
  cnspec shell vagrant HOST
`,
			MinArgs: 1,
			MaxArgs: 1,
			Flags: []plugin.Flag{
				{
					Long:    "sudo",
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Elevate privileges with sudo",
				},
				{
					Long:    "id-detector",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "User override for platform ID detection mechanism, as one detector or a comma-separated list; default stands for the detectors used when none are given",
					Option:  plugin.FlagOption_Hidden,
				},
			},
		},
		{
			Name:  "container",
			Use:   "container",
			Short: "a running container or container image",
			Long: `Use the container provider to query running containers, container images, or the images in a container registry.

Examples:
  cnspec scan container ubuntu:latest
  cnspec shell container ubuntu:latest
  cnspec scan container image ubuntu:22.04
  cnspec scan container registry REGISTRY[/REPOSITORY]

Scan a container registry:
  Give a registry host to scan every image in every repository, or a
  repository to scan every tag of that one image. Listing a whole registry
  needs the registry's catalog API, which Docker Hub and others don't offer:
  give a repository there. Credentials come from your Docker config
  (docker login and credential helpers) unless noted.

  Docker Hub:
    cnspec scan container registry index.docker.io/NAMESPACE/REPOSITORY

  Amazon Elastic Container Registry (ECR) (log in with aws ecr get-login-password,
  or configure docker-credential-ecr-login):
    cnspec scan container registry 123456789012.dkr.ecr.us-east-1.amazonaws.com/REPOSITORY

  Azure Container Registry (ACR) (log in with az acr login):
    cnspec scan container registry NAME.azurecr.io
    cnspec scan container registry NAME.azurecr.io/REPOSITORY

  Google Artifact Registry (log in with gcloud auth configure-docker):
    cnspec scan container registry us-docker.pkg.dev/PROJECT/REPOSITORY/IMAGE

  Google Container Registry (log in with gcloud auth configure-docker):
    cnspec scan container registry gcr.io/PROJECT/IMAGE

  GitHub Container Registry:
    cnspec scan container registry ghcr.io/OWNER/IMAGE

  Harbor and other OCI registries:
    cnspec scan container registry harbor.example.com
    cnspec scan container registry harbor.example.com/PROJECT/REPOSITORY
`,
			MinArgs: 1,
			MaxArgs: 2,
			Discovery: []string{
				docker_engine.DiscoveryContainerRunning,
				docker_engine.DiscoveryContainerImages,
				websites.DiscoveryWebsites,
			},
			Flags: []plugin.Flag{
				{
					Long:        "sudo",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Elevate privileges with sudo",
					ConfigEntry: "sudo.active",
				},
				{
					Long:    "id-detector",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "User override for platform ID detection mechanism, as one detector or a comma-separated list; default stands for the detectors used when none are given",
					Option:  plugin.FlagOption_Hidden,
				},
				{
					Long:    "disable-cache",
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Disable the in-memory cache for images. WARNING: This significantly slows scans.",
				},
				{
					Long:    "container-proxy",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HTTP proxy to use for container pulls",
				},
				{
					Long:    "platform",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Platform of a multi-platform image to scan, as os/arch[/variant] (e.g. linux/arm64), or 'all' to scan every platform. Without it, linux/amd64 is scanned",
				},
			},
		},
		{
			Name:  "docker",
			Use:   "docker",
			Short: "a running Docker container, Docker image, or Dockerfile",
			Long: `Use the docker provider to query running Docker containers or container images in public or private container registries using their registry name. Or scan a Dockerfile by specifying its path. 

Examples:
  cnspec scan docker <DOCKER-CONTAINER-ID>
  cnspec scan docker file <FILEPATH>
  cnspec scan docker ubuntu:latest
  cnspec scan docker elastic/elasticsearch:7.2.0
  cnspec scan docker gcr.io/google-containers/ubuntu:22.04
  cnspec scan docker registry.access.redhat.com/ubi8/ubi
`,
			MinArgs: 1,
			MaxArgs: 2,
			Discovery: []string{
				docker_engine.DiscoveryContainerRunning,
				docker_engine.DiscoveryContainerImages,
				websites.DiscoveryWebsites,
			},
			Flags: []plugin.Flag{
				{
					Long:        "sudo",
					Type:        plugin.FlagType_Bool,
					Default:     "false",
					Desc:        "Elevate privileges with sudo.",
					ConfigEntry: "sudo.active",
				},
				{
					Long:    "id-detector",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "User override for platform ID detection mechanism, as one detector or a comma-separated list; default stands for the detectors used when none are given",
					Option:  plugin.FlagOption_Hidden,
				},
				{
					Long:    "disable-cache",
					Type:    plugin.FlagType_Bool,
					Default: "false",
					Desc:    "Disable the in-memory cache for images. WARNING: This significantly slows scans.",
				},
				{
					Long:    "container-proxy",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "HTTP proxy to use for container pulls",
				},
				{
					Long:    "platform",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Platform of a multi-platform image to scan, as os/arch[/variant] (e.g. linux/arm64), or 'all' to scan every platform. Without it, linux/amd64 is scanned",
				},
			},
		},
		{
			Name:    "filesystem",
			Aliases: []string{"fs"},
			Use:     "filesystem PATH [flags]",
			Short:   "a mounted file system target",
			Long: `Use the filesystem provider to query mounted file systems. 

Examples:
  cnspec scan filesystem <MOUNT-PATH-TO-FILE-SYSTEM>
  cnspec shell fs <MOUNT-PATH-TO-FILE-SYSTEM>
`,
			MinArgs: 0,
			MaxArgs: 1,
			Flags: []plugin.Flag{
				{
					Long:    "path",
					Type:    plugin.FlagType_String,
					Default: "",
					Desc:    "Path to a local file or directory for the connection to use",
					Option:  plugin.FlagOption_Deprecated,
				},
			},
		},
		{
			Name:  "device",
			Use:   "device",
			Short: "a block device target",
			Long: `Use the device provider to query block devices. 

Examples:
  cnspec scan device --lun <LOGICAL-UNIT-NUMBER>
  cnspec shell device --device-name <NAME-OF-LINUX-DEVICE>
`,
			MinArgs: 0,
			MaxArgs: 0,
			Flags: []plugin.Flag{
				{
					Long:   "lun",
					Type:   plugin.FlagType_String,
					Desc:   "The logical unit number of the block device. Do not use with --device-name or --serial-number",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "device-name",
					Type:   plugin.FlagType_String,
					Desc:   "The target device, e.g., /dev/sda. Supported only for Linux scanning. Do not use together with --lun or --serial-number",
					Option: plugin.FlagOption_Hidden | plugin.FlagOption_Deprecated,
				},
				{
					Long:   "device-names",
					Type:   plugin.FlagType_List,
					Desc:   "The target devices, e.g., /dev/sda. Supported only for Linux scanning. Do not use together with --lun or --serial-number",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "serial-number",
					Type:   plugin.FlagType_String,
					Desc:   "The serial number of the block device. Supported only for Windows scanning. Do not use together with --device-name or --lun",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "mount-all-partitions",
					Type:   plugin.FlagType_Bool,
					Desc:   "Mount all partitions of the block device",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "skip-attempt-expand-partitions",
					Type:   plugin.FlagType_Bool,
					Desc:   "Skip attempt on trying to discover the fstab file on the device",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "include-mounted",
					Type:   plugin.FlagType_Bool,
					Desc:   "Include mounted block devices in the scan",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "keep-mounted",
					Type:   plugin.FlagType_Bool,
					Desc:   "Keep mounted block devices mounted after the scan",
					Option: plugin.FlagOption_Hidden,
				},
				{
					Long:   "platform-ids",
					Type:   plugin.FlagType_List,
					Desc:   "List of platform IDs to inject to the asset",
					Option: plugin.FlagOption_Hidden,
				},
			},
		},
	},
	// *.dockerfile is the lowercase arm the forge classifiers already match;
	// PerFile because a Dockerfile connection reads exactly one file, and
	// handed a directory it would build an asset describing nothing.
	Targets: []plugin.TargetOptIn{
		{
			Target: "iac", Discovery: "dockerfile", ConnType: shared.Type_DockerFile.String(),
			Auto: true, PerFile: true,
			Match: []plugin.Matcher{
				{Glob: "Dockerfile"},
				{Glob: "Dockerfile.*"},
				{Glob: "*.Dockerfile"},
				{Glob: "*.dockerfile"},
			},
		},
	},
	AssetUrlTrees: []*inventory.AssetUrlBranch{
		{
			PathSegments: []string{"technology=os"},
			Key:          "family",
			Title:        "OS Family",
			Values: map[string]*inventory.AssetUrlBranch{
				// linux, windows, darwin, unix, ...
				"*": {
					Key:   "platform",
					Title: "Platform",
					Values: map[string]*inventory.AssetUrlBranch{
						// redhat, arch, ...
						"*": {
							Key:   "version",
							Title: "Version",
							Values: map[string]*inventory.AssetUrlBranch{
								// any valid version for the OS
								"*": nil,
							},
						},
					},
				},
			},
		},
		{
			PathSegments: []string{"technology=container"},
			Key:          "kind",
			Title:        "Container Kind",
			Values: map[string]*inventory.AssetUrlBranch{
				// container-image, container, ...
				"*": {
					References: []string{"technology=os"},
				},
			},
		},
		{
			PathSegments: []string{"technology=iac", "category=dockerfile"},
		},
	},
	// The operating systems, and the one platform of this provider that is
	// not an operating system: a Dockerfile.
	Platforms: append(detector.CatalogPlatforms(), shared.DockerfilePlatform),
}
