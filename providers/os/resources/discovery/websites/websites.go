// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

// Package websites holds the discovery target for the domains of the websites
// a host serves. It lives in its own leaf package so the provider config and
// the provider's discovery gate share one constant without importing the
// resources package, which holds the resolver.
package websites

// DiscoveryWebsites is the discovery target for the domain names of the
// websites a host's web servers are configured to serve. Each becomes a domain
// asset of the network provider. It is opt-in: off under `auto`, on only when
// requested or under `all`, because scanning the domains connects to them
// from wherever the scan runs.
const DiscoveryWebsites = "websites"
