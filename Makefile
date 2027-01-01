NAMESPACE=mondoo

ifndef LATEST_VERSION_TAG
# echo "read LATEST_VERSION_TAG from git"
LATEST_VERSION_TAG=$(shell git describe --abbrev=0 --tags)
endif

ifndef MANIFEST_VERSION
# echo "read MANIFEST_VERSION from git"
MANIFEST_VERSION=$(shell git describe --abbrev=0 --tags)
endif

ifndef VERSION
# echo "read VERSION from git"
VERSION=${LATEST_VERSION_TAG}+$(shell git rev-list --count HEAD)
endif

ifndef TARGETOS
	TARGETOS = $(shell go env GOOS)
endif

ifndef TARGETARCH
	TARGETARCH = $(shell go env GOARCH)
endif

BIN_SUFFIX = ""
ifeq ($(TARGETOS),windows)
	BIN_SUFFIX=".exe"
endif

LDFLAGS=-ldflags "-s -w -X go.mondoo.com/mql.Version=${VERSION}" # -linkmode external -extldflags=-static
LDFLAGSDIST=-tags production -ldflags "-s -w -X go.mondoo.com/mql.Version=${LATEST_VERSION_TAG} -s -w"

.PHONY: info/ldflags
info/ldflags:
	$(info go run ${LDFLAGS} apps/mql/mql.go)
	@:

#   🧹 CLEAN   #

clean/proto:
	find . -not -path './.*' \( -name '*.ranger.go' -or -name '*.pb.go' -or -name '*.actions.go' -or -name '*-packr.go' -or -name '*.swagger.json' \) -delete

.PHONY: version
version:
	$(info $(VERSION))
	@:

#   🔨 TOOLS       #

prep: prep/tools

GOTESTSUM_VERSION := v1.13.0
MOCKGEN_VERSION := v0.6.0
PROTOLINT_VERSION := v0.59.1
GOLANGCI_LINT_VERSION := v2.14.0
COPYWRITE_VERSION := v0.25.2

.PHONY: prep/tools prep/tools/windows prep/tools/protolint prep/tools/mockgen prep/tools/gotestsum prep/tools/golangci-lint prep/tools/copywrite
prep/tools/windows: prep/tools/gotestsum

prep/tools/protolint:
	# protobuf linting
	go install github.com/yoheimuta/protolint/cmd/protolint@$(PROTOLINT_VERSION)

prep/tools: prep/tools/protolint prep/tools/mockgen prep/tools/gotestsum prep/tools/golangci-lint prep/tools/copywrite

prep/tools/mockgen:
	go install go.uber.org/mock/mockgen@$(MOCKGEN_VERSION)

prep/tools/gotestsum:
	go install gotest.tools/gotestsum@$(GOTESTSUM_VERSION)

prep/tools/golangci-lint:
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)

prep/tools/copywrite:
	go install github.com/hashicorp/copywrite@$(COPYWRITE_VERSION)

#   🌙 MQL/MOTOR   #

mql/generate: clean/proto llx/generate shared/generate sbom/generate reporter/generate providers

mql/generate/core: clean/proto llx/generate shared/generate providers/proto providers/build/mock providers/build/core providers/build/iac sbom/generate reporter/generate

# ADR 042 step 4: fail the build when a provider's declared peer dependencies
# disagree with what its code actually references -- an undeclared cross-provider
# call, or a declared floor below what the references need. Every provider passes
# today, so this is on by default; set LR_DEP_FLAGS= to disable it locally while
# mid-change.
LR_DEP_FLAGS ?= --fail-on-dep-drift

define buildProvider
	$(eval $@_HOME = $(1))
	$(eval $@_NAME = $(shell basename ${$@_HOME}))
	$(eval $@_DIST = "${$@_HOME}"/dist)
	$(eval $@_DIST_BIN = "./dist/${$@_NAME}")
	$(eval $@_BIN = "${$@_DIST}"/"${$@_NAME}")
	echo "--> [${$@_NAME}] process resources"
	./lr go ${$@_HOME}/resources/${$@_NAME}.lr --dist ${$@_DIST} $(LR_DEP_FLAGS)
	./lr versions ${$@_HOME}/resources/${$@_NAME}.lr
	echo "--> [${$@_NAME}] generate CLI json"
	cd ${$@_HOME} && go run ./gen/main.go .
	@if echo "aws gcp azure" | grep -qw "${$@_NAME}"; then \
		echo "--> [${$@_NAME}] extract permissions"; \
		go run providers-sdk/v1/util/permissions/permissions.go ${$@_HOME}; \
	fi
	@if [ "$(SKIP_COMPILE)" = "yes" ]; then \
		echo "--> [${$@_NAME}] skipping compile"; \
	else \
		echo "--> [${$@_NAME}] creating ${$@_BIN}"; \
		cd ${$@_HOME} && GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -o ${$@_DIST_BIN}${BIN_SUFFIX} ./main.go; \
	fi
endef

define buildProviderDist
	$(eval $@_HOME = $(1))
	$(eval $@_NAME = $(shell basename ${$@_HOME}))
	$(eval $@_DIST = "${$@_HOME}"/dist)
	$(eval $@_DIST_BIN = "./dist/${$@_NAME}")
	$(eval $@_BIN = "${$@_DIST}"/"${$@_NAME}")
	echo "--> [${$@_NAME}] process resources"
	./lr go ${$@_HOME}/resources/${$@_NAME}.lr --dist ${$@_DIST} $(LR_DEP_FLAGS)
	./lr versions ${$@_HOME}/resources/${$@_NAME}.lr
	echo "--> [${$@_NAME}] generate CLI json"
	cd ${$@_HOME} && go run ./gen/main.go .
	@if echo "aws gcp azure" | grep -qw "${$@_NAME}"; then \
		echo "--> [${$@_NAME}] extract permissions"; \
		go run providers-sdk/v1/util/permissions/permissions.go ${$@_HOME}; \
	fi
	echo "--> [${$@_NAME}] creating ${$@_BIN}"
	cd ${$@_HOME} && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build ${LDFLAGSDIST} -o ${$@_DIST_BIN}${BIN_SUFFIX} ./main.go
endef

define installProvider
	$(eval $@_HOME = $(1))
	$(eval $@_NAME = $(shell basename ${$@_HOME}))
	$(eval $@_DIST = "${$@_HOME}"/dist)
	$(eval $@_BIN = "${$@_DIST}"/"${$@_NAME}")
	$(eval $@_DST = "$(HOME)/.config/mondoo/providers/${$@_NAME}")
	echo "--> install ${$@_NAME}"
	install -d "${$@_DST}"
	install -m 755 ./${$@_DIST}/${$@_NAME} ${$@_DST}/
	install -m 644 ./${$@_DIST}/${$@_NAME}.json ${$@_DST}/
	install -m 644 ./${$@_DIST}/${$@_NAME}.resources.json ${$@_DST}/
endef

define bundleProvider
	$(eval $@_HOME = $(1))
	$(eval $@_NAME = $(shell basename ${$@_HOME}))
	$(eval $@_DIST = "${$@_HOME}"/dist)
	$(eval $@_DST = "${$@_DIST}/${$@_NAME}.tar.xz")
	echo "--> bundle ${$@_NAME} to ${$@_DST} (this may take a while)"
	COPYFILE_DISABLE=1 tar -cf ${$@_DST} --no-same-owner \
		--use-compress-program='xz -9v' \
		-C ${$@_DIST} \
		${$@_NAME}${BIN_SUFFIX} ${$@_NAME}.json ${$@_NAME}.resources.json
	ls -lha ${$@_DST}
endef

define testProvider
	$(eval $@_HOME = $(1))
	$(eval $@_NAME = $(shell basename ${$@_HOME}))
	$(eval $@_PKGS = $(shell go list ./${$@_HOME}/...))
	echo "--> test ${$@_NAME} in ${$@_HOME}"
	# -vet=off: `go vet` re-typechecks the large generated *.lr.go on every
	# compile (and is far worse combined with -cover). govet still runs in
	# `make test/lint`, so static-analysis coverage is unchanged.
	gotestsum --junitfile ./report_${$@_NAME}.xml --format pkgname -- -vet=off -cover ${$@_PKGS}
endef

define testGoModProvider
	$(eval $@_HOME = $(1))
	$(eval $@_NAME = $(shell basename ${$@_HOME}))
	$(eval $@_PKGS = $(shell bash -c "cd ${$@_HOME} && go list ./..."))
	echo "--> test ${$@_NAME} in ${$@_HOME}"
	# -vet=off: see testProvider above. govet still runs in `make test/lint`.
	cd ${$@_HOME} && gotestsum --junitfile ../../report_${$@_NAME}.xml --format pkgname -- -vet=off -cover ${$@_PKGS}
endef

.PHONY: providers
providers: providers/proto providers/config providers/build

.PHONY: providers/proto
providers/proto:
	go generate .
	go generate ./providers-sdk/v1/vault
	go generate ./providers-sdk/v1/resources
	go generate ./providers-sdk/v1/inventory
	go generate ./providers-sdk/v1/plugin
	go generate ./providers-sdk/v1/recording

# Provider CLI flags are a public interface: see "CLI flags" in AGENTS.md.
.PHONY: test/cli-flags
test/cli-flags:
	cd scripts/cliflags && go test . && go run . -root ../.. -base origin/main

.PHONY: cli-flags/update
cli-flags/update:
	cd scripts/cliflags && go run . -root ../.. -update

.PHONY: providers/config
providers/config:
	go run ./providers-sdk/v1/util/configure -f providers.yaml -o providers/builtin_dev.go

.PHONY: providers/defaults
providers/defaults:
	go run ./providers-sdk/v1/util/defaults/defaults.go -o providers/defaults.go

.PHONY: providers/lr
providers/lr:
	go build -o lr ./providers-sdk/v1/mqlr/main.go

providers/lr/install: providers/lr
	cp ./lr ${GOPATH}/bin

.PHONY: providers/mqlr
providers/mqlr:
	go build -o mqlr ./providers-sdk/v1/mqlr/main.go

providers/mqlr/install: providers/mqlr
	cp ./mqlr ${GOPATH}/bin

# Provider list — add new providers here.
# core is excluded: it has no install target and is always built as a dependency of providers/build.
PROVIDERS := \
	activedirectory \
	aiven \
	akeyless \
	alicloud \
	ansible \
	arista \
	artifactory \
	atlassian \
	auth0 \
	aws \
	azure \
	azuredevops \
	bicep \
	bitbucket \
	bitwarden \
	buildkite \
	cassandra \
	claude \
	clickhousecloud \
	clickhousedb \
	cloudflare \
	cloudformation \
	cloudfoundry \
	cockroachdb \
	codesphere \
	consul \
	databricks \
	datadog \
	depsdev \
	digitalocean \
	dockercloud \
	doppler \
	dropbox \
	duo \
	ejbca \
	elasticsearch \
	env0 \
	exoscale \
	fastly \
	flyio \
	gcp \
	github \
	gitlab \
	godaddy \
	grafana \
	google-workspace \
	hcp \
	helm \
	heroku \
	hetzner \
	huggingface \
	ibm \
	inwx \
	ipinfo \
	ipmi \
	iru \
	jamf \
	jenkins \
	jumpcloud \
	k8s \
	keycloak \
	kustomize \
	ldap \
	launchdarkly \
	linode \
	mikrotik \
	mistral \
	mondoo \
	mongo \
	mongodbatlas \
	ms365 \
	mssql \
	mysqldb \
	n8n \
	namecheap \
	neon \
	netlify \
	network \
	newrelic \
	nextdns \
	nmap \
	nomad \
	notion \
	nutanix \
	oci \
	okta \
	ollama \
	onepassword \
	opcua \
	openai \
	opensearch \
	openstack \
	os \
	ovhcloud \
	pagerduty \
	planetscale \
	portainer \
	postgresdb \
	proxmox \
	redfish \
	redisdb \
	scaleway \
	sentry \
	shodan \
	slack \
	snowflake \
	stackit \
	supabase \
	tailscale \
	talos \
	tencentcloud \
	terraform \
	tfe \
	together \
	twilio \
	vault \
	vcd \
	vercel \
	vllm \
	vsphere \
	weaviate \
	wordpress \
	workos \
	yugabyte \
	zendesk \
	zoom

.PHONY: providers/build
providers/build: \
	providers/build/mock \
	providers/build/core \
	providers/build/iac \
	$(addprefix providers/build/,$(PROVIDERS))

.PHONY: providers/install
providers/install: $(addprefix providers/install/,$(PROVIDERS))

providers/build/mock: providers/lr
	./lr go providers-sdk/v1/testutils/mockprovider/resources/mockprovider.lr

# iac is builtin, so it has no main.go to compile and the generic
# providers/build/% rule would fail on it. --version is explicit because the
# version detector regex-matches a quoted Version: in config.go and iac tracks
# the binary's version through mql.GetVersion(), which it cannot read -- without
# it every entry would silently be stamped with the 9.0.0 fallback.
providers/build/iac: providers/lr
	./lr go providers/iac/resources/iac.lr $(LR_DEP_FLAGS)
	./lr versions providers/iac/resources/iac.lr --version 14.0.0
	cd providers/iac && go run ./gen/main.go .

providers/build/%: providers/lr
	@$(call buildProvider, providers/$*)

providers/install/%:
	@$(call installProvider, providers/$*)

providers/dist: $(addprefix providers/dist/,$(PROVIDERS))
providers/dist/%:
	@$(call buildProviderDist, providers/$*)

providers/bundle: $(addprefix providers/bundle/,$(PROVIDERS))
providers/bundle/%:
	@$(call bundleProvider, providers/$*)

providers/permissions:
	@go run providers-sdk/v1/util/permissions/permissions.go providers/aws
	@go run providers-sdk/v1/util/permissions/permissions.go providers/gcp
	@go run providers-sdk/v1/util/permissions/permissions.go providers/azure

# Check that the generated permission manifests can be used to build a role or
# policy, in two halves. check/catalog asks each cloud's own permission list
# about every entry: AWS's Service Reference (public), Google's
# queryTestablePermissions (gcloud login, GCP_PROJECT, GCP_ORGANIZATION) and
# Azure's provider operation registry (az login). check/live then has each
# cloud accept the whole manifest itself: IAM Access Analyzer over the AWS
# policies (aws login), a custom role created and deleted on GCP (iam.roles.create
# on GCP_PROJECT; the org-level list is checked by check/catalog only) and on
# Azure (roleDefinitions/write at AZURE_CHECK_SCOPE, e.g. /subscriptions/<id>).
providers/permissions/check: providers/permissions/check/catalog providers/permissions/check/live

providers/permissions/check/catalog:
	@go run ./providers-sdk/v1/util/permissions/validate

providers/permissions/check/live:
	@scripts/test-iam-permissions.sh aws-check
	@scripts/test-iam-permissions.sh gcp-check
	@test -n "$(AZURE_CHECK_SCOPE)" || { echo "set AZURE_CHECK_SCOPE (e.g. /subscriptions/<id>)"; exit 1; }
	@scripts/test-iam-permissions.sh azure-check "$(AZURE_CHECK_SCOPE)"

# Providers that `providers/test` covers. One target per provider, so
# `make -k providers/test` reports every failing provider instead of stopping
# at the first.
TEST_PROVIDERS := \
	core \
	network \
	os \
	activedirectory \
	ansible \
	arista \
	artifactory \
	atlassian \
	aws \
	azure \
	azuredevops \
	bicep \
	bitbucket \
	cloudflare \
	cloudformation \
	depsdev \
	gcp \
	github \
	grafana \
	gitlab \
	google-workspace \
	helm \
	ipinfo \
	ipmi \
	k8s \
	kustomize \
	mondoo \
	ms365 \
	nmap \
	oci \
	okta \
	opcua \
	shodan \
	slack \
	snowflake \
	tailscale \
	terraform \
	together \
	vcd \
	vllm \
	vsphere \
	wordpress

providers/test: $(addprefix providers/test-run/,$(TEST_PROVIDERS))

# Keep CI's provider inventory tied to the build/test targets, including the
# builtin providers. The planner uses these two lists instead of duplicating
# them in a workflow.
.PHONY: providers/ci-list
providers/ci-list:
	@printf 'build %s\n' core iac $(PROVIDERS)
	@printf 'test %s\n' $(TEST_PROVIDERS)

# Unit tests compile every package (including main) themselves. They need the
# generated schemas, but do not launch the standalone provider executable.
# Inherit SKIP_COMPILE through providers/test/% to its generation prerequisite.
# Integration tests retain providers/build/% and build the executable they use.
providers/test-unit/%: SKIP_COMPILE = yes
providers/test-unit/%: providers/test/%
	@:

# Providers outside TEST_PROVIDERS still receive the full compile/link check.
# Generate their schemas first, then discard the binary rather than packaging
# it in dist. The builtin iac provider has no main package.
providers/compile-check/%: SKIP_COMPILE = yes
providers/compile-check/%: providers/build/%
	@if [ -f "providers/$*/main.go" ]; then \
		cd providers/$* && go build -o /dev/null .; \
	else \
		cd providers/$* && go build -o /dev/null ./...; \
	fi

# Test one provider without building it first; `providers/test/%` builds it.
providers/test-run/%:
	@$(if $(wildcard providers/$*/go.mod),$(call testGoModProvider, providers/$*),$(call testProvider, providers/$*))

# Test a single provider by name, e.g. `make providers/test/aws`. The provider
# is (re)built first so its generated resources.json exists (some tests read it),
# then tested. Auto-detects whether the provider ships its own go.mod, mirroring
# the testProvider / testGoModProvider split of `providers/test-run/%`.
providers/test/%: providers/build/%
	@if [ -f "providers/$*/go.mod" ]; then \
		echo "--> test $* (module) in providers/$*"; \
		cd providers/$* && gotestsum --junitfile ../../report_$*.xml --format pkgname -- -vet=off -cover $$(go list ./...); \
	else \
		echo "--> test $* in providers/$*"; \
		gotestsum --junitfile ./report_$*.xml --format pkgname -- -vet=off -cover $$(go list ./providers/$*/...); \
	fi

lr/test:
	go test ./providers-sdk/v1/mqlr/...

# TODO: migrate
.PHONY: lr/docs/serve
lr/docs/serve:
	cd resources/docs && yarn
	cd resources/docs && $(shell cd resources/docs && npm bin)/parcel -p 1235 index.html

lr/docs/stats:
	@echo "Please remember to re-run before using this:"
	@echo "  make providers/build"
	@echo ""
	go run providers-sdk/v1/util/docs/summarize.go ${PWD}/providers

llx/generate:
	go generate ./llx

.PHONY: llx
llx: | llx/generate llx/test

llx/test:
	go test -timeout 5s $(shell go list ./llx/... | grep -v '/vendor/')

.PHONY: mqlc
mqlc: | llx mqlc/test

mqlc/test:
	go test -timeout 5s $(shell go list ./mqlc/... | grep -v '/vendor/')

sbom/generate:
	go generate ./sbom

reporter/generate:
	go generate ./cli/reporter

#   🏗 Binary / Build   #

.PHONY: mql/build
mql/build:
	go build ${LDFLAGSDIST} apps/mql/mql.go

.PHONY: mql/build/linux
mql/build/linux:
	GOOS=linux GOARCH=amd64 go build ${LDFLAGSDIST} apps/mql/mql.go

.PHONY: mql/build/windows
mql/build/windows:
	GOOS=windows GOARCH=amd64 go build ${LDFLAGSDIST} apps/mql/mql.go

mql/build/darwin:
	GOOS=darwin go build ${LDFLAGSDIST} apps/mql/mql.go

.PHONY: mql/install
mql/install:
	GOBIN=${GOPATH}/bin go install ${LDFLAGSDIST} apps/mql/mql.go

mql/dist/goreleaser/stable:
	goreleaser release --clean --skip=validate,publish -f .goreleaser.yml --timeout 120m

mql/dist/goreleaser/edge:
	goreleaser release --clean --skip=validate,publish -f .goreleaser.yml --timeout 120m --snapshot

shared/generate:
	go generate ./shared/proto/.
	go generate ./providers-sdk/v1/upstream/
	go generate ./providers-sdk/v1/upstream/health
	go generate ./providers-sdk/v1/upstream/mvd/cvss
	go generate ./providers-sdk/v1/upstream/mvd
	go generate ./providers-sdk/v1/upstream/etl
	# Before sbomscan, whose vulnscan.proto imports fex.proto.
	go generate ./providers-sdk/v1/upstream/fex
	go generate ./providers-sdk/v1/upstream/sbomscan
	go generate ./providers-sdk/v1/upstream/sbomupload
	go generate ./providers-sdk/v1/upstream/datasets/dspminventory

#   ⛹🏽‍ Testing   #

test/lint: test/lint/golangci-lint/run

test: test/go test/lint

race/go:
	go test -race go.mondoo.com/mql/internal/workerpool

# Generates the mocks the tests need. The other generators under providers/ write
# committed files, and one of them downloads its input, so they run by hand.
test/generate: prep/tools/mockgen
	go generate -run mockgen ./providers/...

test/go: mql/generate test/generate test/go/plain

test/go/plain:
	go test -cover $(shell go list ./... | grep -v '/providers/' | grep -v '/test/')

# Core (non-provider) tests. The core scope imports no individual provider;
# testutils only needs mock/core/os/network built, so we no longer build every
# provider here. Provider packages are tested separately via `providers/test`
# (all) or `providers/test/<name>` (one), in the go-test-providers CI job.
test/go/plain-ci: prep/tools/gotestsum test/generate providers/build/mock providers/build/core providers/build/os providers/build/network
	gotestsum --junitfile report.xml --format pkgname -- -cover $(shell go list ./... | grep -v '/vendor/' | grep -v '/providers/' | grep -v '/test/')

test/integration:
	go test -cover -p 1 $(shell go list ./... | grep '/test/')

# Docker-backed regression matrix for the package resource, one image per
# package manager. Deliberately manual: it pulls several images and takes
# minutes, so it carries the debugtest tag and stays out of `go test ./...`.
# Run it when changing anything under providers/os/resources/packages.
.PHONY: test/packages/matrix
test/packages/matrix:
	go test -tags debugtest -count=1 -timeout 60m -v ./test/providers/ -run "TestPackagesMatrix|TestPackageSourceMatrix"

# The classic executor and the vm (exec/vm), compared on the checks, filters
# and queries of the policies in MQL_COMPARE, against MQL_COMPARE_ASSET (local
# if not set), the assets of MQL_COMPARE_INVENTORY, or a recording replayed
# from MQL_COMPARE_RECORDING. Every difference fails. See exec/vm/README.md.
.PHONY: test/vm/compare
test/vm/compare:
	go test -tags debugtest -count=1 -timeout 60m -v ./exec/vm/ -run TestCompareOnAssets

# Queries made up at random, run by both executors on the recorded systems.
# MQL_FUZZ sets how many (100,000 if not set); see exec/vm/FUZZ.md.
.PHONY: test/vm/fuzz
test/vm/fuzz:
	go test -tags debugtest -count=1 -timeout 60m -v ./exec/vm/ -run TestFuzzDifferential

test/go-cli/plain-ci: prep/tools/gotestsum test/generate providers/build
	gotestsum --junitfile report.xml --format pkgname -- -cover -p 1 $(shell go list ./... | grep '/test/')

.PHONY: test/lint/staticcheck
test/lint/staticcheck:
	staticcheck $(shell go list ./... | grep -v /providers/slack)

.PHONY: test/lint/govet
test/lint/govet:
	go vet $(shell go list ./... | grep -v /providers/slack)

.PHONY: test/lint/golangci-lint/run
test/lint/golangci-lint/run: prep/tools/golangci-lint
	golangci-lint --version
	golangci-lint run

test/lint/extended: prep/tools/golangci-lint test/generate
	golangci-lint run --config=.github/.golangci.yaml --timeout=30m

test/lint/proto: prep/tools/protolint
	protolint lint .

.PHONY: precheck
# Fast static checks on what changed since origin/main: gofmt, typos, headers,
# protolint, root go.mod, generated files of changed providers. No tests.
precheck:
	@scripts/precheck.sh

license: license/headers/check

license/headers/check:
	copywrite headers --plan

license/headers/apply:
	copywrite headers

#   📈 METRICS       #

metrics/start: metrics/grafana/start metrics/prometheus/start

metrics/prometheus/start:
	APP_NAME=mql VERSION=${VERSION} prometheus --config.file=prometheus.yml

metrics/grafana/start:
	docker run -d --name=grafana \
		-p 3000:3000               \
		grafana/grafana

metrics/grafana/stop:
	docker stop grafana
