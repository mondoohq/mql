module go.mondoo.com/mql/providers/stackit

replace go.mondoo.com/mql => ../..

go 1.27.5

require (
	github.com/rs/zerolog v1.35.1
	github.com/stackitcloud/stackit-sdk-go/core v0.27.3
	github.com/stackitcloud/stackit-sdk-go/services/alb v0.21.2
	github.com/stackitcloud/stackit-sdk-go/services/albwaf v0.14.1
	github.com/stackitcloud/stackit-sdk-go/services/authorization v0.17.1
	github.com/stackitcloud/stackit-sdk-go/services/cdn v1.24.1
	github.com/stackitcloud/stackit-sdk-go/services/certificates v1.10.4
	github.com/stackitcloud/stackit-sdk-go/services/dns v0.26.4
	github.com/stackitcloud/stackit-sdk-go/services/git v0.16.4
	github.com/stackitcloud/stackit-sdk-go/services/iaas v1.17.1
	github.com/stackitcloud/stackit-sdk-go/services/kms v1.14.4
	github.com/stackitcloud/stackit-sdk-go/services/loadbalancer v1.18.1
	github.com/stackitcloud/stackit-sdk-go/services/logme v1.6.3
	github.com/stackitcloud/stackit-sdk-go/services/logs v0.13.4
	github.com/stackitcloud/stackit-sdk-go/services/mariadb v1.4.3
	github.com/stackitcloud/stackit-sdk-go/services/modelexperiments v0.3.6
	github.com/stackitcloud/stackit-sdk-go/services/modelserving v0.14.4
	github.com/stackitcloud/stackit-sdk-go/services/mongodbflex v1.15.1
	github.com/stackitcloud/stackit-sdk-go/services/objectstorage v1.15.1
	github.com/stackitcloud/stackit-sdk-go/services/observability v0.26.4
	github.com/stackitcloud/stackit-sdk-go/services/opensearch v1.5.3
	github.com/stackitcloud/stackit-sdk-go/services/postgresflex v1.16.4
	github.com/stackitcloud/stackit-sdk-go/services/rabbitmq v1.5.3
	github.com/stackitcloud/stackit-sdk-go/services/redis v1.6.3
	github.com/stackitcloud/stackit-sdk-go/services/resourcemanager v0.28.4
	github.com/stackitcloud/stackit-sdk-go/services/secretsmanager v0.21.4
	github.com/stackitcloud/stackit-sdk-go/services/serverbackup v1.9.3
	github.com/stackitcloud/stackit-sdk-go/services/serverupdate v1.7.3
	github.com/stackitcloud/stackit-sdk-go/services/serviceaccount v0.22.4
	github.com/stackitcloud/stackit-sdk-go/services/serviceenablement v1.8.4
	github.com/stackitcloud/stackit-sdk-go/services/sfs v0.13.5
	github.com/stackitcloud/stackit-sdk-go/services/ske v1.23.4
	github.com/stackitcloud/stackit-sdk-go/services/sqlserverflex v1.20.4
	github.com/stackitcloud/stackit-sdk-go/services/telemetrylink v0.7.4
	github.com/stackitcloud/stackit-sdk-go/services/telemetryrouter v0.8.0
	github.com/stackitcloud/stackit-sdk-go/services/ufw v0.5.0
	github.com/stackitcloud/stackit-sdk-go/services/valkey v0.4.3
	github.com/stackitcloud/stackit-sdk-go/services/vpn v0.16.4
	github.com/stretchr/testify v1.12.1
	go.mondoo.com/mql v0.0.0-20261227185946-df61e30d8b03
)

require (
	dario.cat/mergo v1.1.0 // indirect
	github.com/Masterminds/semver v1.5.0 // indirect
	github.com/Microsoft/go-winio v0.6.4 // indirect
	github.com/ProtonMail/go-crypto v1.5.2 // indirect
	github.com/aws/aws-sdk-go-v2 v1.51.2 // indirect
	github.com/aws/aws-sdk-go-v2/config v1.34.3 // indirect
	github.com/aws/aws-sdk-go-v2/credentials v1.22.3 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.17 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.32 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.3 // indirect
	github.com/aws/smithy-go v1.33.0 // indirect
	github.com/aymanbagabas/go-osc52/v2 v2.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/cockroachdb/errors v1.14.0 // indirect
	github.com/cockroachdb/logtags v0.0.0-20241215232642-bb51bb14a506 // indirect
	github.com/cockroachdb/redact v1.1.8 // indirect
	github.com/cyphar/filepath-securejoin v0.7.0 // indirect
	github.com/emirpasic/gods v1.18.1 // indirect
	github.com/fatih/color v1.19.0 // indirect
	github.com/getsentry/sentry-go v0.50.1 // indirect
	github.com/go-git/gcfg v1.5.1-0.20230307220236-3a3c6141e376 // indirect
	github.com/go-git/go-billy/v5 v5.9.2 // indirect
	github.com/go-git/go-git/v5 v5.19.5 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/gofrs/uuid v4.4.0+incompatible // indirect
	github.com/gogo/protobuf v1.3.2 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/golang/groupcache v0.0.0-20241129210726-2c02b8208cf8 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/gopherjs/gopherjs v1.21.0 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-hclog v1.6.3 // indirect
	github.com/hashicorp/go-plugin v1.8.1-0.20260626113307-2d71c1b8b0e6 // indirect; pinned past v1.8.0 for hashicorp/go-plugin#388 (drops deprecated github.com/golang/protobuf) - revert to a tagged release once one ships
	github.com/hashicorp/go-retryablehttp v0.7.8 // indirect
	github.com/hashicorp/yamux v0.1.2 // indirect
	github.com/hokaccha/go-prettyjson v0.0.0-20211117102719-0474bc63780f // indirect
	github.com/jbenet/go-context v0.0.0-20150711004518-d14ea06fba99 // indirect
	github.com/kevinburke/ssh_config v1.6.0 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.5.0 // indirect
	github.com/mattn/go-colorable v0.1.16 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/mitchellh/hashstructure/v2 v2.0.2 // indirect
	github.com/muesli/termenv v0.16.0 // indirect
	github.com/oklog/run v1.2.0 // indirect
	github.com/package-url/packageurl-go v0.1.7 // indirect
	github.com/patrickmn/go-cache v2.1.0+incompatible // indirect
	github.com/pjbgf/sha1cd v0.8.0 // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/planetscale/vtprotobuf v0.6.1-0.20240319094008-0393e58bdf10 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/rogpeppe/go-internal v1.16.0 // indirect
	github.com/segmentio/fasthash v1.0.3 // indirect
	github.com/segmentio/ksuid v1.0.4 // indirect
	github.com/sergi/go-diff v1.4.5 // indirect
	github.com/skeema/knownhosts v1.3.3 // indirect
	github.com/spf13/afero v1.16.1 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	github.com/xanzy/ssh-agent v0.3.3 // indirect
	go.mondoo.com/ranger-rpc v0.8.5 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/otel v1.48.0 // indirect
	go.opentelemetry.io/otel/log v1.48.0 // indirect
	go.opentelemetry.io/otel/metric v1.48.0 // indirect
	go.opentelemetry.io/otel/trace v1.48.0 // indirect
	go.uber.org/mock v0.6.0 // indirect
	go.yaml.in/yaml/v2 v2.4.5 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/mod v0.44.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261221170044-6871568f69e5 // indirect
	google.golang.org/grpc v1.86.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	gopkg.in/warnings.v0 v0.1.2 // indirect
	moul.io/http2curl v1.0.0 // indirect
	sigs.k8s.io/yaml v1.6.0 // indirect
)
