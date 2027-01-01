module go.mondoo.com/mql/providers/aws

replace go.mondoo.com/mql => ../..

go 1.27.5

require (
	github.com/aws/aws-sdk-go-v2 v1.51.2
	github.com/aws/aws-sdk-go-v2/config v1.34.3
	github.com/aws/aws-sdk-go-v2/credentials v1.22.3
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.17
	github.com/aws/aws-sdk-go-v2/service/accessanalyzer v1.59.3
	github.com/aws/aws-sdk-go-v2/service/account v1.45.0
	github.com/aws/aws-sdk-go-v2/service/acm v1.56.2
	github.com/aws/aws-sdk-go-v2/service/acmpca v1.60.3
	github.com/aws/aws-sdk-go-v2/service/agentregistrycontrol v1.14.3
	github.com/aws/aws-sdk-go-v2/service/amplify v1.51.3
	github.com/aws/aws-sdk-go-v2/service/apigateway v1.55.3
	github.com/aws/aws-sdk-go-v2/service/apigatewayv2 v1.48.3
	github.com/aws/aws-sdk-go-v2/service/appflow v1.63.3
	github.com/aws/aws-sdk-go-v2/service/applicationautoscaling v1.53.3
	github.com/aws/aws-sdk-go-v2/service/appmesh v1.46.3
	github.com/aws/aws-sdk-go-v2/service/apprunner v1.50.3
	github.com/aws/aws-sdk-go-v2/service/appstream v1.79.2
	github.com/aws/aws-sdk-go-v2/service/appsync v1.64.3
	github.com/aws/aws-sdk-go-v2/service/athena v1.72.3
	github.com/aws/aws-sdk-go-v2/service/autoscaling v1.84.3
	github.com/aws/aws-sdk-go-v2/service/backup v1.74.3
	github.com/aws/aws-sdk-go-v2/service/batch v1.81.3
	github.com/aws/aws-sdk-go-v2/service/bedrock v1.77.3
	github.com/aws/aws-sdk-go-v2/service/bedrockagent v1.73.3
	github.com/aws/aws-sdk-go-v2/service/bedrockagentcorecontrol v1.91.0
	github.com/aws/aws-sdk-go-v2/service/bedrockdataautomation v1.27.3
	github.com/aws/aws-sdk-go-v2/service/budgets v1.56.3
	github.com/aws/aws-sdk-go-v2/service/cloudformation v1.90.1
	github.com/aws/aws-sdk-go-v2/service/cloudfront v1.81.1
	github.com/aws/aws-sdk-go-v2/service/cloudhsmv2 v1.47.3
	github.com/aws/aws-sdk-go-v2/service/cloudtrail v1.67.3
	github.com/aws/aws-sdk-go-v2/service/cloudwatch v1.79.3
	github.com/aws/aws-sdk-go-v2/service/cloudwatchlogs v1.96.1
	github.com/aws/aws-sdk-go-v2/service/codeartifact v1.50.3
	github.com/aws/aws-sdk-go-v2/service/codebuild v1.82.2
	github.com/aws/aws-sdk-go-v2/service/codedeploy v1.50.1
	github.com/aws/aws-sdk-go-v2/service/codepipeline v1.59.3
	github.com/aws/aws-sdk-go-v2/service/cognitoidentity v1.44.3
	github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider v1.83.0
	github.com/aws/aws-sdk-go-v2/service/comprehend v1.52.3
	github.com/aws/aws-sdk-go-v2/service/configservice v1.78.3
	github.com/aws/aws-sdk-go-v2/service/connect v1.225.0
	github.com/aws/aws-sdk-go-v2/service/controltower v1.41.3
	github.com/aws/aws-sdk-go-v2/service/costexplorer v1.78.3
	github.com/aws/aws-sdk-go-v2/service/databasemigrationservice v1.77.3
	github.com/aws/aws-sdk-go-v2/service/datasync v1.72.3
	github.com/aws/aws-sdk-go-v2/service/dax v1.40.3
	github.com/aws/aws-sdk-go-v2/service/detective v1.49.3
	github.com/aws/aws-sdk-go-v2/service/directconnect v1.58.3
	github.com/aws/aws-sdk-go-v2/service/directoryservice v1.50.3
	github.com/aws/aws-sdk-go-v2/service/dlm v1.48.3
	github.com/aws/aws-sdk-go-v2/service/docdb v1.61.3
	github.com/aws/aws-sdk-go-v2/service/docdbelastic v1.32.3
	github.com/aws/aws-sdk-go-v2/service/drs v1.54.3
	github.com/aws/aws-sdk-go-v2/service/dsql v1.28.0
	github.com/aws/aws-sdk-go-v2/service/dynamodb v1.76.3
	github.com/aws/aws-sdk-go-v2/service/ec2 v1.358.0
	github.com/aws/aws-sdk-go-v2/service/ecr v1.72.3
	github.com/aws/aws-sdk-go-v2/service/ecrpublic v1.50.3
	github.com/aws/aws-sdk-go-v2/service/ecs v1.109.2
	github.com/aws/aws-sdk-go-v2/service/efs v1.55.3
	github.com/aws/aws-sdk-go-v2/service/eks v1.108.3
	github.com/aws/aws-sdk-go-v2/service/elasticache v1.68.3
	github.com/aws/aws-sdk-go-v2/service/elasticbeanstalk v1.47.3
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancing v1.44.3
	github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2 v1.68.3
	github.com/aws/aws-sdk-go-v2/service/elasticsearchservice v1.55.3
	github.com/aws/aws-sdk-go-v2/service/emr v1.74.3
	github.com/aws/aws-sdk-go-v2/service/eventbridge v1.57.3
	github.com/aws/aws-sdk-go-v2/service/firehose v1.54.3
	github.com/aws/aws-sdk-go-v2/service/fms v1.56.3
	github.com/aws/aws-sdk-go-v2/service/fsx v1.78.3
	github.com/aws/aws-sdk-go-v2/service/globalaccelerator v1.47.3
	github.com/aws/aws-sdk-go-v2/service/glue v1.181.2
	github.com/aws/aws-sdk-go-v2/service/guardduty v1.104.4
	github.com/aws/aws-sdk-go-v2/service/iam v1.72.3
	github.com/aws/aws-sdk-go-v2/service/identitystore v1.52.3
	github.com/aws/aws-sdk-go-v2/service/imagebuilder v1.72.3
	github.com/aws/aws-sdk-go-v2/service/inspector2 v1.68.3
	github.com/aws/aws-sdk-go-v2/service/iot v1.86.3
	github.com/aws/aws-sdk-go-v2/service/kafka v1.68.3
	github.com/aws/aws-sdk-go-v2/service/kafkaconnect v1.44.3
	github.com/aws/aws-sdk-go-v2/service/kendra v1.71.3
	github.com/aws/aws-sdk-go-v2/service/keyspaces v1.39.3
	github.com/aws/aws-sdk-go-v2/service/kinesis v1.60.3
	github.com/aws/aws-sdk-go-v2/service/kinesisvideo v1.45.3
	github.com/aws/aws-sdk-go-v2/service/kms v1.66.0
	github.com/aws/aws-sdk-go-v2/service/lakeformation v1.62.3
	github.com/aws/aws-sdk-go-v2/service/lambda v1.122.2
	github.com/aws/aws-sdk-go-v2/service/lexmodelsv2 v1.74.3
	github.com/aws/aws-sdk-go-v2/service/lightsail v1.75.0
	github.com/aws/aws-sdk-go-v2/service/macie2 v1.62.3
	github.com/aws/aws-sdk-go-v2/service/memorydb v1.45.3
	github.com/aws/aws-sdk-go-v2/service/mq v1.47.3
	github.com/aws/aws-sdk-go-v2/service/mwaa v1.52.3
	github.com/aws/aws-sdk-go-v2/service/neptune v1.57.3
	github.com/aws/aws-sdk-go-v2/service/neptunegraph v1.34.3
	github.com/aws/aws-sdk-go-v2/service/networkfirewall v1.84.3
	github.com/aws/aws-sdk-go-v2/service/novaact v1.11.3
	github.com/aws/aws-sdk-go-v2/service/oam v1.34.3
	github.com/aws/aws-sdk-go-v2/service/opensearch v1.92.3
	github.com/aws/aws-sdk-go-v2/service/opensearchserverless v1.43.3
	github.com/aws/aws-sdk-go-v2/service/organizations v1.66.3
	github.com/aws/aws-sdk-go-v2/service/osis v1.32.3
	github.com/aws/aws-sdk-go-v2/service/personalize v1.58.3
	github.com/aws/aws-sdk-go-v2/service/pipes v1.34.3
	github.com/aws/aws-sdk-go-v2/service/polly v1.72.1
	github.com/aws/aws-sdk-go-v2/service/qbusiness v1.45.3
	github.com/aws/aws-sdk-go-v2/service/qconnect v1.47.3
	github.com/aws/aws-sdk-go-v2/service/quicksight v1.144.3
	github.com/aws/aws-sdk-go-v2/service/ram v1.48.3
	github.com/aws/aws-sdk-go-v2/service/rds v1.139.2
	github.com/aws/aws-sdk-go-v2/service/redshift v1.75.3
	github.com/aws/aws-sdk-go-v2/service/redshiftserverless v1.50.3
	github.com/aws/aws-sdk-go-v2/service/rekognition v1.64.3
	github.com/aws/aws-sdk-go-v2/service/rolesanywhere v1.37.3
	github.com/aws/aws-sdk-go-v2/service/route53 v1.76.2
	github.com/aws/aws-sdk-go-v2/service/route53domains v1.49.3
	github.com/aws/aws-sdk-go-v2/service/route53resolver v1.57.4
	github.com/aws/aws-sdk-go-v2/service/s3 v1.119.3
	github.com/aws/aws-sdk-go-v2/service/s3control v1.84.3
	github.com/aws/aws-sdk-go-v2/service/s3vectors v1.21.3
	github.com/aws/aws-sdk-go-v2/service/sagemaker v1.302.0
	github.com/aws/aws-sdk-go-v2/service/scheduler v1.29.3
	github.com/aws/aws-sdk-go-v2/service/schemas v1.45.3
	github.com/aws/aws-sdk-go-v2/service/secretsmanager v1.53.3
	github.com/aws/aws-sdk-go-v2/service/securityhub v1.92.1
	github.com/aws/aws-sdk-go-v2/service/securitylake v1.36.3
	github.com/aws/aws-sdk-go-v2/service/servicecatalog v1.52.3
	github.com/aws/aws-sdk-go-v2/service/sesv2 v1.83.2
	github.com/aws/aws-sdk-go-v2/service/sfn v1.55.3
	github.com/aws/aws-sdk-go-v2/service/shield v1.46.3
	github.com/aws/aws-sdk-go-v2/service/signer v1.43.3
	github.com/aws/aws-sdk-go-v2/service/sns v1.50.3
	github.com/aws/aws-sdk-go-v2/service/sqs v1.55.3
	github.com/aws/aws-sdk-go-v2/service/ssm v1.86.3
	github.com/aws/aws-sdk-go-v2/service/ssoadmin v1.56.1
	github.com/aws/aws-sdk-go-v2/service/storagegateway v1.55.3
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.3
	github.com/aws/aws-sdk-go-v2/service/textract v1.53.3
	github.com/aws/aws-sdk-go-v2/service/timestreaminfluxdb v1.35.3
	github.com/aws/aws-sdk-go-v2/service/timestreamwrite v1.47.3
	github.com/aws/aws-sdk-go-v2/service/transcribe v1.70.3
	github.com/aws/aws-sdk-go-v2/service/transfer v1.88.3
	github.com/aws/aws-sdk-go-v2/service/translate v1.45.3
	github.com/aws/aws-sdk-go-v2/service/vpclattice v1.36.3
	github.com/aws/aws-sdk-go-v2/service/wafv2 v1.91.3
	github.com/aws/aws-sdk-go-v2/service/wellarchitected v1.53.3
	github.com/aws/aws-sdk-go-v2/service/workdocs v1.41.3
	github.com/aws/aws-sdk-go-v2/service/workspaces v1.91.1
	github.com/aws/aws-sdk-go-v2/service/workspacesweb v1.50.3
	github.com/aws/smithy-go v1.33.0
	github.com/cockroachdb/errors v1.14.0
	github.com/google/uuid v1.6.0
	github.com/hashicorp/go-retryablehttp v0.7.8
	github.com/mitchellh/hashstructure/v2 v2.0.2
	github.com/rs/zerolog v1.35.1
	github.com/spf13/afero v1.16.1
	github.com/stretchr/testify v1.12.1
	go.mondoo.com/mql v0.0.0-20261227185946-df61e30d8b03
	golang.org/x/sync v0.25.0
	k8s.io/client-go v0.38.0
)

require (
	dario.cat/mergo v1.1.0 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/azcore v1.24.1 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/azidentity v1.15.0 // indirect
	github.com/Azure/azure-sdk-for-go/sdk/internal v1.13.1 // indirect
	github.com/AzureAD/microsoft-authentication-library-for-go v1.10.1 // indirect
	github.com/BurntSushi/toml v1.6.0 // indirect
	github.com/Masterminds/semver v1.5.0 // indirect
	github.com/Microsoft/go-winio v0.6.4 // indirect
	github.com/ProtonMail/go-crypto v1.5.2 // indirect
	github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream v1.8.2 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.20 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.32 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/checksum v1.11.21 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/endpoint-discovery v1.13.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.20 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/s3shared v1.21.2 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.3 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.3 // indirect
	github.com/awslabs/amazon-ecr-credential-helper/ecr-login v0.13.0 // indirect
	github.com/aymanbagabas/go-osc52/v2 v2.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/cockroachdb/logtags v0.0.0-20241215232642-bb51bb14a506 // indirect
	github.com/cockroachdb/redact v1.1.8 // indirect
	github.com/containerd/errdefs v1.0.0 // indirect
	github.com/containerd/errdefs/pkg v0.3.0 // indirect
	github.com/coreos/go-systemd v0.0.0-20191104093116-d3cd4ed1dbcf // indirect
	github.com/cyphar/filepath-securejoin v0.7.0 // indirect
	github.com/distribution/reference v0.6.0 // indirect
	github.com/docker/cli v29.10.2+incompatible // indirect
	github.com/docker/docker-credential-helpers v0.9.14 // indirect
	github.com/docker/go-connections v0.8.2 // indirect
	github.com/docker/go-units v0.5.0 // indirect
	github.com/emirpasic/gods v1.18.1 // indirect
	github.com/fatih/color v1.19.0 // indirect
	github.com/felixge/httpsnoop v1.1.0 // indirect
	github.com/fvbommel/sortorder v1.2.0 // indirect
	github.com/getsentry/sentry-go v0.50.1 // indirect
	github.com/go-git/gcfg v1.5.1-0.20230307220236-3a3c6141e376 // indirect
	github.com/go-git/go-billy/v5 v5.9.2 // indirect
	github.com/go-git/go-git/v5 v5.19.5 // indirect
	github.com/go-jose/go-jose/v4 v4.1.9 // indirect
	github.com/go-logr/logr v1.4.4 // indirect
	github.com/go-logr/stdr v1.2.2 // indirect
	github.com/go-ole/go-ole v1.3.0 // indirect
	github.com/gobwas/glob v1.1.0 // indirect
	github.com/gofrs/uuid v4.4.0+incompatible // indirect
	github.com/gogo/protobuf v1.3.2 // indirect
	github.com/golang-jwt/jwt/v5 v5.4.0 // indirect
	github.com/golang/groupcache v0.0.0-20241129210726-2c02b8208cf8 // indirect
	github.com/google/go-containerregistry v0.22.1 // indirect
	github.com/hashicorp/go-cleanhttp v0.5.2 // indirect
	github.com/hashicorp/go-hclog v1.6.3 // indirect
	github.com/hashicorp/go-plugin v1.8.1-0.20260626113307-2d71c1b8b0e6 // indirect; pinned past v1.8.0 for hashicorp/go-plugin#388 (drops deprecated github.com/golang/protobuf) - revert to a tagged release once one ships
	github.com/hashicorp/yamux v0.1.2 // indirect
	github.com/hokaccha/go-prettyjson v0.0.0-20211117102719-0474bc63780f // indirect
	github.com/jbenet/go-context v0.0.0-20150711004518-d14ea06fba99 // indirect
	github.com/kballard/go-shellquote v0.0.0-20180428030007-95032a82bc51 // indirect
	github.com/kevinburke/ssh_config v1.6.0 // indirect
	github.com/klauspost/compress v1.21.0 // indirect
	github.com/kr/pretty v0.3.1 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.5.0 // indirect
	github.com/mattn/go-colorable v0.1.16 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/microsoft/wmi v0.45.0 // indirect
	github.com/mitchellh/go-homedir v1.1.0 // indirect
	github.com/moby/docker-image-spec v1.3.1 // indirect
	github.com/moby/moby/api v1.57.1 // indirect
	github.com/moby/moby/client v0.6.3 // indirect
	github.com/moby/sys/atomicwriter v0.1.0 // indirect
	github.com/moby/sys/mount v0.3.5 // indirect
	github.com/moby/sys/mountinfo v0.8.0 // indirect
	github.com/moby/sys/sequential v0.7.0 // indirect
	github.com/muesli/termenv v0.16.0 // indirect
	github.com/oklog/run v1.2.0 // indirect
	github.com/opencontainers/go-digest v1.0.0 // indirect
	github.com/opencontainers/image-spec v1.1.1 // indirect
	github.com/package-url/packageurl-go v0.1.7 // indirect
	github.com/patrickmn/go-cache v2.1.0+incompatible // indirect
	github.com/pjbgf/sha1cd v0.8.0 // indirect
	github.com/pkg/browser v0.0.0-20240102092130-5ac0b6a4141c // indirect
	github.com/pkg/errors v0.9.1 // indirect
	github.com/planetscale/vtprotobuf v0.6.1-0.20240319094008-0393e58bdf10 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/rogpeppe/go-internal v1.16.0 // indirect
	github.com/segmentio/fasthash v1.0.3 // indirect
	github.com/segmentio/ksuid v1.0.4 // indirect
	github.com/sergi/go-diff v1.4.5 // indirect
	github.com/sirupsen/logrus v1.10.2 // indirect
	github.com/skeema/knownhosts v1.3.3 // indirect
	github.com/spf13/pflag v1.1.0 // indirect
	github.com/xanzy/ssh-agent v0.3.3 // indirect
	go.mondoo.com/ranger-rpc v0.8.5 // indirect
	go.opentelemetry.io/auto/sdk v1.2.2 // indirect
	go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp v0.73.0 // indirect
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
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20261221170044-6871568f69e5 // indirect
	google.golang.org/grpc v1.86.0 // indirect
	google.golang.org/protobuf v1.36.12 // indirect
	gopkg.in/warnings.v0 v0.1.2 // indirect
	gopkg.in/yaml.v3 v3.0.1 // indirect
	howett.net/plist v1.0.1 // indirect
	k8s.io/utils v0.0.0-20260707023825-cf1189d6abe3 // indirect
	moul.io/http2curl v1.0.0 // indirect
	sigs.k8s.io/yaml v1.6.0 // indirect
)

replace github.com/hnakamur/go-scp => github.com/mondoohq/go-scp v1.0.4
