# Fixtures

Synthetic. Each file is an answer of the Nomad HTTP API, built from the
sample response of its documentation page and adjusted to the field names of
`github.com/hashicorp/nomad/api`. No running cluster produced them.

| file | endpoint | documentation |
|---|---|---|
| agent-self.json | /v1/agent/self | https://developer.hashicorp.com/nomad/api-docs/agent#query-self |
| agent-members.json | /v1/agent/members | https://developer.hashicorp.com/nomad/api-docs/agent#list-members |
| acl-policies.json | /v1/acl/policies | https://developer.hashicorp.com/nomad/api-docs/acl/policies#list-policies |
| acl-policy-*.json | /v1/acl/policy/:name | https://developer.hashicorp.com/nomad/api-docs/acl/policies#read-policy |
| acl-roles.json | /v1/acl/roles | https://developer.hashicorp.com/nomad/api-docs/acl/roles#list-roles |
| acl-tokens-*.json | /v1/acl/tokens | https://developer.hashicorp.com/nomad/api-docs/acl/tokens#list-tokens |
| acl-auth-methods.json | /v1/acl/auth-methods | https://developer.hashicorp.com/nomad/api-docs/acl/auth-methods#list-auth-methods |
| acl-auth-method-okta.json | /v1/acl/auth-method/:name | https://developer.hashicorp.com/nomad/api-docs/acl/auth-methods#read-auth-method |
| acl-binding-rules.json | /v1/acl/binding-rules | https://developer.hashicorp.com/nomad/api-docs/acl/binding-rules#list-binding-rules |
| acl-binding-rule-*.json | /v1/acl/binding-rule/:id | https://developer.hashicorp.com/nomad/api-docs/acl/binding-rules#read-binding-rule |
| namespaces.json | /v1/namespaces | https://developer.hashicorp.com/nomad/api-docs/namespaces#list-namespaces |
| node-pools.json | /v1/node/pools | https://developer.hashicorp.com/nomad/api-docs/node-pools#list-node-pools |
| jobs.json | /v1/jobs?meta=true | https://developer.hashicorp.com/nomad/api-docs/jobs#list-jobs |
| job-*.json | /v1/job/:id | https://developer.hashicorp.com/nomad/api-docs/jobs#read-job |
| nodes.json | /v1/nodes | https://developer.hashicorp.com/nomad/api-docs/nodes#list-nodes |
| node-*.json | /v1/node/:id | https://developer.hashicorp.com/nomad/api-docs/nodes#read-node |
| sentinel-policies.json | /v1/sentinel/policies | https://developer.hashicorp.com/nomad/api-docs/sentinel-policies#list-policies |
| sentinel-policy-*.json | /v1/sentinel/policy/:name | https://developer.hashicorp.com/nomad/api-docs/sentinel-policies#read-policy |

The OIDC client secret in `acl-auth-method-okta.json` and the secret IDs in
`acl-tokens-*.json` are placeholders the tests look for in the provider's
output, to prove it never returns them.
