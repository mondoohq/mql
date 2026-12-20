# Fixtures

Synthetic. Built from the sample responses of the Nomad HTTP API
documentation, adjusted to the field names of `github.com/hashicorp/nomad/api`
and `command/agent.Config`; no running cluster produced them.

- `agent-self-server.json`: https://developer.hashicorp.com/nomad/api-docs/agent#query-self
  (a server with ACLs, TLS and gossip encryption enabled; trimmed)
- `agent-self-client.json`: the same endpoint on a client-only agent with no
  `serf` stats and no TLS block
