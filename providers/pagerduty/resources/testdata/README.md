# Test fixtures

Synthetic: every JSON file here is the documented `200` response example of the
matching `GET` endpoint in the PagerDuty REST API OpenAPI schema,
https://github.com/PagerDuty/api-schema/blob/main/reference/REST/openapiv3.json,
copied verbatim. None of them was read from a live account.

| file | endpoint |
|---|---|
| `users.json` | `GET /users` |
| `teams.json` | `GET /teams` |
| `team_members.json` | `GET /teams/{id}/members` |
| `abilities.json` | `GET /abilities` |
| `services.json` | `GET /services` |
| `integration.json` | `GET /services/{id}/integrations/{integration_id}` |
| `escalation_policies.json` | `GET /escalation_policies` |
| `schedules.json` | `GET /schedules` (Basic Example) |
| `schedule.json` | `GET /schedules/{id}` |
| `business_services.json` | `GET /business_services` |
| `event_orchestrations.json` | `GET /event_orchestrations` |
| `extensions.json` | `GET /extensions` |
| `webhook_subscriptions.json` | `GET /webhook_subscriptions` |
