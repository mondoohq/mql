// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

// API responses used by the resource tests. Each is shaped after the example
// response in the Heroku Platform API reference,
// https://devcenter.heroku.com/articles/platform-api-reference, with ids and
// values chosen per test. No live account was available.

// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#stack-list
const stacksJSON = `[
 {"created_at":"2012-01-01T12:00:00Z","id":"stack-20","name":"heroku-20","state":"deprecated","default":false,"updated_at":"2012-01-01T12:00:00Z"},
 {"created_at":"2024-01-01T12:00:00Z","id":"stack-24","name":"heroku-24","state":"public","default":true,"updated_at":"2024-01-01T12:00:00Z"}
]`

// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#app-list
const appsJSON = `[
 {"acm":true,"archived_at":null,"buildpack_provided_description":"Ruby/Rack",
  "build_stack":{"id":"stack-24","name":"heroku-24"},"created_at":"2012-01-01T12:00:00Z",
  "id":"app-1","git_url":"https://git.heroku.com/web.git","internal_routing":null,"maintenance":false,"name":"web",
  "owner":{"email":"owner@example.com","id":"acc-1"},"organization":{"id":"team-1","name":"acme"},
  "team":{"id":"team-1","name":"acme"},"region":{"id":"region-eu","name":"eu"},
  "released_at":"2012-01-01T12:00:00Z","repo_size":0,"slug_size":0,
  "space":{"id":"space-1","name":"prod","shield":true},
  "stack":{"id":"stack-20","name":"heroku-20"},"updated_at":"2012-01-01T12:00:00Z",
  "web_url":"https://web.herokuapp.com/","generation":{"id":"gen-1","name":"cedar"}},
 {"acm":false,"archived_at":null,"buildpack_provided_description":null,
  "build_stack":{"id":"stack-24","name":"heroku-24"},"created_at":"2013-01-01T12:00:00Z",
  "id":"app-2","git_url":"https://git.heroku.com/hobby.git","internal_routing":null,"maintenance":true,"name":"hobby",
  "owner":{"email":"owner@example.com","id":"acc-1"},"organization":null,"team":null,
  "region":{"id":"region-us","name":"us"},"released_at":null,"repo_size":null,"slug_size":null,"space":null,
  "stack":{"id":"stack-24","name":"heroku-24"},"updated_at":"2013-01-01T12:00:00Z","web_url":null,
  "generation":{"id":"gen-1","name":"cedar"}}
]`

// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#team-list
const teamsJSON = `[
 {"id":"team-1","created_at":"2012-01-01T12:00:00Z","credit_card_collections":true,"default":true,
  "enterprise_account":{"id":"ea-1","name":"acme-enterprise"},
  "identity_provider":{"id":"idp-1","name":"acme-sso","owner":{"id":"ea-1","name":"acme-enterprise","type":"enterprise-account"}},
  "membership_limit":25,"name":"acme","provisioned_licenses":false,"role":"admin","type":"enterprise","updated_at":"2012-01-01T12:00:00Z"},
 {"id":"team-2","created_at":"2014-01-01T12:00:00Z","credit_card_collections":false,"default":false,
  "enterprise_account":null,"identity_provider":null,"membership_limit":null,
  "name":"side","provisioned_licenses":false,"role":"member","type":"team","updated_at":"2014-01-01T12:00:00Z"}
]`

// teamMembersJSON returns a team member list in which the same user has the
// given role and two-factor state.
// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#team-member-list
func teamMembersJSON(role string, twoFactor bool) string {
	return `[{"created_at":"2012-01-01T12:00:00Z","email":"dev@example.com","federated":false,"id":"user-1",
  "identity_provider":null,"role":"` + role + `","two_factor_authentication":` + map[bool]string{true: "true", false: "false"}[twoFactor] + `,
  "updated_at":"2012-01-01T12:00:00Z","user":{"email":"dev@example.com","id":"user-1","name":"Dev"}}]`
}

// Synthetic: from https://devcenter.heroku.com/articles/platform-api-reference#space-list
const spacesJSON = `[
 {"created_at":"2012-01-01T12:00:00Z","id":"space-1","name":"prod","organization":{"name":"acme"},
  "team":{"id":"team-1","name":"acme"},"region":{"id":"region-eu","name":"eu"},"shield":true,"state":"allocated",
  "updated_at":"2012-01-01T12:00:00Z","cidr":"10.0.0.0/16","data_cidr":"172.23.0.0/20","generation":{"id":"gen-1","name":"cedar"}}
]`
