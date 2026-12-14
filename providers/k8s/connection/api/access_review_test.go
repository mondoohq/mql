// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package api

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	authorizationv1 "k8s.io/api/authorization/v1"
	runtime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
)

func TestSubjectAccessAllowed(t *testing.T) {
	client := fake.NewSimpleClientset()
	// The fake apiserver echoes the request back; emulate an authorizer that only
	// allows "get" and records the attributes it received.
	var lastSpec authorizationv1.SubjectAccessReviewSpec
	client.PrependReactor("create", "subjectaccessreviews", func(action k8stesting.Action) (bool, runtime.Object, error) {
		sar := action.(k8stesting.CreateAction).GetObject().(*authorizationv1.SubjectAccessReview)
		lastSpec = sar.Spec
		allowed := sar.Spec.ResourceAttributes.Verb == "get"
		sar.Status = authorizationv1.SubjectAccessReviewStatus{Allowed: allowed, Reason: "by test authorizer"}
		return true, sar, nil
	})

	t.Run("allowed verb", func(t *testing.T) {
		allowed, reason, err := subjectAccessAllowed(context.Background(), client,
			"system:serviceaccount:prod:web", "", "prod", "get", "", "secrets", "")
		require.NoError(t, err)
		assert.True(t, allowed)
		assert.Equal(t, "by test authorizer", reason)
		// the request carried the attributes we passed, and the groups the API
		// server gives a service account
		assert.Equal(t, "system:serviceaccount:prod:web", lastSpec.User)
		assert.Equal(t, []string{"system:serviceaccounts", "system:serviceaccounts:prod", "system:authenticated"}, lastSpec.Groups)
		assert.Equal(t, "prod", lastSpec.ResourceAttributes.Namespace)
		assert.Equal(t, "secrets", lastSpec.ResourceAttributes.Resource)
	})

	t.Run("denied verb", func(t *testing.T) {
		allowed, _, err := subjectAccessAllowed(context.Background(), client,
			"system:serviceaccount:prod:web", "", "prod", "delete", "", "secrets", "")
		require.NoError(t, err)
		assert.False(t, allowed)
	})

	t.Run("group subject is sent as a group", func(t *testing.T) {
		_, _, err := subjectAccessAllowed(context.Background(), client,
			"system:masters", "", "", "get", "", "nodes", "")
		require.NoError(t, err)
		assert.Empty(t, lastSpec.User)
		assert.Equal(t, []string{"system:masters"}, lastSpec.Groups)
	})

	t.Run("invalid subject kind is not sent", func(t *testing.T) {
		lastSpec = authorizationv1.SubjectAccessReviewSpec{}
		_, _, err := subjectAccessAllowed(context.Background(), client,
			"alice", "Robot", "", "get", "", "nodes", "")
		require.Error(t, err)
		assert.Nil(t, lastSpec.ResourceAttributes)
	})
}

func TestSubjectAccessIdentity(t *testing.T) {
	sa := func(ns string) []string {
		return []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}
	}
	// Synthetic: the user/group shapes kube-apiserver's authenticators assign
	// (serviceaccount, node, anonymous, and plain users get
	// system:authenticated); no target needed, these are fixed by upstream.
	tests := []struct {
		name, subject, kind string
		wantUser            string
		wantGroups          []string
		wantErr             bool
	}{
		{name: "service account inferred", subject: "system:serviceaccount:prod:web", wantUser: "system:serviceaccount:prod:web", wantGroups: sa("prod")},
		{name: "service account short form", subject: "prod:web", kind: "ServiceAccount", wantUser: "system:serviceaccount:prod:web", wantGroups: sa("prod")},
		{name: "service account full form with kind", subject: "system:serviceaccount:kube-system:default", kind: "ServiceAccount", wantUser: "system:serviceaccount:kube-system:default", wantGroups: sa("kube-system")},
		{name: "service account missing name", subject: "system:serviceaccount:prod", wantErr: true},
		{name: "service account with extra segment", subject: "system:serviceaccount:prod:web:x", wantErr: true},
		{name: "system:masters is a group", subject: "system:masters", wantGroups: []string{"system:masters"}},
		{name: "all service accounts group", subject: "system:serviceaccounts", wantGroups: []string{"system:serviceaccounts"}},
		{name: "namespace service accounts group", subject: "system:serviceaccounts:prod", wantGroups: []string{"system:serviceaccounts:prod"}},
		{name: "authenticated group", subject: "system:authenticated", wantGroups: []string{"system:authenticated"}},
		{name: "bootstrap token group", subject: "system:bootstrappers:kubeadm:default-node-token", wantGroups: []string{"system:bootstrappers:kubeadm:default-node-token"}},
		{name: "custom group needs kind", subject: "oidc:admins", kind: "Group", wantGroups: []string{"oidc:admins"}},
		{name: "plain user", subject: "alice", wantUser: "alice", wantGroups: []string{"system:authenticated"}},
		{name: "explicit user named like a group", subject: "system:masters", kind: "User", wantUser: "system:masters", wantGroups: []string{"system:authenticated"}},
		{name: "node user", subject: "system:node:worker-1", wantUser: "system:node:worker-1", wantGroups: []string{"system:nodes", "system:authenticated"}},
		{name: "anonymous", subject: "system:anonymous", wantUser: "system:anonymous", wantGroups: []string{"system:unauthenticated"}},
		{name: "empty subject", subject: "", wantErr: true},
		{name: "unknown kind", subject: "alice", kind: "Robot", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			user, groups, err := SubjectAccessIdentity(tt.subject, tt.kind)
			if tt.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantUser, user)
			assert.Equal(t, tt.wantGroups, groups)
		})
	}
}
