// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package mqlx

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers"
)

// Synthetic: a provider that takes longer to connect than the caller waits. The
// caller gets the error of its context, and the late connection is closed.
func TestConnectWithContext(t *testing.T) {
	env, err := NewEnv()
	require.NoError(t, err)
	rt, err := env.newExprRuntime()
	require.NoError(t, err)
	answers := func() bool {
		_, err := rt.CreateResource("uuid", map[string]*llx.Primitive{
			"value": llx.StringPrimitive("00000000-0000-4000-8000-000000000000"),
		})
		return err == nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	release := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		_, err := connectWithContext(ctx, func() (*providers.Runtime, error) {
			<-release
			return rt, nil
		})
		done <- err
	}()
	select {
	case err := <-done:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Fatal("the connect did not end with its context")
	}

	require.True(t, answers())
	close(release)
	assert.Eventually(t, func() bool { return !answers() }, 10*time.Second, 10*time.Millisecond)
}
