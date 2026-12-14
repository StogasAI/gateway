package mcp

import (
	"context"
	"errors"
	"testing"
	"time"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
	"github.com/mark3labs/mcp-go/server/servertest"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCheckSuccessYieldsToALostStream covers a stream that drops while a check already holds its
// answer: the check must not mark the dead connection healthy, and must reconnect it.
func TestCheckSuccessYieldsToALostStream(t *testing.T) {
	s := server.NewMCPServer("test-lost-during-check", "1.0.0", server.WithToolCapabilities(true))
	s.AddTool(
		mcpgo.NewTool("echo", mcpgo.WithDescription("Echo tool")),
		func(_ context.Context, _ mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
			return mcpgo.NewToolResultText("ok"), nil
		},
	)
	ts := servertest.NewTestServer(s)
	t.Cleanup(ts.Close)

	m := NewMCPManager(context.Background(), schemas.MCPConfig{}, nil, &MockLogger{}, nil)
	config := &schemas.MCPClientConfig{
		ID:               "client-lost-during-check",
		Name:             "lost-client",
		AuthType:         schemas.MCPAuthTypeNone,
		ConnectionType:   schemas.MCPConnectionTypeSSE,
		ConnectionString: schemas.NewSecretVar(ts.URL + "/sse"),
		ToolsToExecute:   []string{"*"},
		// The listen stream of 2026-07-28 starts a check of the manager's own right after connect,
		// which would race the check that this test runs by hand.
		MaxProtocolVersion: schemas.MCPProtocolVersion20251125,
	}
	require.NoError(t, m.connectToMCPClient(context.Background(), config))
	t.Cleanup(func() {
		_ = m.RemoveClient(config.ID)
		ts.CloseClientConnections()
	})
	m.checkerManager.StopChecking(config.ID)

	before, ok := snapshotClientState(m, config.ID)
	require.True(t, ok)
	require.Equal(t, schemas.MCPConnectionStateHealthy, before.State)

	// The hook reports the loss while the stream is in fact still up, so the check's lists below
	// succeed, as they do for a check whose answers arrived just before a real drop.
	m.handleSSEConnectionLost(config.ID, config.Name, before.ConnGeneration, errors.New("stream dropped"))

	checker := NewClientConnectionChecker(m, config.ID, time.Minute, false, &MockLogger{})
	assert.False(t, checker.recordSuccess(config.Name, before.ConnGeneration), "a success does not clear the loss")
	lost, ok := snapshotClientState(m, config.ID)
	require.True(t, ok)
	assert.Equal(t, schemas.MCPConnectionStateUnstable, lost.State)
	require.NotNil(t, lost.LastFailure)
	assert.Equal(t, schemas.MCPConnectionFailureStageTransportLost, lost.LastFailure.Stage)

	next, onSteady := checker.performCheck()
	assert.Equal(t, UnstableConnectionCheckInterval, next, "the check keeps the unstable cadence")
	assert.False(t, onSteady)

	require.Eventually(t, func() bool {
		after, exists := snapshotClientState(m, config.ID)
		return exists &&
			after.State == schemas.MCPConnectionStateHealthy &&
			after.LastFailure == nil &&
			after.ConnGeneration > before.ConnGeneration
	}, 30*time.Second, 50*time.Millisecond, "the check reconnects the lost connection")
}
