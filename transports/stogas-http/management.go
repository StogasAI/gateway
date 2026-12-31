package stogashttp

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"time"
)

// Both management roles pass mTLS, but only the separate actuator key may drain.
// Targeting the complete enrolled node ID prevents a reused address from receiving
// an operation intended for its previous guest.
func (s *Server) drain(ctx *requestContext) {
	if ctx.request.TLS == nil || clientKey(*ctx.request.TLS) != s.config.DrainClientKey {
		s.writeJSON(ctx, http.StatusForbidden, map[string]string{"error": "forbidden"})
		return
	}
	var command struct {
		NodeID string `json:"node_id"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(ctx.writer, ctx.request.Body, 1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&command); err != nil {
		s.writeJSON(ctx, http.StatusBadRequest, map[string]string{"error": "invalid_command"})
		return
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF || ctx.request.URL.RawQuery != "" {
		s.writeJSON(ctx, http.StatusBadRequest, map[string]string{"error": "invalid_command"})
		return
	}
	if s.secure == nil || s.sessionNodeID == "" || command.NodeID != s.sessionNodeID {
		s.writeJSON(ctx, http.StatusConflict, map[string]string{"error": "node_mismatch"})
		return
	}
	// Leave before acknowledging. Duplicate commands are harmless.
	s.requests.leave()
	s.secure.Drain()
	s.writeJSON(ctx, http.StatusAccepted, map[string]string{"node_id": s.sessionNodeID, "status": "draining"})
}

// Operator drain leaves private diagnostics and readiness alive until the host
// stops this instance. Admitted provider work still owns its normal deadline.
//
// The listener stays open until every encryption session has expired, so each
// request sent on one gets an authenticated refusal rather than a proxy error.
// Meanwhile the gateway serves what comes over the connections that it already
// has, and each answer ends its connection. A client that sends nothing until
// serverIdleTimeout has given its connection up. Closing idle connections at
// once, as nginx and HAProxy do, would lose the requests that are on their way,
// and most HTTP clients repeat no POST.
func (s *Server) drainPublic() {
	s.requests.leave()
	ctx, cancel := context.WithTimeout(context.Background(), guestShutdownHardCap)
	defer cancel()
	poll := time.NewTicker(time.Second)
	defer poll.Stop()
	for idle := time.Now().Add(serverIdleTimeout); ctx.Err() == nil; {
		sessions := s.sessions != nil && s.sessions.ExpireIdle() > 0
		if !sessions && (time.Now().After(idle) || !s.clientSockets.any()) {
			break
		}
		select {
		case <-poll.C:
		case <-ctx.Done():
		}
	}
	s.requests.close()
	if err := s.server.Shutdown(ctx); err != nil {
		_ = s.server.Close()
		slog.Warn("public drain deadline reached")
	}
}
