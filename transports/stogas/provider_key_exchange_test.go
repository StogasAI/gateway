package stogas

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	bifrost "github.com/maximhq/bifrost/core"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/providerio"
	"github.com/valyala/fasthttp"
)

// keyExchangeServer is a provider that offers only the given TLS 1.3 groups, with the network
// settings of a confidential gateway that trusts its certificate.
func keyExchangeServer(t *testing.T, groups []tls.CurveID, handler http.HandlerFunc) (string, schemas.NetworkConfig) {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: groups}
	server.StartTLS()
	t.Cleanup(server.Close)
	network := newProviderConfig(server.URL, true, true).NetworkConfig
	network.CACertPEM = schemas.NewSecretVar(string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	return server.URL, network
}

// A confidential gateway sends a call only over the key exchange that the catalog states for the
// call's route: a post-quantum hybrid where the route states postQuantumTls, and a hybrid or
// P-384 where it does not. No call rests on a 256-bit curve alone, and a call that names no route
// requires a hybrid.
func TestAConfidentialGatewayRefusesAKeyExchangeBelowTheRoutesRule(t *testing.T) {
	type call struct {
		name        string
		postQuantum *bool
		sent        bool
	}
	yes, no := true, false
	for _, server := range []struct {
		name   string
		groups []tls.CurveID
		calls  []call
	}{
		{"a host with a post-quantum hybrid", []tls.CurveID{tls.X25519MLKEM768, tls.CurveP384, tls.X25519}, []call{
			{"a route that states it", &yes, true}, {"a route that does not", &no, true}, {"no route", nil, true},
		}},
		{"a host with P-384 and no hybrid", []tls.CurveID{tls.CurveP384, tls.X25519}, []call{
			{"a route that states it", &yes, false}, {"a route that does not", &no, true}, {"no route", nil, false},
		}},
		{"a host with 256-bit curves only", []tls.CurveID{tls.X25519, tls.CurveP256}, []call{
			{"a route that states it", &yes, false}, {"a route that does not", &no, false}, {"no route", nil, false},
		}},
	} {
		var served atomic.Int64
		url, network := keyExchangeServer(t, server.groups, func(w http.ResponseWriter, _ *http.Request) {
			served.Add(1)
			_, _ = io.WriteString(w, "ok")
		})
		transport := &keyExchangeTransport{newProviderClients(network, true)}
		for _, test := range server.calls {
			t.Run(server.name+", "+test.name, func(t *testing.T) {
				before := served.Load()
				ctx := schemas.NewBifrostContext(t.Context(), schemas.NoDeadline)
				if test.postQuantum != nil {
					providerio.SetKeyExchange(ctx, *test.postQuantum)
				}
				request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
				defer fasthttp.ReleaseRequest(request)
				defer fasthttp.ReleaseResponse(response)
				request.SetRequestURI(url)
				err := transport.DoRequestWithContext(ctx, request, response)
				if sent := err == nil && string(response.Body()) == "ok"; sent != test.sent || served.Load()-before != map[bool]int64{true: 1}[test.sent] {
					t.Fatalf("sent = %t (%v), served %d, want sent %t", sent, err, served.Load()-before, test.sent)
				}
			})
		}
	}
}

// A gateway that is not confidential, or runs in local development, requires no key exchange,
// and its one client serves every route.
func TestAGatewayOutsideConfidentialProductionRequiresNoKeyExchange(t *testing.T) {
	var served atomic.Int64
	url, network := keyExchangeServer(t, []tls.CurveID{tls.X25519}, func(http.ResponseWriter, *http.Request) { served.Add(1) })
	clients := newProviderClients(network, false)
	if clients.PostQuantum != clients.HybridOrP384 {
		t.Fatal("two clients without a key exchange rule")
	}
	request, response := fasthttp.AcquireRequest(), fasthttp.AcquireResponse()
	defer fasthttp.ReleaseRequest(request)
	defer fasthttp.ReleaseResponse(response)
	request.SetRequestURI(url)
	if err := (&keyExchangeTransport{clients}).DoRequestWithContext(t.Context(), request, response); err != nil || served.Load() != 1 {
		t.Fatalf("served %d: %v", served.Load(), err)
	}
}

// The rule that the gateway sets on a provider call reaches the transport through core, for a
// buffered reply and for a stream, and a stream's first bytes arrive before the provider ends it.
func TestCorePassesARoutesKeyExchangeToItsCall(t *testing.T) {
	release := make(chan struct{})
	var served atomic.Int64
	url, network := keyExchangeServer(t, []tls.CurveID{tls.CurveP384}, func(w http.ResponseWriter, request *http.Request) {
		served.Add(1)
		if request.Header.Get("Accept") != "text/event-stream" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"id":"msg_1","type":"message","role":"assistant","model":"claude-haiku-5-5","content":[{"type":"text","text":"hello"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_1\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-haiku-5-5\",\"content\":[],\"usage\":{\"input_tokens\":1,\"output_tokens\":0}}}\n\n"+
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello\"}}\n\n")
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-request.Context().Done():
		}
		_, _ = io.WriteString(w, "event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":1}}\n\n"+
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	})
	config := newProviderConfig(url, true, true)
	config.NetworkConfig.CACertPEM = network.CACertPEM
	config.NetworkConfig.Transport = &keyExchangeTransport{newProviderClients(config.NetworkConfig, true)}
	client, err := bifrost.Init(t.Context(), schemas.BifrostConfig{
		Account: &account{
			keys: map[schemas.ModelProvider]schemas.Key{schemas.Anthropic: {
				ID: "test", Name: "test", Value: *schemas.NewSecretVar("test-key"),
				Models: schemas.WhiteList{"*"}, Weight: 1, Enabled: schemas.Ptr(true),
			}},
			providerConfigs: map[schemas.ModelProvider]schemas.ProviderConfig{schemas.Anthropic: config},
		},
		InitialPoolSize: 1,
		Logger:          bifrost.NewDefaultLogger(schemas.LogLevelError),
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Shutdown)
	chat := &schemas.BifrostChatRequest{
		Provider: schemas.Anthropic, Model: "claude-haiku-5-5",
		Input:  []schemas.ChatMessage{{Role: schemas.ChatMessageRoleUser, Content: &schemas.ChatMessageContent{ContentStr: schemas.Ptr("hi")}}},
		Params: &schemas.ChatParameters{MaxCompletionTokens: schemas.Ptr(16)},
	}
	call := func(postQuantum bool) (*schemas.BifrostContext, context.CancelFunc) {
		ctx, cancel := schemas.NewBifrostContextWithTimeout(t.Context(), 20*time.Second)
		providerio.SetKeyExchange(ctx, postQuantum)
		return ctx, cancel
	}

	ctx, cancel := call(true)
	_, failure := client.ChatCompletionRequest(ctx, chat)
	cancel()
	if failure == nil || served.Load() != 0 {
		t.Fatalf("a route that states postQuantumTls reached a host without a hybrid: served %d", served.Load())
	}
	ctx, cancel = call(false)
	response, failure := client.ChatCompletionRequest(ctx, chat)
	cancel()
	if failure != nil || len(response.Choices) != 1 || served.Load() != 1 {
		t.Fatalf("a route without postQuantumTls: %+v, served %d", failure, served.Load())
	}

	ctx, cancel = call(true)
	_, failure = client.ChatCompletionStreamRequest(ctx, chat)
	cancel()
	if failure == nil || served.Load() != 1 {
		t.Fatalf("a stream on a route that states postQuantumTls reached a host without a hybrid: served %d", served.Load())
	}
	ctx, cancel = call(false)
	defer cancel()
	stream, failure := client.ChatCompletionStreamRequest(ctx, chat)
	if failure != nil {
		t.Fatalf("stream: %+v", failure.Error)
	}
	var text string
	for chunk := range stream {
		if chunk.BifrostError != nil {
			t.Fatalf("stream: %+v", chunk.BifrostError.Error)
		}
		if response := chunk.BifrostChatResponse; response != nil && len(response.Choices) == 1 && response.Choices[0].ChatStreamResponseChoice != nil {
			if delta := response.Choices[0].ChatStreamResponseChoice.Delta; delta != nil && delta.Content != nil && *delta.Content == "hello" {
				// The provider holds the stream open until its first text arrived here.
				text = *delta.Content
				close(release)
			}
		}
	}
	if text != "hello" {
		t.Fatal("the stream's text did not arrive while the provider held the stream open")
	}
}

// A confidential gateway's two clients of a provider differ only in the key exchange. Core's own
// client of each provider, which sends nothing, requires a hybrid.
func TestConfidentialProviderClientsDifferOnlyInTheKeyExchange(t *testing.T) {
	config := newProviderConfig("https://provider.example", false, true)
	if !config.NetworkConfig.RequirePostQuantumTLS {
		t.Fatal("core's own client would take a classical key exchange")
	}
	clients := config.NetworkConfig.Transport.(*keyExchangeTransport).clients
	for name, test := range map[string]struct {
		client *fasthttp.Client
		groups []tls.CurveID
	}{
		"post-quantum":    {clients.PostQuantum, providerUtils.PostQuantumKeyExchanges},
		"hybrid or P-384": {clients.HybridOrP384, providerUtils.HybridOrP384KeyExchanges},
	} {
		config := test.client.TLSConfig
		if config == nil || config.MinVersion != tls.VersionTLS13 || !slices.Equal(config.CurvePreferences, test.groups) {
			t.Fatalf("%s client TLS = %#v", name, config)
		}
	}
	if a, b := clients.PostQuantum, clients.HybridOrP384; a == b || a.MaxConnsPerHost != b.MaxConnsPerHost || a.ReadTimeout != b.ReadTimeout || a.MaxResponseBodySize != b.MaxResponseBodySize {
		t.Fatal("the two clients differ in more than the key exchange")
	}
}
