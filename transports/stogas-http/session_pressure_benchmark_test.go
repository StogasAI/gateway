package stogashttp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
)

// Large encrypted uploads arrive beside a customer who opens a turn with each request. The byte
// reservations of requests and sessions are the real ones. No provider, account or database work
// runs. TestFloodProbe measures floods of handshakes, setups and forged turns.
func TestSessionPressureProbe(t *testing.T) {
	input := os.Getenv("STOGAS_SESSION_PRESSURE_PROBE")
	if input == "" {
		t.Skip("opt-in pressure of large encrypted uploads")
	}
	var config struct {
		Workers      int  `json:"workers"`
		Seconds      int  `json:"seconds"`
		BodyBytes    int  `json:"body_bytes"`
		ChunkBytes   int  `json:"chunk_bytes"`
		ChunkMicros  int  `json:"chunk_micros"`
		CancelMillis int  `json:"cancel_millis"`
		Corrupt      bool `json:"corrupt"`
	}
	if err := json.Unmarshal([]byte(input), &config); err != nil || config.Seconds < 1 || config.Workers < 0 || config.BodyBytes < 1 || config.BodyBytes > channel.MaxRequestBodyBytes {
		t.Fatal("invalid pressure configuration", err)
	}
	var dispatched atomic.Uint64
	fixture := newSessionHTTPFixture(t, func(ctx *requestContext) {
		if _, err := io.Copy(io.Discard, ctx.request.Body); err != nil {
			ctx.writer.WriteHeader(400)
			return
		}
		dispatched.Add(1)
		_, _ = ctx.writer.Write(make([]byte, 4096))
	}, true)
	ready := httptest.NewServer(requestHandler(fixture.server.readiness))
	t.Cleanup(ready.Close)
	clientFor := func(index int) *http.Client {
		transport := fixture.endpoint.Client().Transport.(*http.Transport).Clone()
		transport.DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 2, byte(index/256), byte(index%256))}}).DialContext
		t.Cleanup(transport.CloseIdleConnections)
		return &http.Client{Transport: transport, Timeout: serverReadTimeout}
	}
	do := func(client *http.Client, wire []byte, reply *channeltest.Reply, pressure bool) (int, error) {
		var input io.Reader = bytes.NewReader(wire)
		ctx := context.Background()
		if pressure && config.ChunkBytes > 0 {
			input = &pressureChunkReader{input: input, size: config.ChunkBytes, delay: time.Duration(config.ChunkMicros) * time.Microsecond}
		}
		if pressure && config.CancelMillis > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, time.Duration(config.CancelMillis)*time.Millisecond)
			defer cancel()
		}
		request, err := http.NewRequestWithContext(ctx, http.MethodPost, fixture.endpoint.URL+sessionPath, input)
		if err != nil {
			return 0, err
		}
		request.Header.Set("Content-Type", sessionContentType)
		request.Header.Set(sessionNodeHeader, fixture.server.sessionNodeID)
		response, err := client.Do(request)
		if err != nil {
			return 0, err
		}
		defer response.Body.Close()
		if response.StatusCode == 200 {
			metadata, _ := readSessionResponse(t, response, reply)
			return metadata.Status, nil
		}
		_, err = io.Copy(io.Discard, response.Body)
		if response.ProtoMajor != 2 {
			return 0, fmt.Errorf("expected HTTP/2, got %s", response.Proto)
		}
		return response.StatusCode, err
	}
	const victimRate = 60
	metadata := []byte(`{"method":"POST","path":"/v1/chat/completions","headers":{"content-type":"application/json","authorization":"Bearer fixture"}}`)
	warmup, decoder := fixture.request(metadata, []byte(`{}`))
	status, body := readSessionResponse(t, fixture.post(t, warmup, true), decoder)
	if status.Status != 200 || len(body) != 4096 {
		t.Fatal("encrypted warmup failed")
	}
	victim := clientFor(0)
	attackers := make([]*http.Client, config.Workers)
	inputs, replies := make([][]byte, config.Workers), make([]*channeltest.Reply, config.Workers)
	for i := range attackers {
		attackers[i] = clientFor(i + 1)
		// Complete, independently encoded uploads reach the real receiver.
		// Only the final record may be short. Encoding is outside timing.
		inputs[i], replies[i] = fixture.request(metadata, make([]byte, config.BodyBytes))
		if config.Corrupt {
			inputs[i][len(inputs[i])-1] ^= 1
		}
	}
	var stop atomic.Bool
	var completed, invalid, capacityRejected, networkErrors, canceled atomic.Uint64
	attackSeconds := make([]float64, len(attackers))
	var workers sync.WaitGroup
	var usage syscall.Rusage
	cpu := func() float64 {
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
			t.Fatal(err)
		}
		return float64(usage.Utime.Sec+usage.Stime.Sec) + float64(usage.Utime.Usec+usage.Stime.Usec)/1e6
	}
	beforeCPU := cpu()
	dispatched.Store(0)
	start := time.Now()
	finish := start.Add(time.Duration(config.Seconds) * time.Second)
	for i := range attackers {
		workers.Go(func() {
			began := time.Now()
			status, err := do(attackers[i], inputs[i], replies[i], true)
			attackSeconds[i] = time.Since(began).Seconds()
			switch {
			case config.CancelMillis > 0 && errors.Is(err, context.DeadlineExceeded):
				canceled.Add(1)
			case err == nil && status == 200:
				completed.Add(1)
			case err == nil && status == 400:
				invalid.Add(1)
			case err == nil && status == 503:
				capacityRejected.Add(1)
			default:
				networkErrors.Add(1)
			}
		})
	}
	type sample struct {
		Second   float64 `json:"second"`
		Sessions any     `json:"sessions"`
		Memory   any     `json:"memory"`
	}
	var readiness []float64
	var snapshots []sample
	var readyErrors uint64
	workers.Go(func() {
		client := &http.Client{Timeout: 2 * time.Second}
		defer client.CloseIdleConnections()
		for n := 0; !stop.Load(); n++ {
			began := time.Now()
			response, err := client.Get(ready.URL + "/ready")
			readiness = append(readiness, float64(time.Since(began).Nanoseconds())/1e6)
			if err != nil {
				readyErrors++
			} else {
				if response.StatusCode != 204 {
					readyErrors++
				}
				_, _ = io.Copy(io.Discard, response.Body)
				response.Body.Close()
			}
			if n%10 == 0 {
				snapshots = append(snapshots, sample{time.Since(start).Seconds(), fixture.server.sessions.Diagnostics(), fixture.server.memory.diagnostics()})
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	defer func() { stop.Store(true); workers.Wait() }()
	var latencies []float64
	outcomes := map[int]int{}
	for i := 0; time.Now().Before(finish); i++ {
		if delay := time.Until(start.Add(time.Duration(i) * time.Second / victimRate)); delay > 0 {
			time.Sleep(delay)
		}
		// Encoded when it is sent, after the reply to the one before, so each opens a turn.
		wire, reply := fixture.request(metadata, []byte(`{}`))
		began := time.Now()
		status, err := do(victim, wire, reply, false)
		if err != nil {
			t.Fatal("victim network failure", err)
		}
		latencies = append(latencies, float64(time.Since(began).Nanoseconds())/1e6)
		outcomes[status]++
		if status != 200 && status != 400 && status != 503 {
			t.Fatal("unexpected victim status", status)
		}
	}
	stop.Store(true)
	workers.Wait()
	usedCPU := cpu() - beforeCPU
	if completed.Load()+canceled.Load()+invalid.Load() != uint64(config.Workers) {
		t.Error("uploads did not finish", completed.Load(), canceled.Load(), invalid.Load())
	}
	if networkErrors.Load() != 0 || dispatched.Load() != uint64(outcomes[200])+completed.Load() {
		t.Error("unexpected dispatch or transport failure", networkErrors.Load(), dispatched.Load(), outcomes)
	}
	stats := func(values []float64) map[string]any {
		slices.Sort(values)
		return map[string]any{"count": len(values), "p50_ms": values[(len(values)*50+99)/100-1], "p99_ms": values[(len(values)*99+99)/100-1], "max_ms": values[len(values)-1]}
	}
	result := map[string]any{
		"config": config, "elapsed_seconds": time.Since(start).Seconds(), "cpu_seconds": usedCPU, "max_rss_kib": usage.Maxrss,
		"uploads_completed": completed.Load(), "corrupt_rejected": invalid.Load(), "capacity_rejected": capacityRejected.Load(),
		"network_errors": networkErrors.Load(), "canceled": canceled.Load(), "upload_seconds": attackSeconds,
		"victim_outcomes": outcomes, "victim_latency": stats(latencies), "readiness": stats(readiness), "readiness_errors": readyErrors,
		"sessions": fixture.server.sessions.Diagnostics(), "memory": fixture.server.memory.diagnostics(), "timeline": snapshots,
	}
	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("SESSION_PRESSURE_PROBE=%s\n", encoded)
}

type pressureChunkReader struct {
	input io.Reader
	size  int
	delay time.Duration
}

func (r *pressureChunkReader) Read(output []byte) (int, error) {
	if r.delay > 0 {
		time.Sleep(r.delay)
	}
	return r.input.Read(output[:min(len(output), r.size)])
}
