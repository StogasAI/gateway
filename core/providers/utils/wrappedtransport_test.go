package utils

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/valyala/fasthttp"
)

// refusedAddress is a local address that nothing listens on.
func refusedAddress(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	address := ln.Addr().String()
	ln.Close()
	return address
}

// A POST never goes out on a pooled connection that the upstream closed while it sat idle: the
// transport passes over it, so the request is neither lost nor left with an unknown outcome.
func TestContextTransport_PooledConnClosedWhileIdleIsPassedOver(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	var accepted, served atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			accepted.Add(1)
			go func() {
				defer conn.Close()
				httpReq, err := http.ReadRequest(bufio.NewReader(conn))
				if err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, httpReq.Body)
				served.Add(1)
				// The upstream's keep-alive ends right after its response.
				_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}")
			}()
		}
	}()

	client := ConfigureDialer(&fasthttp.Client{
		ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second,
		// Upstream's rule would send the POST again on another connection and hide the loss.
		RetryIfErr: func(*fasthttp.Request, int, error) (bool, bool) { return false, false },
	}, true)
	for i := 1; i <= 2; i++ {
		req, resp := newSilentStreamingRequest("http://" + ln.Addr().String())
		err := client.Do(req, resp)
		fasthttp.ReleaseRequest(req)
		fasthttp.ReleaseResponse(resp)
		if err != nil {
			t.Fatalf("POST %d failed: %v", i, err)
		}
		if i == 1 {
			// Let the close reach the pooled socket.
			time.Sleep(100 * time.Millisecond)
		}
	}
	if accepted.Load() != 2 || served.Load() != 2 {
		t.Fatalf("upstream accepted %d connections and served %d requests, want 2 and 2", accepted.Load(), served.Load())
	}
}

// A request that never reached the upstream says so. One that the upstream read before the
// connection died does not, and neither does one whose own context ended.
func TestContextTransport_ReportsWhetherTheRequestWasSent(t *testing.T) {
	send := func(ctx context.Context, client *fasthttp.Client, target string, body []byte) error {
		req, resp := newSilentStreamingRequest(target)
		defer fasthttp.ReleaseRequest(req)
		defer fasthttp.ReleaseResponse(resp)
		if body != nil {
			req.SetBody(body)
		}
		return DoStreamingRequest(ctx, client, req, resp)
	}
	client := ConfigureDialer(&fasthttp.Client{ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second}, true)

	if err := send(context.Background(), client, "http://"+refusedAddress(t), nil); err == nil || !RequestNotSent(err) {
		t.Errorf("refused connection: err = %v, want a NotSentError", err)
	}
	if err := send(context.Background(), client, newClosingUpstream(t).URL(), nil); err == nil || RequestNotSent(err) {
		t.Errorf("closed after the upstream read the request: err = %v, want an error that may follow a run", err)
	}

	sending, cancel := context.WithCancel(context.Background())
	defer cancel()
	// More than the socket buffers of a stalled upstream hold.
	body := make([]byte, 64<<20)
	if err := send(sending, client, "http://"+stalledUpstream(t, func(net.Conn) { cancel() }), body); !errors.Is(err, context.Canceled) || RequestNotSent(err) {
		t.Errorf("request whose context ended while it was sent: err = %v, want the context's error alone", err)
	}
	if err := send(context.Background(), client, "http://"+stalledUpstream(t, func(conn net.Conn) { conn.Close() }), body); err == nil || !RequestNotSent(err) {
		t.Errorf("connection that closed inside the request: err = %v, want a NotSentError", err)
	}

	// Go reports a dial that timed out as a deadline, which is still the transport's own failure
	// before anything was sent. The dialer takes its timeout from ReadTimeout.
	slowDial := ConfigureDialer(&fasthttp.Client{ReadTimeout: time.Nanosecond, WriteTimeout: 2 * time.Second}, true)
	if err := send(context.Background(), slowDial, "http://"+refusedAddress(t), nil); !errors.Is(err, context.DeadlineExceeded) || !RequestNotSent(err) {
		t.Errorf("dial timeout: err = %v, want a NotSentError that wraps the timeout", err)
	}
}

// stalledUpstream accepts one connection, calls read once the request's headers arrived, and reads
// nothing more, so that the client is still sending a large body.
func stalledUpstream(t *testing.T, read func(net.Conn)) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	held := make(chan struct{})
	t.Cleanup(func() {
		close(held)
		ln.Close()
	})
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
			read(conn)
		}
		<-held
	}()
	return ln.Addr().String()
}

// A wrapper that buffers a chunked body learns that the upstream cut it short, which a plain read
// reports as the end.
func TestContextTransport_ReadStrictReportsATruncatedBody(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		if _, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n")
		}
	}()
	client := ConfigureDialer(&fasthttp.Client{ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second, StreamResponseBody: true}, true)
	req, resp := newSilentStreamingRequest("http://" + ln.Addr().String())
	defer fasthttp.ReleaseRequest(req)
	defer fasthttp.ReleaseResponse(resp)
	if err := client.Do(req, resp); err != nil {
		t.Fatal(err)
	}
	body, ok := resp.BodyStream().(interface{ ReadStrict([]byte) (int, error) })
	if !ok {
		t.Fatalf("the body is %T, without ReadStrict", resp.BodyStream())
	}
	read, buffer := "", make([]byte, 16)
	for err == nil {
		var n int
		n, err = body.ReadStrict(buffer)
		read += string(buffer[:n])
	}
	if read != "hello" || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("read %q, then %v", read, err)
	}
}
