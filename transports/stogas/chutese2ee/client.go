package chutese2ee

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	providerUtils "github.com/maximhq/bifrost/core/providers/utils"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/http2health"
	"github.com/maximhq/bifrost/transports/stogas/retry"
)

const productionAPIBaseURL = "https://api.chutes.ai"

type apiClient struct {
	apiKey     string
	baseURL    *url.URL
	client     *http.Client
	ownsClient bool
}

func newAPIClient(apiKey, rawBaseURL string, requireProductionOrigin, requirePostQuantumTLS bool) (*apiClient, error) {
	if err := validateChutesAPIKey(apiKey); err != nil {
		return nil, errors.New("missing Chutes API key")
	}
	baseURL, err := url.Parse(strings.TrimRight(strings.TrimSpace(rawBaseURL), "/"))
	if err != nil || baseURL.Host == "" || baseURL.User != nil || baseURL.RawQuery != "" || baseURL.Fragment != "" {
		return nil, errors.New("invalid Chutes E2EE API base URL")
	}
	if baseURL.Path != "" && baseURL.Path != "/" {
		return nil, errors.New("invalid Chutes E2EE API base URL: path is not permitted")
	}
	if requireProductionOrigin && baseURL.String() != productionAPIBaseURL {
		return nil, errors.New("confidential Chutes E2EE traffic must use the fixed Chutes API origin")
	}
	if baseURL.Scheme != "https" && !(baseURL.Scheme == "http" && !requirePostQuantumTLS) {
		return nil, errors.New("invalid Chutes E2EE API base URL: HTTPS is required")
	}

	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS13}
	if requirePostQuantumTLS {
		tlsConfig = providerUtils.RequirePostQuantumKeyExchange(tlsConfig)
	}
	transport := &http.Transport{
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           128,
		MaxIdleConnsPerHost:    128,
		IdleConnTimeout:        30 * time.Second,
		TLSHandshakeTimeout:    10 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
		TLSClientConfig:        tlsConfig,
		HTTP2:                  http2health.Config(),
	}
	client := &http.Client{
		Transport: transport,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return errors.New("redirects are not permitted")
		},
	}
	return &apiClient{apiKey: apiKey, baseURL: baseURL, client: client, ownsClient: true}, nil
}

func (c *apiClient) withAPIKey(apiKey string) (*apiClient, error) {
	if c == nil || c.baseURL == nil || c.client == nil {
		return nil, errCredentialUnavailable
	}
	if err := validateChutesAPIKey(apiKey); err != nil {
		return nil, err
	}
	return &apiClient{
		apiKey:  apiKey,
		baseURL: c.baseURL,
		client:  c.client,
	}, nil
}

func (c *apiClient) close() {
	if c == nil {
		return
	}
	c.apiKey = ""
	if c.ownsClient && c.client != nil {
		if transport, ok := c.client.Transport.(*http.Transport); ok {
			transport.CloseIdleConnections()
		}
	}
}

func (c *apiClient) requestJSON(ctx context.Context, timeout time.Duration, method, path string, requestBody io.Reader, maximum int64, output any) (int, time.Duration, error) {
	started := time.Now()
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	reference, err := url.Parse(path)
	if err != nil || reference.IsAbs() || reference.Host != "" || !strings.HasPrefix(reference.Path, "/") {
		return 0, time.Since(started), errors.New("invalid Chutes API path")
	}
	requestURL := c.baseURL.ResolveReference(reference)
	request, err := http.NewRequestWithContext(ctx, method, requestURL.String(), requestBody)
	if err != nil {
		return 0, time.Since(started), err
	}
	request.Header.Set("Authorization", "Bearer "+c.apiKey)
	request.Header.Set("Accept", "application/json")
	if requestBody != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := c.client.Do(request)
	if err != nil {
		return 0, time.Since(started), err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, maximum+1))
	if err != nil {
		return response.StatusCode, time.Since(started), err
	}
	if int64(len(body)) > maximum {
		return response.StatusCode, time.Since(started), fmt.Errorf("%w: it is larger than %d bytes", ErrInvalidE2EEResponse, maximum)
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return response.StatusCode, time.Since(started), &retry.StatusError{
			Operation:  method + " " + path,
			StatusCode: response.StatusCode,
			RetryAfter: parseRetryAfter(response.Header.Get("Retry-After"), time.Now()),
		}
	}
	if err := json.Unmarshal(body, output); err != nil {
		return response.StatusCode, time.Since(started), fmt.Errorf("%w: %w", ErrInvalidE2EEResponse, err)
	}
	return response.StatusCode, time.Since(started), nil
}

// parseRetryAfter is the wait that a Chutes reply asks for, or 0.
func parseRetryAfter(value string, now time.Time) time.Duration {
	wait, _ := retry.After(value, now)
	return wait
}
