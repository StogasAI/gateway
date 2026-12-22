package runtime

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/http2health"
)

// artifactBytesPerSecond is the slowest delivery that a download waits for beyond the evidence
// timeouts, so a large file has time to arrive and a stalled origin still fails over.
const artifactBytesPerSecond = 4 << 20

// transferTime is how long size bytes take at the slowest delivery a download waits for.
func transferTime(size int64) time.Duration {
	return time.Duration(size) * time.Second / artifactBytesPerSecond
}

// evidenceOrigins are the origins that serve an environment's evidence, the network list index and
// the files that these name by digest, in the order that readers try them.
func evidenceOrigins(environment string) []string {
	switch environment {
	case "production", "prod":
		return []string{"https://evidence.stogas.ai", "https://evidence2.stogas.ai"}
	case "staging":
		return []string{"https://evidence-staging.stogas.ai", "https://evidence2-staging.stogas.ai"}
	}
	return nil
}

// newEvidenceClient requires X25519MLKEM768, the strongest group that the evidence origins
// offer (Cloudflare and CloudFront, measured December 16, 2026).
func newEvidenceClient() *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.MaxResponseHeaderBytes = 16 * 1024
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}
	transport.HTTP2 = http2health.Config()
	return &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return errors.New("evidence redirects are not permitted")
	}}
}

// Artifacts downloads the files that the evidence origins hold under their digests. It tries each
// origin in turn and returns only bytes of the stated size and digest, so an origin can withhold a
// file but never change one.
type Artifacts struct {
	client  *http.Client
	origins []string
}

// NewArtifacts reads from the evidence origins of a deployment environment. A local gateway reads
// from the one origin that its tests serve, and without one every download fails.
func NewArtifacts(environment, localOrigin string) *Artifacts {
	origins := evidenceOrigins(environment)
	if origins == nil && localOrigin != "" {
		origins = []string{localOrigin}
	}
	return &Artifacts{client: newEvidenceClient(), origins: origins}
}

// CatalogFile downloads a catalog's root or one of its parts by its SHA-512, which ties the file to
// the signature over the evidence that approves the catalog.
func (a *Artifacts) CatalogFile(ctx context.Context, digest string, size, limit int64) ([]byte, error) {
	return a.download(ctx, sha512.New(), "/catalog/blobs/sha512/", digest, ".json", size, limit)
}

// NetworkList downloads one version of a network list as gzip text. The generation that named the
// version and its SHA-256 make the name of its file.
func (a *Artifacts) NetworkList(ctx context.Context, version int64, digest string, size, limit int64) ([]byte, error) {
	if version < 1 {
		return nil, errors.New("invalid network list version")
	}
	return a.download(ctx, sha256.New(), "/network-lists/blobs/"+strconv.FormatInt(version, 10)+"-", digest, ".gz", size, limit)
}

// NetworkListIndex downloads the file that names the current version of each network list, from
// the first origin that delivers it. Unlike the files that a digest names, its contents are taken
// on that origin's word.
func (a *Artifacts) NetworkListIndex(ctx context.Context, limit int64) ([]byte, error) {
	if len(a.origins) == 0 {
		return nil, errors.New("no evidence origin is configured")
	}
	var failures []error
	for _, origin := range a.origins {
		index, err := a.fetch(ctx, origin+"/network-lists/latest.json", limit)
		if err == nil {
			return index, nil
		}
		failures = append(failures, err)
	}
	return nil, errors.Join(failures...)
}

func (a *Artifacts) download(ctx context.Context, hasher hash.Hash, prefix, digest, suffix string, size, limit int64) ([]byte, error) {
	if size < 1 || size > limit {
		return nil, errors.New("invalid artifact size")
	}
	decoded, err := hex.DecodeString(digest)
	if err != nil || len(decoded) != hasher.Size() || hex.EncodeToString(decoded) != digest {
		return nil, errors.New("invalid artifact digest")
	}
	if len(a.origins) == 0 {
		return nil, errors.New("no evidence origin is configured")
	}
	var failures []error
	for _, origin := range a.origins {
		data, err := a.fetch(ctx, origin+prefix+digest+suffix, size)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		hasher.Reset()
		hasher.Write(data)
		if int64(len(data)) != size || !bytes.Equal(hasher.Sum(nil), decoded) {
			failures = append(failures, errors.New("artifact digest differs"))
			continue
		}
		return data, nil
	}
	return nil, errors.Join(failures...)
}

func (a *Artifacts) fetch(parent context.Context, url string, limit int64) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, evidenceAttemptTimeout+transferTime(limit))
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	response, err := a.client.Do(request)
	if err != nil {
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("artifact delivery failed with HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, errors.New("artifact exceeds its size")
	}
	return data, nil
}

func (a *Artifacts) close() {
	a.client.CloseIdleConnections()
}
