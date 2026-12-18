package chutese2ee

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/retry"
	"golang.org/x/sync/singleflight"
)

const (
	// Chutes caches its image digest list for a minute, so reading it sooner finds nothing new.
	imageDigestReadAfter = time.Minute
	// On December 18, 2026 the list named 29 chutes on one page of up to 1,000.
	maximumImageDigestPages = 16
)

// imageDigests holds the registry digest of the container image that Chutes publishes for each
// version of each public chute: its current version, and every version that an instance still
// runs. A guest from release 1.6.0 binds the digest of the image that it runs into its quote. The
// gateway reads the list again only when an instance's version or digest is not in its copy, at
// most once a minute, so a chute whose image was just updated matches within a minute.
type imageDigests struct {
	api *apiClient
	// ctx ends with the attestor. A read runs under it, so a caller that gives up fails no other
	// caller that waits for the same read.
	ctx     context.Context
	observe func(status int, latency time.Duration, err error)
	mu      sync.RWMutex
	byChute map[string]map[string]string
	readAt  time.Time
	flight  singleflight.Group
}

// imageDigestPage is one page of Chutes' image digest list.
type imageDigestPage struct {
	Total int `json:"total"`
	Limit int `json:"limit"`
	Items []struct {
		ChuteID  string `json:"chute_id"`
		Versions []struct {
			Version     string `json:"version"`
			ImageDigest string `json:"image_digest"`
		} `json:"versions"`
	} `json:"items"`
}

// check accepts the digest that Chutes publishes for the instance's version of the chute. Another
// digest fails the instance. A version that the list does not name yet, as for an instance that
// started just after the chute's image changed, and a list that cannot be read say nothing about
// the instance, so its verification waits.
func (d *imageDigests) check(ctx context.Context, chuteID, version, digest string) error {
	published, listed, fresh := d.lookup(chuteID, version)
	if (!listed || published != digest) && !fresh {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case outcome := <-d.flight.DoChan("digests", func() (any, error) { return nil, d.read() }):
			if outcome.Err != nil {
				return outcome.Err
			}
		}
		published, listed, _ = d.lookup(chuteID, version)
	}
	switch {
	case !listed:
		return fmt.Errorf("%w: Chutes publishes no image digest for the instance's version of the chute", ErrVerifierUnavailable)
	case published != digest:
		return fmt.Errorf("%w: the instance runs an image other than the one that Chutes publishes for its version of the chute", ErrAttestationFailed)
	}
	return nil
}

// lookup returns the digest that the copy holds for the version of the chute, and whether the copy
// was read within the last minute.
func (d *imageDigests) lookup(chuteID, version string) (digest string, listed, fresh bool) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	digest, listed = d.byChute[chuteID][version]
	return digest, listed, !d.readAt.IsZero() && time.Since(d.readAt) < imageDigestReadAfter
}

// read replaces the copy with every page of the list. The list is an allowlist, so an entry that
// is not a canonical chute ID, a version and a SHA-256 digest is left out.
func (d *imageDigests) read() error {
	ctx, cancel := context.WithTimeout(d.ctx, attestationTimeout)
	defer cancel()
	byChute := make(map[string]map[string]string)
	for page := 0; ; page++ {
		var response imageDigestPage
		err := retry.Read(ctx, false, 5*time.Second, func() error {
			response = imageDigestPage{}
			status, latency, requestErr := d.api.requestJSON(
				ctx,
				transportTimeout,
				http.MethodGet,
				imageDigestsPath+"?page="+strconv.Itoa(page),
				nil,
				maxImageDigestBody,
				&response,
			)
			if requestErr == nil && (response.Limit < 1 || response.Total < 0) {
				requestErr = errors.New("the page has no valid size")
			}
			if d.observe != nil {
				d.observe(status, latency, requestErr)
			}
			return requestErr
		})
		if err != nil {
			return fmt.Errorf("%w: read Chutes' image digests: %w", ErrVerifierUnavailable, err)
		}
		for _, item := range response.Items {
			if !canonicalUUID(item.ChuteID) {
				continue
			}
			for _, version := range item.Versions {
				if version.Version == "" || len(version.Version) > maxWorkloadIDLength || !imageDigestPattern.MatchString(version.ImageDigest) {
					continue
				}
				if byChute[item.ChuteID] == nil {
					byChute[item.ChuteID] = make(map[string]string, len(item.Versions))
				}
				byChute[item.ChuteID][version.Version] = version.ImageDigest
			}
		}
		if len(response.Items) == 0 || (page+1)*response.Limit >= response.Total {
			break
		}
		if page+1 == maximumImageDigestPages {
			return fmt.Errorf("%w: Chutes' image digest list has more than %d pages", ErrVerifierUnavailable, maximumImageDigestPages)
		}
	}
	d.mu.Lock()
	d.byChute = byChute
	d.readAt = time.Now()
	d.mu.Unlock()
	return nil
}
