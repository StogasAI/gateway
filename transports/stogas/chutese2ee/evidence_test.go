package chutese2ee

import (
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// chutesEvidenceFixture is one evidence read of Amazon-FMR/Ergo-TEE on December 18, 2026, while
// Chutes rolled out guest release 1.6.0: an instance on 1.6.0, whose quote binds its workload and
// the evidence of its GPUs and four NVSwitches, and one on an older release. It holds both
// instances' discovery entries without their tickets, and Chutes' measurement and image digest
// lists of that time.
type chutesEvidenceFixture struct {
	ChuteID      string            `json:"chute_id"`
	Nonce        string            `json:"nonce"`
	Measurements []json.RawMessage `json:"measurements"`
	ImageDigests json.RawMessage   `json:"image_digests"`
	Instances    []struct {
		Listing  discoveredInstance `json:"listing"`
		Evidence instanceEvidence   `json:"evidence"`
	} `json:"instances"`
}

func readChutesEvidenceFixture(t *testing.T) chutesEvidenceFixture {
	t.Helper()
	file, err := os.Open("testdata/chutes-evidence.json.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	var fixture chutesEvidenceFixture
	if err := json.NewDecoder(reader).Decode(&fixture); err != nil || len(fixture.Instances) != 2 {
		t.Fatalf("read the evidence fixture: %d instances, %v", len(fixture.Instances), err)
	}
	return fixture
}

// relabeledPolicyForTest is the fixture's measurement list with change applied to the records
// whose registers are those of measurement.
func relabeledPolicyForTest(t *testing.T, records []json.RawMessage, measurement *measurementPolicy, change func(map[string]any)) policySnapshot {
	t.Helper()
	registers := measurement.registers()
	relabeled := make([]json.RawMessage, 0, len(records))
	for _, raw := range records {
		var record map[string]any
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		matches := true
		for index, name := range []string{"mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"} {
			value, _ := record[name].(string)
			matches = matches && strings.EqualFold(value, registers[index])
		}
		if matches {
			change(record)
		}
		encoded, err := json.Marshal(record)
		if err != nil {
			t.Fatal(err)
		}
		relabeled = append(relabeled, encoded)
	}
	return supportedMeasurements(relabeled)
}

// Real quotes from both guest layouts bind what the gateway expects: the nonce and the
// instance's key on both, and from release 1.6.0 also the image digest, the chute, the launch
// config and the exact GPU and NVSwitch evidence. The measurement decides which layout a quote
// must use, so evidence that leaves the workload out of a 1.6.0 quote, or names one for an older
// release, fails.
func TestEvidenceBindsTheWorkloadFromGuestRelease160(t *testing.T) {
	fixture := readChutesEvidenceFixture(t)
	policy := supportedMeasurements(fixture.Measurements)
	if policy.Skipped != 0 {
		t.Fatalf("the gateway skips %d of the fixture's measurement records", policy.Skipped)
	}
	bound, platform := fixture.Instances[0], fixture.Instances[1]

	checked, err := checkEvidence(bound.Evidence, fixture.ChuteID, bound.Listing, fixture.Nonce, &policy)
	if err != nil {
		t.Fatalf("check the 1.6.0 instance: %v", err)
	}
	if !checked.measurement.BindsWorkload || checked.measurement.Version != "1.6.0" || checked.workload == nil ||
		checked.workload.ChuteID != fixture.ChuteID || checked.workload.ConfigID != bound.Listing.ConfigID ||
		len(checked.switches) != 4 || *checked.measurement.NVSwitchCount != 4 {
		t.Fatalf("the 1.6.0 instance proved %#v under %#v", checked.workload, checked.measurement)
	}
	older, err := checkEvidence(platform.Evidence, fixture.ChuteID, platform.Listing, fixture.Nonce, &policy)
	if err != nil {
		t.Fatalf("check the older instance: %v", err)
	}
	if older.measurement.BindsWorkload || older.workload != nil || older.switches != nil {
		t.Fatalf("the older instance proved %#v under %#v", older.workload, older.measurement)
	}

	// The digest that the quote binds is the one that Chutes published for the instance's version.
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, _ *http.Request) {
		_, _ = response.Write(fixture.ImageDigests)
	}))
	defer server.Close()
	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	images := &imageDigests{api: api, ctx: context.Background()}
	if err := images.check(context.Background(), fixture.ChuteID, bound.Listing.Version, checked.workload.ImageDigest); err != nil {
		t.Fatalf("check the published image digest: %v", err)
	}

	otherListing := bound.Listing
	otherListing.ConfigID = platform.Listing.ConfigID
	withoutConfig := bound.Listing
	withoutConfig.ConfigID = ""
	otherKey := bound.Listing
	otherKey.PublicKey = platform.Listing.PublicKey
	amd := bound.Evidence
	amd.TEEType = "snp"
	otherNonce := strings.Repeat("0", len(fixture.Nonce))
	downgraded := relabeledPolicyForTest(t, fixture.Measurements, checked.measurement, func(record map[string]any) {
		record["version"] = "1.5.0"
	})
	upgraded := relabeledPolicyForTest(t, fixture.Measurements, older.measurement, func(record map[string]any) {
		record["version"] = "1.6.0"
		record["nvswitch_count"] = 0
	})
	moreSwitches := relabeledPolicyForTest(t, fixture.Measurements, checked.measurement, func(record map[string]any) {
		record["nvswitch_count"] = 8
	})
	for name, test := range map[string]struct {
		evidence instanceEvidence
		chuteID  string
		listing  discoveredInstance
		nonce    string
		policy   policySnapshot
		want     error
	}{
		"another chute":           {bound.Evidence, "00000000-0000-0000-0000-000000000000", bound.Listing, fixture.Nonce, policy, ErrAttestationFailed},
		"another launch config":   {bound.Evidence, fixture.ChuteID, otherListing, fixture.Nonce, policy, ErrAttestationFailed},
		"no listed launch config": {bound.Evidence, fixture.ChuteID, withoutConfig, fixture.Nonce, policy, ErrAttestationFailed},
		"another key":             {bound.Evidence, fixture.ChuteID, otherKey, fixture.Nonce, policy, ErrAttestationFailed},
		"another nonce":           {bound.Evidence, fixture.ChuteID, bound.Listing, otherNonce, policy, ErrAttestationFailed},
		"an older key's nonce":    {platform.Evidence, fixture.ChuteID, platform.Listing, otherNonce, policy, ErrAttestationFailed},
		"an AMD instance":         {amd, fixture.ChuteID, bound.Listing, fixture.Nonce, policy, ErrAttestationFailed},
		"workload under 1.5.0":    {bound.Evidence, fixture.ChuteID, bound.Listing, fixture.Nonce, downgraded, ErrAttestationFailed},
		"no workload under 1.6.0": {platform.Evidence, fixture.ChuteID, platform.Listing, fixture.Nonce, upgraded, ErrAttestationFailed},
		"fewer NVSwitches than the host class": {
			bound.Evidence, fixture.ChuteID, bound.Listing, fixture.Nonce, moreSwitches, ErrGPUAttestationFailed,
		},
	} {
		if _, err := checkEvidence(test.evidence, test.chuteID, test.listing, test.nonce, &test.policy); !errors.Is(err, test.want) {
			t.Errorf("%s: %v, want %v", name, err, test.want)
		}
	}
}

// An instance's operator writes the evidence, so a quote that is cut short or that names a length
// beyond its end must fail that instance and nothing else: the check runs outside any request, where
// a panic would stop the whole gateway.
func TestDamagedQuotesFailTheirInstanceAlone(t *testing.T) {
	fixture := readChutesEvidenceFixture(t)
	policy := supportedMeasurements(fixture.Measurements)
	instance := fixture.Instances[0]
	quote, err := base64.StdEncoding.DecodeString(instance.Evidence.Quote)
	if err != nil {
		t.Fatal(err)
	}
	check := func(name string, damaged []byte) {
		t.Helper()
		evidence := instance.Evidence
		evidence.Quote = base64.StdEncoding.EncodeToString(damaged)
		if _, err := checkEvidence(evidence, fixture.ChuteID, instance.Listing, fixture.Nonce, &policy); !errors.Is(err, ErrAttestationFailed) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// The header, the TD's report and the lengths end long before the certificates do, so the first
	// 2 KiB hold every length field.
	for length := range min(len(quote), 2<<10) {
		check(fmt.Sprintf("the first %d bytes", length), quote[:length])
	}
	for offset := range min(len(quote), 2<<10) - 1 {
		damaged := slices.Clone(quote)
		damaged[offset], damaged[offset+1] = 0xff, 0xff
		check(fmt.Sprintf("0xffff at byte %d", offset), damaged)
	}
}

// The gateway reads Chutes' image digest list when an instance's version or digest is not in its
// copy, at most once a minute, and every page of it. A digest that Chutes publishes otherwise
// fails the instance, while a version that the list does not name yet, or a list that cannot be
// read, only delays its verification.
func TestImageDigestsAreReadOnDemandAtMostOncePerMinute(t *testing.T) {
	chute := "53acf3b1-e0a0-5a20-940e-a3972b14d68f"
	other := "05541a55-e5aa-5b4e-baaa-afe391d06f0a"
	digest := func(value byte) string { return "sha256:" + strings.Repeat(fmt.Sprintf("%02x", value), 32) }
	var mu sync.Mutex
	status := http.StatusOK
	pages := map[string]string{
		"0": fmt.Sprintf(`{"total":3,"page":0,"limit":2,"items":[
			{"chute_id":%q,"versions":[{"version":"v1","image_digest":%q}]},
			{"chute_id":"not-a-chute","versions":[{"version":"v1","image_digest":%q}]}]}`, chute, digest(1), digest(9)),
		"1": fmt.Sprintf(`{"total":3,"page":1,"limit":2,"items":[
			{"chute_id":%q,"versions":[{"version":"v1","image_digest":%q},{"version":"v2","image_digest":"sha256:short"}]}]}`,
			other, digest(3)),
	}
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		reads.Add(1)
		if request.URL.Path != imageDigestsPath || request.Header.Get("Authorization") != "Bearer managed-key" {
			t.Errorf("read %s", request.URL)
		}
		mu.Lock()
		defer mu.Unlock()
		response.WriteHeader(status)
		_, _ = response.Write([]byte(pages[request.URL.Query().Get("page")]))
	}))
	defer server.Close()
	api, err := newAPIClient("managed-key", server.URL, false, false)
	if err != nil {
		t.Fatal(err)
	}
	defer api.close()
	var observed atomic.Int32
	images := &imageDigests{api: api, ctx: context.Background(), observe: func(int, time.Duration, error) { observed.Add(1) }}
	ctx := context.Background()
	expect := func(name string, err, want error, wantReads int32) {
		t.Helper()
		if (want == nil) != (err == nil) || want != nil && !errors.Is(err, want) || reads.Load() != wantReads {
			t.Fatalf("%s: %v after %d reads, want %v after %d", name, err, reads.Load(), want, wantReads)
		}
	}

	expect("the published digest", images.check(ctx, chute, "v1", digest(1)), nil, 2)
	expect("another chute's version", images.check(ctx, other, "v1", digest(3)), nil, 2)
	expect("another digest", images.check(ctx, chute, "v1", digest(2)), ErrAttestationFailed, 2)
	expect("an unlisted version", images.check(ctx, chute, "v2", digest(2)), ErrVerifierUnavailable, 2)
	expect("an entry without a SHA-256 digest", images.check(ctx, other, "v2", "sha256:short"), ErrVerifierUnavailable, 2)
	expect("an entry without a chute ID", images.check(ctx, "not-a-chute", "v1", digest(9)), ErrVerifierUnavailable, 2)
	if observed.Load() != 2 {
		t.Fatalf("diagnostics saw %d reads", observed.Load())
	}

	// A minute later a miss reads the list again, and the version that Chutes published since then
	// matches.
	mu.Lock()
	pages["0"] = strings.Replace(pages["0"], `"versions":[{"version":"v1"`, fmt.Sprintf(`"versions":[{"version":"v2","image_digest":%q},{"version":"v1"`, digest(2)), 1)
	mu.Unlock()
	images.readAt = time.Now().Add(-imageDigestReadAfter)
	expect("a newly published version", images.check(ctx, chute, "v2", digest(2)), nil, 4)

	mu.Lock()
	status = http.StatusNotFound
	mu.Unlock()
	images.readAt = time.Now().Add(-imageDigestReadAfter)
	expect("a list that cannot be read", images.check(ctx, chute, "v3", digest(4)), ErrVerifierUnavailable, 5)
	// The copy stays, so a version that it holds still matches.
	expect("the copy after a failed read", images.check(ctx, chute, "v2", digest(2)), nil, 5)
}
