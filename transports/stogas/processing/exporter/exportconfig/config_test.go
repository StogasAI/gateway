package exportconfig

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/processing/webhook"
)

func sampleOf(t *testing.T, raw string) *Sample {
	t.Helper()
	var d Destination
	if err := json.Unmarshal([]byte(`{"url":"https://receiver.example/","sample":`+raw+`}`), &d); err != nil {
		t.Fatalf("sample %s: %v", raw, err)
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("sample %s: %v", raw, err)
	}
	return d.Sample
}

func TestSampleReadsOneRateOrARatePerOutcome(t *testing.T) {
	for raw, want := range map[string]Sample{
		`1`:                                      {1, 1, 1, 1, 1},
		`0.25`:                                   {0.25, 0.25, 0.25, 0.25, 0.25},
		`{"failed":1,"rejected":1}`:              {0, 1, 0, 1, 0},
		`{"success":0.1,"failed":1}`:             {0.1, 1, 0, 0, 0},
		`{"cancelled":0.5,"unknown":0.75}`:       {0, 0, 0.5, 0, 0.75},
		`{"success":1e-9}`:                       {1e-9, 0, 0, 0, 0},
		` {"success" : 1 , "failed" : 0.5 } `:    {1, 0.5, 0, 0, 0},
		`1.0`:                                    {1, 1, 1, 1, 1},
		`{"success":1,"failed":1,"cancelled":1}`: {1, 1, 1, 0, 0},
	} {
		got := sampleOf(t, raw)
		if got == nil || *got != want {
			t.Fatalf("sample %s = %v, want %v", raw, got, want)
		}
	}
	for _, raw := range []string{
		`0`, `-0.5`, `1.0000001`, `2`, `"0.5"`, `true`, `[0.5]`, `{}`, `1e999`,
		`{"failure":1}`, `{"Success":1}`, `{"success":0}`, `{"success":0,"failed":1}`, `{"success":1.5}`,
		`{"success":-1}`, `{"success":"1"}`, `{"success":null}`, `{"success":[1]}`, `{"success":{}}`,
	} {
		var d Destination
		err := json.Unmarshal([]byte(`{"url":"https://receiver.example/","sample":`+raw+`}`), &d)
		if err == nil {
			err = d.Validate()
		}
		if err == nil {
			t.Fatalf("sample %s was accepted as %v", raw, d.Sample)
		}
	}
	// The policy reader refuses null fields before this type sees them, and the type refuses
	// one that reaches it.
	var sample Sample
	if json.Unmarshal([]byte(`null`), &sample) == nil {
		t.Fatal("a null sample was accepted")
	}
}

func TestSampleWritesWhatItReads(t *testing.T) {
	for raw, want := range map[string]string{
		`0.25`:                       `0.25`,
		`{"failed":1,"rejected":1}`:  `{"failed":1,"rejected":1}`,
		`{"success":0.1,"failed":1}`: `{"failed":1,"success":0.1}`,
		// Every outcome at one rate is that rate.
		`{"success":0.5,"failed":0.5,"cancelled":0.5,"rejected":0.5,"unknown":0.5}`: `0.5`,
	} {
		encoded, err := json.Marshal(Destination{URL: "https://receiver.example/", Sample: sampleOf(t, raw)})
		if err != nil {
			t.Fatal(err)
		}
		if got := string(encoded); got != `{"url":"https://receiver.example/","sample":`+want+`}` {
			t.Fatalf("sample %s was written as %s", raw, got)
		}
		again := sampleOf(t, want)
		if *again != *sampleOf(t, raw) {
			t.Fatalf("sample %s read back as %v", raw, again)
		}
	}
	encoded, _ := json.Marshal(Destination{URL: "https://receiver.example/"})
	if string(encoded) != `{"url":"https://receiver.example/"}` {
		t.Fatalf("a destination without a sample was written as %s", encoded)
	}
}

func TestRateAndReach(t *testing.T) {
	every := Destination{}
	failures := Destination{Sample: sampleOf(t, `{"failed":1,"rejected":0.5}`)}
	for _, outcome := range Outcomes {
		if every.Rate(outcome) != 1 {
			t.Fatalf("a destination without a sample gets %v of %s", every.Rate(outcome), outcome)
		}
	}
	if every.Reach() != 1 || failures.Reach() != 1 || (Destination{Sample: sampleOf(t, `{"success":0.2,"failed":0.4}`)}).Reach() != 0.4 {
		t.Fatal("reach is the highest rate")
	}
	if failures.Rate("failed") != 1 || failures.Rate("rejected") != 0.5 || failures.Rate("success") != 0 || failures.Rate("cancelled") != 0 || failures.Rate("unknown") != 0 {
		t.Fatalf("rates = %v", failures.Sample)
	}
	// A name that is no outcome gets nothing from a destination that names outcomes.
	if failures.Rate("") != 0 || failures.Rate("FAILED") != 0 {
		t.Fatal("an unnamed outcome got records")
	}
}

// A destination that samples by session places every request of a session at the session's
// position, and a request without a session at its own.
func TestSampleBySessionPlacesEachSessionOnce(t *testing.T) {
	var bySession Destination
	if err := json.Unmarshal([]byte(`{"url":"https://receiver.example/","sample":0.1,"sampleBy":"session"}`), &bySession); err != nil || bySession.Validate() != nil {
		t.Fatalf("sampleBy session was refused: %v", err)
	}
	byRequest := Destination{URL: bySession.URL, Sample: bySession.Sample}
	for i := range 100 {
		request := fmt.Sprintf("01a14a2c-7ee1-7ad7-bbf6-%012x", i)
		if got := bySession.Position(request, "session-a"); got != Position("session-a") {
			t.Fatalf("request %d of a session has position %v, want the session's %v", i, got, Position("session-a"))
		}
		if bySession.Position(request, "") != Position(request) {
			t.Fatal("a request without a session is not placed by its own ID")
		}
		if byRequest.Position(request, "session-a") != Position(request) {
			t.Fatal("a destination that samples by request read the session")
		}
	}
	if bySession.Position("request", "session-a") == bySession.Position("request", "session-b") {
		t.Fatal("two sessions share a position")
	}
	for _, by := range []string{`"request"`, `"trace"`, `"Session"`, `" session"`, `""`, `true`, `1`, `["session"]`} {
		var d Destination
		err := json.Unmarshal([]byte(`{"url":"https://receiver.example/","sampleBy":`+by+`}`), &d)
		if err == nil && by != `""` {
			err = d.Validate()
		} else if err == nil && d.SampleBy != "" {
			t.Fatalf("an empty sampleBy read as %q", d.SampleBy)
		}
		if err == nil && by != `""` {
			t.Fatalf("sampleBy %s was accepted", by)
		}
	}
	encoded, err := json.Marshal(bySession)
	if err != nil || string(encoded) != `{"url":"https://receiver.example/","sample":0.1,"sampleBy":"session"}` {
		t.Fatalf("a destination by session writes as %s, %v", encoded, err)
	}
}

// One receiver that policies sample by request and by session keeps one destination for each,
// because the two read different positions. Duplicates that sample alike still become one.
func TestCombineKeepsOneDestinationForEachWayToSample(t *testing.T) {
	const url = "https://receiver.example/"
	rate := func(value float64) *Sample { return &Sample{value, value, value, value, value} }
	off := Content{}
	combined := Combine(
		&Config{Destinations: []Destination{{URL: url, Sample: rate(0.1), SampleBy: SampleBySession}}},
		&Config{Destinations: []Destination{{URL: url, Sample: rate(0.2), Content: &off}}},
		&Config{Destinations: []Destination{
			{URL: url, Sample: rate(0.3), SampleBy: SampleBySession, Content: &off},
			{URL: url, Sample: rate(0.05)},
			{URL: url, Headers: map[string]string{"authorization": "other"}, Sample: rate(0.5), SampleBy: SampleBySession},
		}},
	)
	if len(combined.Destinations) != 3 {
		t.Fatalf("combined = %+v", combined)
	}
	session, request, other := combined.Destinations[0], combined.Destinations[1], combined.Destinations[2]
	if session.SampleBy != SampleBySession || session.Rate("success") != 0.3 || session.ContentRate("success") != 0.1 {
		t.Fatalf("by session = %+v: want the highest rate, with bodies at the rate that sent them", session)
	}
	if request.SampleBy != "" || request.Rate("success") != 0.2 || request.ContentRate("success") != 0.05 {
		t.Fatalf("by request = %+v: want the highest rate, with bodies at the rate that sent them", request)
	}
	if session.Receiver() != request.Receiver() {
		t.Fatal("one URL, headers and format are one receiver however they sample")
	}
	if session.Receiver() == other.Receiver() || session.Receiver() == (Destination{URL: url, Format: FormatOTLPGenAI01}).Receiver() || session.Receiver() == (Destination{URL: url + "x"}).Receiver() {
		t.Fatal("other headers, another format or another URL is another receiver")
	}
	if again := Combine(combined, combined); !reflect.DeepEqual(again, combined) {
		t.Fatalf("combined twice = %+v", again)
	}
}

// The bound is that of one policy, and a fallback combines what the request before it combined.
func TestCombineKeepsTheDestinationsOfEveryPolicy(t *testing.T) {
	var first, second Config
	for n := range MaxDestinations {
		first.Destinations = append(first.Destinations, Destination{URL: "https://logs.example/" + strconv.Itoa(n)})
		second.Destinations = append(second.Destinations, Destination{URL: "https://other.example/" + strconv.Itoa(n)})
	}
	if every := Combine(&first, &second); len(every.Destinations) != 2*MaxDestinations || len(Combine(every, &first).Destinations) != 2*MaxDestinations {
		t.Errorf("two policies with %d destinations each reach %d", MaxDestinations, len(every.Destinations))
	}
}

// The positions are the first 32 bits of each ID's SHA-512, worked out apart
// from this code, so that a receiver can repeat the choice.
func TestPositionFollowsTheRequestID(t *testing.T) {
	for id, want := range map[string]float64{
		"01a14a2c-7ee1-7ad7-bbf6-4d3c4c79bfad": 1989350058.0 / (1 << 32),
		"01a14a2e-473b-7d85-a76b-9f3e43449388": 141917785.0 / (1 << 32),
		"id":                                   4038917505.0 / (1 << 32),
		"":                                     3481526581.0 / (1 << 32),
	} {
		if got := Position(id); got != want {
			t.Fatalf("Position(%q) = %v, want %v", id, got, want)
		}
	}
	// IDs spread evenly: each tenth of the range holds about a tenth of them.
	const total = 200_000
	var buckets [10]int
	for i := range total {
		position := Position(fmt.Sprintf("01a14a2c-7ee1-7ad7-bbf6-%012x", i))
		if position < 0 || position >= 1 {
			t.Fatalf("position %v is outside [0, 1)", position)
		}
		buckets[int(position*10)]++
	}
	for i, count := range buckets {
		if count < total/10*97/100 || count > total/10*103/100 {
			t.Fatalf("bucket %d holds %d of %d IDs", i, count, total)
		}
	}
}

// Content reads true, false or a share, and writes back what it read.
func TestContentReadsEveryRecordNoneOrAShare(t *testing.T) {
	for raw, want := range map[string]Content{
		`true`:                        {1, 1, 1, 1, 1},
		`false`:                       {},
		`0.25`:                        {0.25, 0.25, 0.25, 0.25, 0.25},
		`{"failed":1,"rejected":0.5}`: {0, 1, 0, 0.5, 0},
	} {
		var d Destination
		if err := json.Unmarshal([]byte(`{"url":"https://receiver.example/","content":`+raw+`}`), &d); err != nil || d.Validate() != nil || *d.Content != want {
			t.Fatalf("content %s = %v, %v", raw, d.Content, err)
		}
		encoded, err := json.Marshal(d)
		if err != nil || string(encoded) != `{"url":"https://receiver.example/","content":`+raw+`}` {
			t.Fatalf("content %s was written as %s, %v", raw, encoded, err)
		}
	}
	for _, raw := range []string{`null`, `0`, `1.5`, `"true"`, `[true]`, `{}`, `{"failure":1}`, `{"failed":0}`, `{"failed":true}`} {
		var d Destination
		if err := json.Unmarshal([]byte(`{"url":"https://receiver.example/","content":`+raw+`}`), &d); err == nil && d.Content != nil {
			t.Fatalf("content %s was accepted as %v", raw, d.Content)
		}
	}
	var content Content
	if json.Unmarshal([]byte(`null`), &content) == nil {
		t.Fatal("a null content was accepted")
	}
	// A destination gets bodies only with a record that it gets.
	d := Destination{Sample: &Sample{0.2, 1, 0, 0, 0}, Content: &Content{0.5, 0.5, 1, 0, 0}}
	for outcome, want := range map[string]float64{"success": 0.2, "failed": 0.5, "cancelled": 0, "rejected": 0, "unknown": 0, "": 0} {
		if got := d.ContentRate(outcome); got != want {
			t.Fatalf("content rate of %q = %v, want %v", outcome, got, want)
		}
	}
	if d.ContentReach() != 0.5 || (Destination{}).ContentReach() != 1 || (Destination{Content: &Content{}}).ContentReach() != 0 {
		t.Fatal("content reach is the highest rate of bodies")
	}
}

// One receiver gets a record exactly when one of the destinations that name it
// would, whatever their samples, and with bodies exactly when one that gets the
// record sends them.
func TestCombineSendsWhatAnyDuplicateSends(t *testing.T) {
	random := rand.New(rand.NewPCG(7, 19))
	randomSample := func() *Sample {
		switch random.IntN(4) {
		case 0:
			return nil
		case 1:
			rate := 1 - random.Float64()
			return &Sample{rate, rate, rate, rate, rate}
		}
		var sample Sample
		for sample == (Sample{}) {
			for i := range sample {
				if random.IntN(2) == 0 {
					sample[i] = []float64{1, 1 - random.Float64(), 0.5, 0.001}[random.IntN(4)]
				} else {
					sample[i] = 0
				}
			}
		}
		return &sample
	}
	for range 2000 {
		var configs []*Config
		var parts []Destination
		for range 1 + random.IntN(4) {
			d := Destination{URL: "https://receiver.example/", Sample: randomSample()}
			switch random.IntN(3) {
			case 0:
				d.Content = &Content{}
			case 1:
				d.Content = (*Content)(randomSample())
			}
			parts = append(parts, d)
			// Duplicates meet inside one policy and across policies.
			if len(configs) > 0 && random.IntN(2) == 0 {
				last := configs[len(configs)-1]
				last.Destinations = append(last.Destinations, d)
			} else {
				configs = append(configs, &Config{Destinations: []Destination{d}})
			}
		}
		combined := Combine(configs...)
		if len(combined.Destinations) != 1 {
			t.Fatalf("combined = %+v", combined)
		}
		merged := combined.Destinations[0]
		if merged.Validate() != nil {
			t.Fatalf("combined sample %v is not valid", merged.Sample)
		}
		for range 50 {
			position := random.Float64()
			for _, outcome := range Outcomes {
				want, wantBodies := false, false
				for _, part := range parts {
					want = want || position < part.Rate(outcome)
					wantBodies = wantBodies || position < part.ContentRate(outcome)
				}
				if got := position < merged.Rate(outcome); got != want {
					t.Fatalf("position %v, outcome %s: combined %v sends %v, parts %+v send %v", position, outcome, merged.Sample, got, parts, want)
				}
				if got := position < merged.ContentRate(outcome); got != wantBodies {
					t.Fatalf("position %v, outcome %s: combined %v sends bodies %v, parts %+v send %v", position, outcome, merged.Content, got, parts, wantBodies)
				}
			}
		}
		// Combining again changes nothing, and what it wrote reads back the same.
		again := Combine(combined, combined)
		if len(again.Destinations) != 1 || !reflect.DeepEqual(again.Destinations[0], merged) {
			t.Fatalf("combined twice = %+v", again)
		}
		encoded, err := json.Marshal(merged)
		var read Destination
		if err != nil || json.Unmarshal(encoded, &read) != nil || read.Validate() != nil {
			t.Fatalf("combined %s does not read back: %v", encoded, err)
		}
		records, bodies := merged.shares()
		readRecords, readBodies := read.shares()
		if records != readRecords || bodies != readBodies {
			t.Fatalf("combined %s read back as %v and %v, want %v and %v", encoded, readRecords, readBodies, records, bodies)
		}
	}
	// The record for every request with bodies for failures only, said as two
	// destinations, is one destination that a policy can write.
	metadata, failures := Destination{URL: "https://receiver.example/", Content: &Content{}}, Destination{URL: "https://receiver.example/", Sample: &Sample{0, 1, 0, 1, 0}}
	both := Combine(&Config{Destinations: []Destination{metadata}}, &Config{Destinations: []Destination{failures}})
	if encoded, _ := json.Marshal(both.Destinations[0]); string(encoded) != `{"url":"https://receiver.example/","content":{"failed":1,"rejected":1}}` {
		t.Fatalf("combined = %s", encoded)
	}
	// Every outcome in full is a destination without a sample, as the editor shows it.
	combined := Combine(&Config{Destinations: []Destination{
		{URL: "https://receiver.example/", Sample: &Sample{1, 1, 0, 0, 0}},
		{URL: "https://receiver.example/", Sample: &Sample{0, 0, 1, 1, 1}},
	}})
	if combined.Destinations[0].Sample != nil {
		t.Fatalf("combined = %+v", combined)
	}
	// A sample does not make another receiver: the URL and headers do.
	first := Destination{URL: "https://receiver.example/", Sample: &Sample{0.5, 0, 0, 0, 0}}
	shared := &Config{Destinations: []Destination{first}}
	Combine(shared, &Config{Destinations: []Destination{{URL: "https://receiver.example/", Sample: &Sample{0, 1, 0, 0, 0}}}})
	if first.Identity() != (Destination{URL: "https://receiver.example/"}).Identity() || *shared.Destinations[0].Sample != (Sample{0.5, 0, 0, 0, 0}) {
		t.Fatal("combining changed a policy's own destination")
	}
}

// One URL that takes three formats is three receivers, and each gets its record.
func TestEachFormatIsAReceiver(t *testing.T) {
	record := Destination{URL: "https://receiver.example/"}
	trace := Destination{URL: "https://receiver.example/", Format: FormatOTLPGenAI141}
	latest := Destination{URL: "https://receiver.example/", Format: FormatOTLPGenAI01}
	combined := Combine(&Config{Destinations: []Destination{record, latest}}, &Config{Destinations: []Destination{trace, trace}})
	if len(combined.Destinations) != 3 || record.Identity() == trace.Identity() || trace.Identity() == latest.Identity() {
		t.Fatalf("combined = %+v", combined)
	}
}

// Two signing secrets are two receivers, which get two records.
func TestASigningSecretIsPartOfTheReceiver(t *testing.T) {
	secret := func(bytes int) string {
		return webhook.SigningSecretPrefix + base64.StdEncoding.EncodeToString(make([]byte, bytes))
	}
	one := Destination{URL: "https://a.example/", SigningSecret: secret(32)}
	other := one
	other.SigningSecret = webhook.SigningSecretPrefix + base64.StdEncoding.EncodeToString([]byte("another secret of 24 bytes!!"))
	if one.Receiver() == other.Receiver() {
		t.Fatal("a signing secret is part of the receiver")
	}
	if combined := Combine(&Config{Destinations: []Destination{one}}, &Config{Destinations: []Destination{other, one}}); len(combined.Destinations) != 2 {
		t.Fatalf("combined %+v", combined)
	}
}

// A path can hold the record's ID, day and hour. The record's ID there names an object for each
// request, which the destination stores.
func TestPathPlaceholdersNameEachRequest(t *testing.T) {
	at := time.Date(2026, 12, 31, 23, 59, 59, 0, time.FixedZone("west", -5*3600))
	for raw, want := range map[string]struct {
		target string
		stores bool
	}{
		// The day and the hour are UTC's.
		"https://bucket.example/logs/{date}/{hour}/{request_id}.json?x-id=PutObject": {"https://bucket.example/logs/2027-01-01/04/req_1.json?x-id=PutObject", true},
		"https://search.example/requests-{date}/_doc":                                {"https://search.example/requests-2027-01-01/_doc", false},
		// A query keeps its text: the placeholders stand in the path alone.
		"https://receiver.example/in?name={request_id}": {"https://receiver.example/in?name={request_id}", false},
		"https://receiver.example/in":                   {"https://receiver.example/in", false},
	} {
		d := Destination{URL: raw}
		if got := d.Target("req_1", at); got != want.target || d.Stores() != want.stores {
			t.Errorf("%s: %s, stores %v", raw, got, d.Stores())
		}
	}
}

// Everything that changes what a receiver gets, or who it gets it as, makes a receiver of its own.
// A copy shares no text with the policy that it came from, and its size counts every text.
func TestReceiverIdentityAndCopies(t *testing.T) {
	base := Destination{
		URL: "https://a.example/{request_id}", Headers: map[string]string{"X-Team": "search"}, Format: FormatOTLPGenAI141,
		ResourceAttributes: map[string]string{"service.name": "bot"}, Compression: CompressionGzip,
		SigV4: &SigV4{Region: "us-east-1", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret"},
	}
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*Destination){
		"compression": func(d *Destination) { d.Compression = CompressionNone },
		"format":      func(d *Destination) { d.Format = FormatOTLPGenAI01 },
		"attributes":  func(d *Destination) { d.ResourceAttributes = map[string]string{"service.name": "other"} },
		"signature":   func(d *Destination) { d.SigV4 = nil },
		"region": func(d *Destination) {
			d.SigV4 = &SigV4{Region: "us-west-2", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret"}
		},
		"secret": func(d *Destination) {
			d.SigV4 = &SigV4{Region: "us-east-1", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "other"}
		},
		"service": func(d *Destination) {
			d.SigV4 = &SigV4{Region: "us-east-1", Service: "s3", AccessKeyID: "AKIAEXAMPLE", SecretAccessKey: "secret"}
		},
	} {
		other := base
		change(&other)
		if base.Receiver() == other.Receiver() {
			t.Errorf("%s: one receiver", name)
		}
	}
	// Traces are compressed without the setting too.
	byDefault := base
	byDefault.Compression = ""
	if base.Receiver() != byDefault.Receiver() {
		t.Error("the compression that traces have by themselves made another receiver")
	}
	sampled := base
	sampled.Sample, sampled.Content, sampled.SampleBy = &Sample{0.5, 0.5, 0.5, 0.5, 0.5}, &Content{}, SampleBySession
	if base.Receiver() != sampled.Receiver() {
		t.Error("sampling made another receiver")
	}
	copied := sampled.Clone()
	if !reflect.DeepEqual(copied, sampled) {
		t.Fatalf("copy %+v of %+v", copied, sampled)
	}
	copied.Headers["X-Team"], copied.ResourceAttributes["service.name"], copied.SigV4.SecretAccessKey = "x", "x", "x"
	copied.Sample[0], copied.Content[0] = 1, 1
	if sampled.Headers["X-Team"] != "search" || sampled.ResourceAttributes["service.name"] != "bot" || sampled.SigV4.SecretAccessKey != "secret" || sampled.Sample[0] != 0.5 || sampled.Content[0] != 0 {
		t.Fatalf("the copy shares with %+v", sampled)
	}
	texts := []string{base.URL, "X-Team", "search", "service.name", "bot", "us-east-1", "AKIAEXAMPLE", "secret"}
	if (&SigV4{}).ServiceName() != "s3" || (&SigV4{Service: "es"}).ServiceName() != "es" {
		t.Error("the service is S3 unless the destination names one")
	}
	if base.Size() != len(strings.Join(texts, "")) {
		t.Fatalf("size %d", base.Size())
	}
	signed := Destination{URL: "https://a.example/", SigningSecret: "whsec_one", PreviousSigningSecret: "whsec_previous"}
	if signed.Size() != len(signed.URL+signed.SigningSecret+signed.PreviousSigningSecret) || signed.Clone().PreviousSigningSecret != signed.PreviousSigningSecret {
		t.Fatalf("size %d, copy %+v", signed.Size(), signed.Clone())
	}
}

// A destination can redact the content of its records. Two redactions of one receiver are two destinations,
// so that no policy changes what the destination of another gets, and equal ones are one, however each
// policy writes them.
func TestARedactionBelongsToItsDestination(t *testing.T) {
	read := func(raw string) Destination {
		t.Helper()
		var d Destination
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		return d
	}
	plain := read(`{"url":"https://a.example/"}`)
	mail := read(`{"url":"https://a.example/","redaction":{"presets":["email_address","phone_number"]},"sample":0.25,"content":false}`)
	mail.Content = nil
	same := read(`{"url":"https://a.example/","redaction":{"presets":["phone_number","email_address"]},"sample":0.5}`)
	other := read(`{"url":"https://a.example/","redaction":{"presets":["phone_number"]}}`)
	if mail.Identity() != same.Identity() || !mail.RedactsAs(same) || !plain.RedactsAs(plain) {
		t.Fatal("equal redactions made two destinations")
	}
	for name, pair := range map[string][2]Destination{"none and one": {plain, mail}, "two": {mail, other}} {
		if pair[0].Identity() == pair[1].Identity() || pair[0].Receiver() == pair[1].Receiver() || pair[0].RedactsAs(pair[1]) || pair[1].RedactsAs(pair[0]) {
			t.Errorf("%s: one destination", name)
		}
	}
	combined := Combine(&Config{Destinations: []Destination{plain, mail}}, &Config{Destinations: []Destination{same, other, plain}})
	if len(combined.Destinations) != 3 {
		t.Fatalf("combined %+v", combined)
	}
	if got := combined.Destinations[1]; got.Rate("success") != 0.5 || !got.RedactsAs(mail) {
		t.Fatalf("equal destinations combined to %+v", got)
	}
	if raw, _ := json.Marshal(other); string(raw) != `{"url":"https://a.example/","redaction":{"presets":["phone_number"]}}` {
		t.Fatalf("a policy reads back as %s", raw)
	}
	if copied := mail.Clone(); copied.Redaction != mail.Redaction {
		t.Fatal("a copy lost the redaction that equal ones share")
	}
}
