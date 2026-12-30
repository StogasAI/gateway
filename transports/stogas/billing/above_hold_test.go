package billing

import (
	"fmt"
	"testing"
	"time"
)

func TestCostsAboveHoldsAreCountedByDeployment(t *testing.T) {
	usd := func(value string) *Authorization {
		held, err := ParseUSD(value)
		if err != nil {
			t.Fatal(err)
		}
		return &Authorization{AuthorizedBilledCostUSD: held, RequestID: "request-" + value}
	}
	event := func(deployment string) *RequestEvent {
		return &RequestEvent{Interface: "responses", ProviderAttempts: []ProviderAttempt{{Deployment: "first"}, {Deployment: NullableString(deployment)}}}
	}
	var table aboveHolds
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	record := func(deployment, held, billed string, minute int) {
		t.Helper()
		cost, err := ParseUSD(billed)
		if err != nil {
			t.Fatal(err)
		}
		table.record(usd(held), event(deployment), cost, start.Add(time.Duration(minute)*time.Minute))
	}
	// A cost within its hold counts nothing, and neither does a request without a hold's amount.
	record("a", "1", "1", 0)
	record("a", "1", "0.5", 0)
	table.record(&Authorization{}, event("a"), usd("1").AuthorizedBilledCostUSD, start)
	if got := table.snapshot(); len(got) != 0 {
		t.Fatalf("counted %+v", got)
	}
	record("a", "0.01", "0.015", 1)
	record("a", "0.02", "0.05", 2)
	record("b", "0", "0.01", 3)
	want := []AboveHoldDiagnostics{
		{Deployment: "a", Interface: "responses", Count: 2, LargestPercent: 250, LastAt: start.Add(2 * time.Minute), LastRequestID: "request-0.02"},
		{Deployment: "b", Interface: "responses", Count: 1, LargestPercent: aboveHoldLargestPercent, LastAt: start.Add(3 * time.Minute), LastRequestID: "request-0"},
	}
	got := table.snapshot()
	// TestCostsBeyondTheBoundOfAHoldAreCountedApart covers these.
	for index := range got {
		got[index].Beyond, got[index].LastBeyondAt, got[index].LastBeyondRequestID = 0, nil, ""
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("counted %+v, want %+v", got, want)
	}
	// A full table drops the deployment that was counted longest ago.
	for index := range aboveHoldEntries - 1 {
		record(fmt.Sprintf("c%02d", index), "1", "2", 10+index)
	}
	got = table.snapshot()
	if len(got) != aboveHoldEntries || got[0].Deployment != "b" || got[1].Deployment != "c00" {
		t.Fatalf("kept %d entries, first %+v", len(got), got[:2])
	}
}

// A request whose own fields bound its cost settles within twice its hold, so one that passes that
// by a cent or more names an estimate to fix. No request bounds a provider's tool or a file that only
// its link names, and a difference under a cent is a provider's framing on a small request.
func TestCostsBeyondTheBoundOfAHoldAreCountedApart(t *testing.T) {
	var table aboveHolds
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	for minute, request := range []struct {
		id, held, billed string
		hosted           []string
		unmeasured       bool
	}{
		{id: "twice", held: "1", billed: "2"},                                      // twice the hold is within the bound
		{id: "small", held: "0.001", billed: "0.0109"},                             // ten times the hold, and under a cent above it
		{id: "search", held: "0.1", billed: "0.9", hosted: []string{"web_search"}}, // a provider's tool
		{id: "linked file", held: "0.1", billed: "0.9", unmeasured: true},          // a file of unknown length
		{id: "first", held: "0.1", billed: "0.2101"},                               // over twice, by more than a cent
		{id: "nothing held", held: "0", billed: "0.01"},                            // a hold of nothing, passed by a cent
		{id: "later within", held: "1", billed: "1.5"},                             // within the bound, so the last one stays
	} {
		held, err := ParseUSD(request.held)
		if err != nil {
			t.Fatal(err)
		}
		billed, err := ParseUSD(request.billed)
		if err != nil {
			t.Fatal(err)
		}
		table.record(&Authorization{AuthorizedBilledCostUSD: held, RequestID: request.id, Unmeasured: request.unmeasured},
			&RequestEvent{Interface: "chat", ProviderAttempts: []ProviderAttempt{{Deployment: "a"}}, RequestParams: RequestParams{HostedTools: request.hosted}},
			billed, start.Add(time.Duration(minute)*time.Minute))
	}
	got := table.snapshot()
	if len(got) != 1 || got[0].Count != 7 || got[0].Beyond != 2 || got[0].LastBeyondRequestID != "nothing held" ||
		got[0].LastBeyondAt == nil || !got[0].LastBeyondAt.Equal(start.Add(5*time.Minute)) || got[0].LastRequestID != "later within" {
		t.Fatalf("counted %+v", got)
	}
}
