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
// by a cent or more names an estimate to fix. A provider's tool is bounded by no request, and a
// difference under a cent is a provider's framing on a small request.
func TestCostsBeyondTheBoundOfAHoldAreCountedApart(t *testing.T) {
	var table aboveHolds
	start := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)
	record := func(id, held, billed string, minute int, hosted ...string) {
		t.Helper()
		hold, err := ParseUSD(held)
		if err != nil {
			t.Fatal(err)
		}
		cost, err := ParseUSD(billed)
		if err != nil {
			t.Fatal(err)
		}
		table.record(&Authorization{AuthorizedBilledCostUSD: hold, RequestID: id},
			&RequestEvent{Interface: "chat", ProviderAttempts: []ProviderAttempt{{Deployment: "a"}}, RequestSettings: RequestSettings{HostedTools: hosted}},
			cost, start.Add(time.Duration(minute)*time.Minute))
	}
	record("twice", "1", "2", 0)                    // twice the hold is within the bound
	record("small", "0.001", "0.0109", 1)           // ten times the hold, and under a cent above it
	record("search", "0.1", "0.9", 2, "web_search") // a provider's tool
	record("first", "0.1", "0.2101", 3)             // over twice, by more than a cent
	record("nothing held", "0", "0.01", 4)          // a hold of nothing, passed by a cent
	record("later within", "1", "1.5", 5)           // a later request within the bound keeps the last one
	got := table.snapshot()
	if len(got) != 1 || got[0].Count != 6 || got[0].Beyond != 2 || got[0].LastBeyondRequestID != "nothing held" ||
		got[0].LastBeyondAt == nil || !got[0].LastBeyondAt.Equal(start.Add(4*time.Minute)) || got[0].LastRequestID != "later within" {
		t.Fatalf("counted %+v", got)
	}
}
