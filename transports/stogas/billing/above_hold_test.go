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
	if got := table.snapshot(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("counted %+v, want %+v", got, want)
	}
	// A full table drops the deployment that was counted longest ago.
	for index := range aboveHoldEntries - 1 {
		record(fmt.Sprintf("c%02d", index), "1", "2", 10+index)
	}
	got := table.snapshot()
	if len(got) != aboveHoldEntries || got[0].Deployment != "b" || got[1].Deployment != "c00" {
		t.Fatalf("kept %d entries, first %+v", len(got), got[:2])
	}
}
