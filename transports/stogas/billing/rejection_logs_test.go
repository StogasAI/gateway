package billing

import (
	"encoding/json"
	"fmt"
	"maps"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func rejectionFixture() RejectionInput {
	return RejectionInput{
		Claims:    &APIKeyClaims{KeyID: uuid.Must(uuid.NewV7()).String(), OrganizationID: uuid.Must(uuid.NewV7()).String(), ResponsibleID: uuid.Must(uuid.NewV7()).String()},
		RequestID: uuid.Must(uuid.NewV7()).String(), RequestType: "chat_completion",
		Code: "insufficient_balance", StatusCode: 402, CreatedAt: time.Now().UTC().Truncate(time.Second), GatewayVersion: "dev", ClientCountry: "US",
	}
}

// rejectionRows returns every rejection the database received, in order.
func rejectionRows(db *fakeSettlementDatabase) []json.RawMessage {
	var rows []json.RawMessage
	for _, call := range db.recorded() {
		rows = append(rows, call.rejections...)
	}
	return rows
}

func TestRejectionLogsCountConcurrentRequestsAndKeepKeysReasonsAndWindowsSeparate(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	input := rejectionFixture()
	// A future minute stays open until the drain, whenever the sender ticks.
	input.CreatedAt = input.CreatedAt.Add(time.Hour).Truncate(rejectionLogWindow)
	// Each request has its own models, user agent, trace and skipped candidate,
	// which only its own row keeps, so they never split a group.
	requests := make([]RejectionInput, 100)
	traces, skipped := make(map[string]string, len(requests)), make(map[string]string, len(requests))
	for i := range requests {
		request := input
		request.RequestID = uuid.Must(uuid.NewV7()).String()
		request.CreatedAt = input.CreatedAt.Add(time.Duration(i) * time.Millisecond)
		request.TraceID = fmt.Sprintf("%032x", i+1)
		request.RequestedModels, request.UserAgent = []string{"model-" + request.TraceID}, "client/"+request.TraceID
		request.SkippedCandidates = []SkippedCandidate{{Deployment: request.TraceID, EventError: EventError{Code: "upstream_timeout", Status: 504}}}
		requests[i], traces[request.RequestID] = request, request.TraceID
		skipped[request.RequestID] = `{"deployment":"` + request.TraceID + `","byok":null,"code":"upstream_timeout","status":504}`
	}
	var callers sync.WaitGroup
	for _, request := range requests {
		callers.Go(func() { service.RecordRejection(request, nil) })
	}
	callers.Wait()
	other := input
	other.Code, other.StatusCode = "key_rate_limited", 429
	service.RecordRejection(other, nil)
	other = rejectionFixture()
	service.RecordRejection(other, nil)
	other = input
	other.CreatedAt = input.CreatedAt.Add(rejectionLogWindow)
	other.RequestID = uuid.Must(uuid.NewV7()).String()
	service.RecordRejection(other, nil)
	// A request that lacked encryption keys groups apart, so each group names the keys it lacked.
	missing := input
	missing.RequestID = uuid.Must(uuid.NewV7()).String()
	missing.MissingEncryptionKeyIDs = []string{strings.Repeat("a", 128)}
	service.RecordRejection(missing, nil)
	// A client in another country groups apart, so each row's country holds for all of its requests.
	abroad := input
	abroad.RequestID = uuid.Must(uuid.NewV7()).String()
	abroad.ClientCountry = "DE"
	service.RecordRejection(abroad, nil)
	drainSettlements(t, service)
	rows := rejectionRows(db)
	if len(rows) != rejectionLogIndividualLimit+6 {
		t.Fatalf("stored %d rows, want first individual rejections, repeats, and five other groups", len(rows))
	}
	var total uint32
	for _, raw := range rows {
		var row RequestEvent
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		// A count has none of them, and a stored row always holds each list.
		wantTrace, wantSkipped := `"trace_id":""`, `"skipped_candidates":[]`
		wantModels, wantAgent := `"requested_models":[]`, `"user_agent":""`
		if trace := traces[row.RequestID]; row.RequestCount == 1 && trace != "" {
			wantTrace, wantSkipped = `"trace_id":"`+trace+`"`, `"skipped_candidates":[`+skipped[row.RequestID]+`]`
			wantModels, wantAgent = `"requested_models":["model-`+trace+`"]`, `"user_agent":"client/`+trace+`"`
		}
		wantKeys := `"encryption_key_ids":[],"missing_encryption_key_ids":[]`
		if row.RequestID == missing.RequestID {
			wantKeys = `"encryption_key_ids":[],"missing_encryption_key_ids":["` + strings.Repeat("a", 128) + `"]`
		}
		for _, want := range []string{wantTrace, wantSkipped, wantModels, wantAgent, wantKeys, `"report_only_rules":[]`} {
			if !strings.Contains(string(raw), want) {
				t.Fatalf("rejection row %s lacks %s", raw, want)
			}
		}
		if want := map[bool]string{true: "DE", false: "US"}[row.RequestID == abroad.RequestID]; row.ClientCountry != want {
			t.Fatalf("rejection row %s names the country %q, want %q", raw, row.ClientCountry, want)
		}
		total += row.RequestCount
		if row.RequestCount == 100-rejectionLogIndividualLimit {
			if row.CreatedAt < input.CreatedAt.Format("2006-01-02T15:04:05.000Z") || row.LastRequestAt > input.CreatedAt.Add(99*time.Millisecond).Format("2006-01-02T15:04:05.000Z") || row.CreatedAt > row.LastRequestAt {
				t.Fatalf("incorrect first/last timestamps: %s %s", row.CreatedAt, row.LastRequestAt)
			}
		}
		if len(row.ProviderAttempts) != 0 || row.Usage.BilledCostUSD != "0" {
			t.Fatalf("rejection became billable: %+v", row)
		}
	}
	if total != 105 {
		t.Fatalf("count = %d, want 105", total)
	}
	if got := service.Diagnostics().RejectionLogs; got.RecordedRequests != 105 || got.StoredRequests != 105 || got.PendingGroups != 0 || got.DroppedRequests != 0 || got.OldestPendingAt != nil {
		t.Fatalf("diagnostics: %+v", got)
	}
}

func TestRejectionLogsKeepFirstRequestsIndividualAndBoundDeliveryBatches(t *testing.T) {
	type savedRow struct {
		ID    string `json:"request_id"`
		Count uint32 `json:"request_count"`
		First string `json:"created_at"`
		Last  string `json:"last_request_at"`
	}
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	want := map[string]savedRow{}
	var total uint64
	// Enough distinct keys to cross the batch limit, including both sides of
	// the grouping threshold and a large burst. Every saved ID is predictable.
	counts := []int{1, rejectionLogIndividualLimit, rejectionLogIndividualLimit + 1, rejectionLogIndividualLimit + 2, 100}
	for range rejectionLogBatchSize / rejectionLogIndividualLimit {
		counts = append(counts, rejectionLogIndividualLimit)
	}
	for _, count := range counts {
		input := rejectionFixture()
		input.CreatedAt = input.CreatedAt.Add(time.Hour)
		var repeat savedRow
		for i := range count {
			copy := input
			copy.RequestID = uuid.Must(uuid.NewV7()).String()
			copy.CreatedAt = input.CreatedAt.Add(time.Duration(i) * time.Millisecond)
			stamp := copy.CreatedAt.Format("2006-01-02T15:04:05.000Z")
			if i < rejectionLogIndividualLimit {
				want[copy.RequestID] = savedRow{copy.RequestID, 1, stamp, stamp}
			} else {
				if repeat.Count == 0 {
					repeat.ID, repeat.First = copy.RequestID, stamp
				}
				repeat.Count++
				repeat.Last = stamp
			}
			if kept := service.RecordRejection(copy, nil); kept != (i < rejectionLogIndividualLimit) {
				t.Fatalf("rejection %d kept a row of its own: %v", i, kept)
			}
			total++
		}
		if repeat.Count > 0 {
			want[repeat.ID] = repeat
		}
	}
	before := service.Diagnostics().RejectionLogs
	if before.PendingGroups != len(counts) || before.OldestPendingAt != nil && before.OldestPendingAt.After(time.Now()) {
		t.Fatalf("pending age must use queue arrival, not the request timestamp: %+v", before)
	}
	drainSettlements(t, service)
	for _, call := range db.recorded() {
		if len(call.rejections) > rejectionLogBatchSize {
			t.Fatalf("settlement call exceeds its rejection limit: %d", len(call.rejections))
		}
	}
	rows := rejectionRows(db)
	if len(rows) != len(want) {
		t.Fatalf("stored %d rows, want %d", len(rows), len(want))
	}
	for _, raw := range rows {
		var row savedRow
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		if expected, ok := want[row.ID]; !ok || expected != row {
			t.Fatalf("unexpected row: %+v, want %+v", row, expected)
		}
		delete(want, row.ID)
	}
	if got := service.Diagnostics().RejectionLogs; got.StoredRequests != total || got.RecordedRequests != total || got.DroppedRequests != 0 || got.OldestPendingAt != nil {
		t.Fatalf("delivery accounting: %+v", got)
	}
}

// A deleted key's rejections reach no settlement call and take no place in
// the signed log. A key that PostgreSQL holds and refuses keeps its rows.
func TestRejectionsOfKeysThatPostgreSQLDoesNotHoldAreNotRecorded(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	unknown, held := rejectionFixture(), rejectionFixture()
	for _, input := range []*RejectionInput{&unknown, &held} {
		input.Code, input.StatusCode = ErrInvalidAPIKey.Code, ErrInvalidAPIKey.statusCode
	}
	service.noteUnknownKey(unknownKeyResult, unknown.Claims.KeyID)
	service.noteUnknownKey("invalid_key", held.Claims.KeyID)
	if service.RecordRejection(unknown, nil) {
		t.Fatal("a key that PostgreSQL does not hold kept a rejection row")
	}
	if !service.RecordRejection(held, nil) {
		t.Fatal("a refused key that PostgreSQL holds kept no rejection row")
	}
	drainSettlements(t, service)
	rows := rejectionRows(db)
	if len(rows) != 1 || !strings.Contains(string(rows[0]), held.Claims.KeyID) {
		t.Fatalf("settled rejections = %s", rows)
	}
	if got := service.Diagnostics().RejectionLogs; got.RecordedRequests != 1 || got.StoredRequests != 1 || got.DroppedRequests != 0 {
		t.Fatalf("diagnostics: %+v", got)
	}
	// PostgreSQL answers for the key again when memory stops repeating its refusal.
	if service.unknownKeys.get(unknown.Claims.KeyID, nil, time.Now().Add(refusedAPIKeyDuration)) != nil {
		t.Fatal("a key stayed unknown after its refusal ended")
	}
}

func TestRejectionLogsNeverAcceptSuccessfulRequests(t *testing.T) {
	service := &Service{}
	input := rejectionFixture()
	for status := 200; status < 400; status++ {
		input.StatusCode = status
		if service.RecordRejection(input, nil) {
			t.Fatalf("status %d kept a rejection row", status)
		}
	}
	service.Close()
	if got := service.Diagnostics().RejectionLogs; got.RecordedRequests != 0 || got.PendingGroups != 0 {
		t.Fatalf("successful requests entered rejection grouping: %+v", got)
	}
}

// A batch whose connection broke may have committed. It runs again unchanged:
// analytics keeps one row per request ID, so a repeat stores nothing new.
func TestRejectionLogsFlushWhenTrafficStopsAndRetryTheSameBatchUntilStored(t *testing.T) {
	var calls atomic.Int32
	failing := make(chan struct{})
	recovered := make(chan struct{})
	db := newFakeSettlementDatabase(t, func(call settlementCall) settlementReply {
		switch calls.Add(1) {
		case 1:
			return settlementReply{drop: true}
		case 2:
			close(failing)
			<-recovered
		}
		return settleAll(call)
	})
	service := db.service
	service.RecordRejection(rejectionFixture(), nil)
	select {
	case <-failing:
	case <-time.After(5 * time.Second):
		t.Fatal("quiet rejection was not flushed and retried")
	}
	if got := service.Diagnostics().RejectionLogs; got.OldestPendingAt == nil || got.PendingGroups != 1 {
		t.Fatalf("failed delivery lost its pending age: %+v", got)
	}
	if !service.FinalizationReady() {
		t.Fatal("failed rejection delivery closed inference admission")
	}
	close(recovered)
	drainSettlements(t, service)
	recorded := db.recorded()
	if len(recorded) != 2 || recorded[0].arrays != recorded[1].arrays {
		t.Fatalf("retry changed the batch: %+v", recorded)
	}
	if got := service.Diagnostics().RejectionLogs; got.StoredRequests != 1 || got.DroppedRequests != 0 || got.PendingGroups != 0 || got.OldestPendingAt != nil {
		t.Fatalf("recovery did not store the retained rejection: %+v", got)
	}
}

func TestRejectionLogsNameInterfaceAndStream(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	for i, requestType := range []string{"chat_completion", "chat_completion_stream", "responses", "responses_stream", "chat_completion_request"} {
		input := rejectionFixture()
		input.CreatedAt = time.Now().Add(time.Hour).Truncate(rejectionLogWindow).Add(time.Duration(i) * rejectionLogWindow)
		input.RequestType = requestType
		service.RecordRejection(input, nil)
	}
	got := map[string]int{}
	service.rejectionLogs.mu.Lock()
	for _, row := range service.rejectionLogs.groups {
		got[fmt.Sprint(row.Interface, " ", row.Stream)]++
	}
	service.rejectionLogs.mu.Unlock()
	want := map[string]int{"chat_completions false": 1, "chat_completions true": 1, "responses false": 2, "responses true": 1}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("rejection interfaces = %v, want %v", got, want)
	}
}

func TestRejectionLogsBoundMemoryAndDiscardUntrustedLabels(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	input := rejectionFixture()
	input.CreatedAt = time.Now().Add(time.Hour).Truncate(rejectionLogWindow)
	input.Code, input.RequestType = "untrusted-provider-message", "untrusted-client-path"
	service.RecordRejection(input, nil)
	service.rejectionLogs.mu.Lock()
	for _, row := range service.rejectionLogs.groups {
		encoded, _ := json.Marshal(row)
		if strings.Contains(string(encoded), "untrusted") || row.Interface != "responses" || row.Stream || row.GatewayError == nil || row.GatewayError.Code != "insufficient_balance" {
			t.Errorf("untrusted labels escaped: %s", encoded)
		}
	}
	service.rejectionLogs.mu.Unlock()
	// A key's groups in one minute differ by error, request shape or the
	// encryption keys that requests lacked.
	for i := 1; i <= rejectionLogPerKeyCapacity; i++ {
		copy := input
		copy.EncryptionKeyIDs = []string{fmt.Sprint(i)}
		if kept := service.RecordRejection(copy, nil); kept != (i < rejectionLogPerKeyCapacity) {
			t.Fatalf("group %d of one key kept a row: %v", i, kept)
		}
	}
	if got := service.Diagnostics().RejectionLogs; got.PendingGroups != rejectionLogPerKeyCapacity || got.DroppedRequests != 1 {
		t.Fatalf("per-key cap: %+v", got)
	}
	for i := rejectionLogPerKeyCapacity; i <= rejectionLogCapacity; i++ {
		copy := input
		claims := *input.Claims
		claims.KeyID, claims.OrganizationID = uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
		copy.Claims = &claims
		service.RecordRejection(copy, nil)
	}
	if got := service.Diagnostics().RejectionLogs; got.PendingGroups != rejectionLogCapacity || got.DroppedRequests != 2 {
		t.Fatalf("process cap: %+v", got)
	}
	drainSettlements(t, service)
	if service.RecordRejection(input, nil) {
		t.Fatal("a closed buffer kept a rejection row")
	}
	if got := service.Diagnostics().RejectionLogs; got.PendingGroups != 0 || got.DroppedRequests != 3 || got.StoredRequests != got.RecordedRequests-3 {
		t.Fatalf("shutdown loss accounting: %+v", got)
	}
}

// An organization with many keys keeps the exact count of every key's first
// group, while only its first groups send individual rows and its further
// groups share less room.
func TestRejectionLogsKeepEveryKeysFirstGroupAndBoundFurtherGroups(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	input := rejectionFixture()
	input.CreatedAt = time.Now().Add(time.Hour).Truncate(rejectionLogWindow)
	keys := make([]RejectionInput, 300)
	for key := range keys {
		copy := input
		claims := *input.Claims
		claims.KeyID = uuid.Must(uuid.NewV7()).String()
		copy.Claims = &claims
		keys[key] = copy
		for range 2 {
			copy.RequestID = uuid.Must(uuid.NewV7()).String()
			if kept := service.RecordRejection(copy, nil); kept != (key < rejectionLogIndividualGroups) {
				t.Fatalf("key %d kept a row: %v", key, kept)
			}
		}
	}
	for key := range rejectionLogFurtherPerOrganization + 1 {
		further := keys[key]
		further.RequestID = uuid.Must(uuid.NewV7()).String()
		further.Code, further.StatusCode = "key_rate_limited", 429
		service.RecordRejection(further, nil)
	}
	if got := service.Diagnostics().RejectionLogs; got.PendingGroups != len(keys)+rejectionLogFurtherPerOrganization || got.DroppedRequests != 1 {
		t.Fatalf("organization bounds: %+v", got)
	}
	drainSettlements(t, service)
	type kind struct {
		code  string
		count uint32
	}
	got := map[kind]int{}
	for _, raw := range rejectionRows(db) {
		var row RequestEvent
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		got[kind{row.GatewayError.Code, row.RequestCount}]++
	}
	// Past the organization's individual allowance, a group's first rejection
	// joins its count.
	want := map[kind]int{
		{"insufficient_balance", 1}: 2 * rejectionLogIndividualGroups,
		{"insufficient_balance", 2}: len(keys) - rejectionLogIndividualGroups,
		{"key_rate_limited", 1}:     rejectionLogFurtherPerOrganization,
	}
	if !maps.Equal(got, want) {
		t.Fatalf("rows by code and count: %v, want %v", got, want)
	}
}

// Organizations whose further groups fill the gateway's room never take
// another key's first group: only further groups are dropped.
func TestRejectionLogsKeepFirstGroupsWhenFurtherGroupsAreFull(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	input := rejectionFixture()
	input.CreatedAt = time.Now().Add(time.Hour).Truncate(rejectionLogWindow)
	for range rejectionLogFurtherCapacity / rejectionLogFurtherPerOrganization {
		organization := *input.Claims
		organization.OrganizationID = uuid.Must(uuid.NewV7()).String()
		for further := 0; further < rejectionLogFurtherPerOrganization; {
			claims := organization
			claims.KeyID = uuid.Must(uuid.NewV7()).String()
			for group := 0; group < rejectionLogPerKeyCapacity && further < rejectionLogFurtherPerOrganization; group++ {
				copy := input
				copy.Claims = &claims
				copy.EncryptionKeyIDs = []string{fmt.Sprint(group)}
				service.RecordRejection(copy, nil)
				if group > 0 {
					further++
				}
			}
		}
	}
	if got := service.Diagnostics().RejectionLogs; got.DroppedRequests != 0 {
		t.Fatalf("filling further groups dropped rejections: %+v", got)
	}
	newcomer := rejectionFixture()
	newcomer.CreatedAt = input.CreatedAt
	if !service.RecordRejection(newcomer, nil) {
		t.Fatal("a key's first group was not kept")
	}
	newcomer.RequestID = uuid.Must(uuid.NewV7()).String()
	newcomer.Code, newcomer.StatusCode = "key_rate_limited", 429
	if service.RecordRejection(newcomer, nil) {
		t.Fatal("a further group past the gateway's room was kept")
	}
	if got := service.Diagnostics().RejectionLogs; got.DroppedRequests != 1 {
		t.Fatalf("got %+v, want only the further group dropped", got)
	}
}

func TestRejectionGroupsKeepDifferentPolicyVersionsSeparate(t *testing.T) {
	s := newFakeSettlementDatabase(t, settleAll).service
	// A future window stays open until the end of the test.
	at := time.Now().Add(time.Hour)
	for i := 1; i <= 2; i++ {
		s.RecordRejection(RejectionInput{Claims: &APIKeyClaims{KeyID: "key"}, RequestID: fmt.Sprint(i), Code: "policy_denied", StatusCode: 403, CreatedAt: at, PolicyVersions: &LoggedPolicyVersions{
			{Scope: "organization", ID: "org", Revision: i, SHA512: strings.Repeat(fmt.Sprint(i), 128)},
			{Scope: "key", ID: "key", Revision: i, SHA512: strings.Repeat(fmt.Sprint(i), 128)},
		}}, nil)
	}
	s.rejectionLogs.mu.Lock()
	defer s.rejectionLogs.mu.Unlock()
	if len(s.rejectionLogs.groups) != 2 {
		t.Fatal("different saved policies were counted as one rejection group")
	}
}

// A rejection's row says how the request proved its key, and names the member
// whose dashboard session sent it, as the row of an admitted request does, so
// requests that differ in either never share a count.
func TestRejectionGroupsKeepEachWayOfProvingTheKeyApart(t *testing.T) {
	s := newFakeSettlementDatabase(t, settleAll).service
	input := rejectionFixture()
	input.CreatedAt = time.Now().Add(time.Hour).Truncate(rejectionLogWindow)
	identity, other := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
	actor, colleague := uuid.Must(uuid.NewV7()).String(), uuid.Must(uuid.NewV7()).String()
	session := uuid.Must(uuid.NewV7()).String()
	for _, token := range []*TokenCredential{
		nil, nil,
		{KeyID: input.Claims.KeyID, WorkloadIdentityID: identity, WorkloadIssuer: "https://gitlab.com"},
		{KeyID: input.Claims.KeyID, WorkloadIdentityID: identity, WorkloadIssuer: "https://gitlab.com"},
		{KeyID: input.Claims.KeyID, WorkloadIdentityID: other, WorkloadIssuer: "https://gitlab.com"},
		{KeyID: input.Claims.KeyID, ActorUserID: actor, SessionID: session},
		{KeyID: input.Claims.KeyID, ActorUserID: colleague, SessionID: session},
	} {
		copy := input
		copy.RequestID, copy.Token = uuid.Must(uuid.NewV7()).String(), token
		s.RecordRejection(copy, nil)
	}
	type row struct{ member, authentication, identity string }
	got := map[row]int{}
	s.rejectionLogs.mu.Lock()
	for _, group := range s.rejectionLogs.groups {
		got[row{group.MemberID, group.Authentication, group.WorkloadIdentityID}]++
	}
	s.rejectionLogs.mu.Unlock()
	owner := input.Claims.ResponsibleID
	want := map[row]int{
		{owner, "secret", ""}:         1,
		{owner, "workload", identity}: 1,
		{owner, "workload", other}:    1,
		{actor, "dashboard", ""}:      1,
		{colleague, "dashboard", ""}:  1,
	}
	if !maps.Equal(got, want) {
		t.Fatalf("rejection groups %v, want %v", got, want)
	}
}

// A repeating rejection adds its individual rows at once and one count when
// its minute ends, whatever the traffic within the minute.
func TestRejectionLogsSendIndividualRowsAtOnceAndCountsWhenTheMinuteEnds(t *testing.T) {
	service := &Service{}
	b := &service.rejectionLogs
	// Existing maps keep RecordRejection from starting the sender, so the test
	// takes each batch itself.
	b.allocate()
	input := rejectionFixture()
	record := func(at time.Time) {
		copy := input
		copy.RequestID, copy.CreatedAt = uuid.Must(uuid.NewV7()).String(), at
		service.RecordRejection(copy, nil)
	}
	settled := func() { b.pendingAt, b.pendingGroups = time.Time{}, 0 }
	stamp := func(at time.Time) string { return at.Format("2006-01-02T15:04:05.000Z") }

	minute := time.Now().UTC().Add(time.Hour).Truncate(rejectionLogWindow)
	for i := range rejectionLogIndividualLimit + 2 {
		record(minute.Add(time.Duration(i) * time.Second))
	}
	if got := b.snapshot(); got.OldestPendingAt == nil || got.OldestPendingAt.After(time.Now()) {
		t.Fatalf("waiting individual rows must report their arrival: %+v", got)
	}
	if batch, _ := service.nextBatch(minute.Add(10*time.Second), false); len(batch) != rejectionLogIndividualLimit {
		t.Fatalf("sent %d rows inside the minute, want the %d individual rows", len(batch), rejectionLogIndividualLimit)
	}
	settled()
	record(minute.Add(30 * time.Second))
	if got := b.snapshot(); got.OldestPendingAt != nil || got.PendingGroups != 1 {
		t.Fatalf("a count inside its minute must not look delayed: %+v", got)
	}
	if batch, _ := service.nextBatch(minute.Add(59*time.Second), false); len(batch) != 0 {
		t.Fatalf("sent %d rows before the minute ended", len(batch))
	}
	batch, _ := service.nextBatch(minute.Add(rejectionLogWindow), false)
	if len(batch) != 1 || batch[0].RequestCount != 3 || batch[0].CreatedAt != stamp(minute.Add(5*time.Second)) || batch[0].LastRequestAt != stamp(minute.Add(30*time.Second)) {
		t.Fatalf("count row: %+v", batch)
	}
	settled()
	if len(b.groups) != 0 || len(b.perKey) != 0 {
		t.Fatal("an ended group kept its place")
	}

	// A rejection for a minute that has already ended ages from its arrival.
	started := time.Now()
	past := started.UTC().Add(-time.Hour).Truncate(rejectionLogWindow)
	for range rejectionLogIndividualLimit + 1 {
		record(past)
	}
	if got := b.snapshot(); got.OldestPendingAt == nil || got.OldestPendingAt.Before(started) {
		t.Fatalf("a late rejection must age from its arrival, not its minute: %+v", got)
	}
	if batch, _ := service.nextBatch(time.Now(), false); len(batch) != rejectionLogIndividualLimit+1 {
		t.Fatalf("an ended minute sent %d rows, want its individual rows and count together", len(batch))
	}
}

// exportLog records how each rejection's export ended, by request ID.
type exportLog struct {
	t         *testing.T
	mu        sync.Mutex
	rows      map[string]RequestEvent
	discarded map[string]bool
}

func newExportLog(t *testing.T) *exportLog {
	return &exportLog{t: t, rows: map[string]RequestEvent{}, discarded: map[string]bool{}}
}

func (l *exportLog) export(id string) RejectionExport { return &loggedExport{l, id} }

func (l *exportLog) counts() (sent, discarded int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.rows), len(l.discarded)
}

type loggedExport struct {
	log *exportLog
	id  string
}

func (e *loggedExport) Finish(row RequestEvent) { e.end(&row) }
func (e *loggedExport) Discard()                { e.end(nil) }

func (e *loggedExport) end(row *RequestEvent) {
	e.log.mu.Lock()
	defer e.log.mu.Unlock()
	if _, sent := e.log.rows[e.id]; sent || e.log.discarded[e.id] {
		e.log.t.Errorf("the export of %s ended twice", e.id)
	}
	if row == nil {
		e.log.discarded[e.id] = true
	} else {
		e.log.rows[e.id] = *row
	}
}

// Each export leaves with the row that holds its rejection: a row of its own
// at once, and the first repeat's with the count, exactly as the request log
// stores them. Other repeats' and dropped rejections' exports are discarded,
// so exports never outnumber rows.
func TestRejectionExportsLeaveWithTheRowsThatHoldThem(t *testing.T) {
	db := newFakeSettlementDatabase(t, settleAll)
	service := db.service
	exports := newExportLog(t)
	input := rejectionFixture()
	// A future minute keeps the counts open until the drain.
	input.CreatedAt = time.Now().UTC().Add(time.Hour).Truncate(rejectionLogWindow)
	record := func(input RejectionInput, export bool) string {
		input.RequestID = uuid.Must(uuid.NewV7()).String()
		var held RejectionExport
		if export {
			held = exports.export(input.RequestID)
		}
		service.RecordRejection(input, held)
		return input.RequestID
	}
	var ids []string
	for i := range rejectionLogIndividualLimit + 3 {
		repeat := input
		repeat.CreatedAt = input.CreatedAt.Add(time.Duration(i) * time.Second)
		// The fifth has no export, so one fewer own row leaves.
		ids = append(ids, record(repeat, i != rejectionLogIndividualLimit-1))
	}
	if sent, discarded := exports.counts(); sent != rejectionLogIndividualLimit-1 || discarded != 2 {
		t.Fatalf("%d exports left and %d were discarded, want the own rows' and the later repeats'", sent, discarded)
	}
	// A count's export is its first repeat's, so a count whose first repeat
	// has none sends none, even when a later repeat has one.
	other := rejectionFixture()
	other.CreatedAt = input.CreatedAt
	var later string
	for i := range rejectionLogIndividualLimit + 2 {
		later = record(other, i == rejectionLogIndividualLimit+1)
	}
	// Past the organization's individual allowance, the first rejection is
	// already a repeat, so its export leaves with the count.
	crowded := rejectionFixture()
	crowded.CreatedAt = input.CreatedAt
	for range rejectionLogIndividualGroups {
		group := crowded
		group.Code, group.StatusCode = "key_rate_limited", 429
		claims := *crowded.Claims
		claims.KeyID = uuid.Must(uuid.NewV7()).String()
		group.Claims = &claims
		record(group, false)
	}
	late := record(crowded, true)
	record(crowded, true)
	// A key past its cap drops the rejection and its export.
	full := input
	for i := 1; i < rejectionLogPerKeyCapacity; i++ {
		full.EncryptionKeyIDs = []string{fmt.Sprint(i)}
		record(full, false)
	}
	full.EncryptionKeyIDs = []string{"past the cap"}
	dropped := record(full, true)

	drainSettlements(t, service)
	if id := record(input, true); !exports.discarded[id] {
		t.Fatal("a closed buffer must discard the export")
	}
	stored := map[string]RequestEvent{}
	for _, raw := range rejectionRows(db) {
		var row RequestEvent
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		stored[row.RequestID] = row
	}
	for id, row := range exports.rows {
		exported, _ := json.Marshal(row)
		saved, _ := json.Marshal(stored[id])
		if string(exported) != string(saved) {
			t.Errorf("the export of %s differs from its row:\n%s\n%s", id, exported, saved)
		}
	}
	count := exports.rows[ids[rejectionLogIndividualLimit]]
	if count.RequestCount != 3 || count.CreatedAt != input.CreatedAt.Add(rejectionLogIndividualLimit*time.Second).Format("2006-01-02T15:04:05.000Z") {
		t.Fatalf("count export: %+v", count)
	}
	for _, id := range ids[rejectionLogIndividualLimit+1:] {
		if !exports.discarded[id] {
			t.Fatalf("a later repeat's export of %s was not discarded", id)
		}
	}
	if row, ok := exports.rows[late]; !ok || row.RequestCount != 2 {
		t.Fatalf("the crowded organization's count export: %+v", row)
	}
	if !exports.discarded[dropped] || !exports.discarded[later] {
		t.Fatal("the exports of a dropped rejection and a later repeat must be discarded")
	}
	// Four rows of their own and two counts.
	if len(exports.rows) != rejectionLogIndividualLimit-1+2 {
		t.Fatalf("%d exports left", len(exports.rows))
	}
}

// A count's export leaves when its minute ends, with the row that settlement
// receives, and not before.
func TestRejectionCountExportsLeaveWhenTheMinuteEnds(t *testing.T) {
	service := &Service{}
	b := &service.rejectionLogs
	// Existing maps keep RecordRejection from starting the sender.
	b.allocate()
	exports := newExportLog(t)
	input := rejectionFixture()
	minute := time.Now().UTC().Add(time.Hour).Truncate(rejectionLogWindow)
	var first string
	for i := range rejectionLogIndividualLimit + 2 {
		repeat := input
		repeat.RequestID, repeat.CreatedAt = uuid.Must(uuid.NewV7()).String(), minute.Add(time.Duration(i)*time.Second)
		if i == rejectionLogIndividualLimit {
			first = repeat.RequestID
		}
		service.RecordRejection(repeat, exports.export(repeat.RequestID))
	}
	if batch, held := service.nextBatch(minute.Add(30*time.Second), false); len(batch) != rejectionLogIndividualLimit || len(held) != 0 {
		t.Fatalf("inside the minute: %d rows and %d count exports", len(batch), len(held))
	}
	batch, held := service.nextBatch(minute.Add(rejectionLogWindow), false)
	if len(batch) != 1 || len(held) != 1 || held[0].row.RequestID != first || held[0].row.RequestCount != 2 {
		t.Fatalf("at the minute's end: %+v and %+v", batch, held)
	}
	exported, _ := json.Marshal(held[0].row)
	settled, _ := json.Marshal(batch[0])
	if string(exported) != string(settled) {
		t.Fatalf("the count export differs from its row:\n%s\n%s", exported, settled)
	}
}

// Closing sends every count's export at once, before the rows are stored,
// so that they leave before the exporter closes.
func TestClosingRejectionLogsSendsCountExportsAtOnce(t *testing.T) {
	stored := make(chan struct{})
	db := newFakeSettlementDatabase(t, func(call settlementCall) settlementReply {
		<-stored
		return settleAll(call)
	})
	service := db.service
	exports := newExportLog(t)
	input := rejectionFixture()
	input.CreatedAt = time.Now().UTC().Add(time.Hour).Truncate(rejectionLogWindow)
	var first string
	for i := range rejectionLogIndividualLimit + 2 {
		repeat := input
		repeat.RequestID = uuid.Must(uuid.NewV7()).String()
		if i == rejectionLogIndividualLimit {
			first = repeat.RequestID
		}
		service.RecordRejection(repeat, exports.export(repeat.RequestID))
	}
	service.CloseRejectionLogs()
	exports.mu.Lock()
	count, ok := exports.rows[first]
	exports.mu.Unlock()
	if !ok || count.RequestCount != 2 {
		t.Fatalf("closing did not send the count's export: %+v", count)
	}
	close(stored)
	drainSettlements(t, service)
	if sent, discarded := exports.counts(); sent != rejectionLogIndividualLimit+1 || discarded != 1 {
		t.Fatalf("%d exports left and %d were discarded", sent, discarded)
	}
}
