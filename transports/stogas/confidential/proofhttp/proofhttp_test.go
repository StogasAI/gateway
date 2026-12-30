package proofhttp

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/core/schemas"
	"github.com/maximhq/bifrost/transports/stogas/billing"
	"github.com/maximhq/bifrost/transports/stogas/billing/batchtest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/boottest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proof/prooftest"
	"github.com/maximhq/bifrost/transports/stogas/money"
	"github.com/maximhq/bifrost/transports/stogas/policy"
	"github.com/tidwall/gjson"
	"github.com/tidwall/sjson"
)

const testCatalogDigest = "sha512:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

// receiptService signs with the keys of a synthetic boot.
func receiptService(t *testing.T) (*Service, [64]byte, reference.PublicKey) {
	t.Helper()
	boot := boottest.Shared(t)
	digest := sha512.Sum512(boot.Document)
	service, err := New(digest, "amber-anchor-00", boot.Keys)
	if err != nil {
		t.Fatal(err)
	}
	return service, digest, boot.Public
}

func requestDigest(t *testing.T, body []byte) verifier.ContentDigest {
	t.Helper()
	digest, err := verifier.RequestDigest(body)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestReceiptSignsContentAndFinalMetadata(t *testing.T) {
	service, boot, public := receiptService(t)
	request := []byte(`{ "request" : true, "encryption_keys" : {"vault":"secret"} }`)
	input := Input{RequestDigest: requestDigest(t, request), ResponseBody: []byte(`{"response":true}`), Metadata: testMetadata(), Receipt: true}
	output, err := service.Build(context.Background(), input)
	if err != nil {
		t.Fatal(err)
	}
	var decoded proof.Object
	if err = json.Unmarshal(output.JSON, &decoded); err != nil || !reflect.DeepEqual(decoded, output.Object) {
		t.Fatal("metadata encoding differs", err)
	}
	if !prooftest.VerifyReceipt(public, decoded, boot, []byte(`{"request":true}`), input.ResponseBody) {
		t.Fatal("receipt does not verify")
	}
	// Logs and exports keep the receipt but never the salts.
	var exported map[string]json.RawMessage
	if err := json.Unmarshal(output.Export, &exported); err != nil || exported["salts"] != nil || exported["receipt"] == nil {
		t.Fatalf("export holds the salts or lacks the receipt: %s", output.Export)
	}
	input.Metadata.Usage.BilledCostUSD = "21"
	input.Metadata.Performance.TotalMS++
	other, err := service.Build(context.Background(), input)
	if err != nil || bytes.Equal(other.Object.Receipt.Signature, decoded.Receipt.Signature) || *other.Object.Salts == *decoded.Salts {
		t.Fatal("a new receipt reused a signature or salts", err)
	}
}

func TestProofKeySaltsCommitContentWithOrWithoutAReceipt(t *testing.T) {
	service, boot, public := receiptService(t)
	// The key is the bytes 0 to 31.
	salts, err := verifier.ProofSalts("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "01a2624f-4401-720f-ad6e-f2c93855ba3f")
	if err != nil {
		t.Fatal(err)
	}
	request := []byte(`{"request":true}`)
	response := []byte(`{"response":true}`)
	responseDigest, err := verifier.ResponseDigest(response)
	if err != nil {
		t.Fatal(err)
	}
	commitments, err := verifier.Commitments(&salts, requestDigest(t, request), responseDigest)
	if err != nil || len(commitments) != 2 {
		t.Fatalf("%d commitments: %v", len(commitments), err)
	}
	want := billing.ReceiptCommitments{Request: fmt.Sprintf("%x", commitments[0]), Response: fmt.Sprintf("%x", commitments[1])}
	// Without a receipt, the request's record alone carries the commitments.
	input := Input{RequestDigest: requestDigest(t, request), ResponseBody: response, Metadata: testMetadata(), Salts: &salts}
	output, err := service.Build(context.Background(), input)
	if err != nil || output.Commitments != want || output.JSON != nil || output.Export != nil {
		t.Fatalf("commitments %+v, receipt %s: %v", output.Commitments, output.JSON, err)
	}
	// With one, the receipt signs the same commitments and returns the salts that the key gives.
	input.Receipt = true
	signed, err := service.Build(context.Background(), input)
	if err != nil || signed.Commitments != want || *signed.Object.Salts != (proof.Salts{Request: fmt.Sprintf("%x", salts[0]), Response: fmt.Sprintf("%x", salts[1])}) {
		t.Fatalf("receipt commitments or salts differ from the key's: %v", err)
	}
	if !prooftest.VerifyReceipt(public, signed.Object, boot, request, response) {
		t.Fatal("receipt under a proof key's salts does not verify")
	}
	if _, err := service.Build(context.Background(), Input{RequestDigest: requestDigest(t, request), ResponseBody: response, Metadata: testMetadata()}); err == nil {
		t.Fatal("committed content without a receipt or a proof key")
	}
}

// The last event alone holds the response of a Responses stream, so the receipt and the record
// commit every event of it as well.
func TestResponsesStreamCommitsItsEvents(t *testing.T) {
	service, boot, public := receiptService(t)
	salts, err := verifier.ProofSalts("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8", "01a2624f-4401-720f-ad6e-f2c93855ba3f")
	if err != nil {
		t.Fatal(err)
	}
	request := []byte(`{"stream":true}`)
	events := []string{
		"event: response.created\ndata: {\"type\":\"response.created\",\"sequence_number\":0,\"response\":{\"id\":\"resp_1\",\"status\":\"in_progress\"}}\n\n",
		": keepalive\n\n",
		"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"sequence_number\":1,\"delta\":\"Hi\"}\n\n",
		"event: response.completed\ndata: {\"type\":\"response.completed\",\"sequence_number\":2,\"response\":{\"id\":\"resp_1\",\"status\":\"completed\"}}\n\n",
	}
	var recorded [2]billing.ReceiptCommitments
	for index, receipt := range []bool{true, false} {
		stream, err := service.NewStream(t.Context(), Input{RequestDigest: requestDigest(t, request), Metadata: testMetadata(), Receipt: receipt, Salts: &salts})
		if err != nil {
			t.Fatal(err)
		}
		for _, event := range events {
			stream.SentEvent([]byte(event))
		}
		output, err := service.FinishStream(t.Context(), stream)
		if err != nil {
			t.Fatal(err)
		}
		recorded[index] = output.Commitments
		if !receipt {
			continue
		}
		last, err := TerminalEvent([]byte(events[3]), output.JSON)
		if err != nil {
			t.Fatal(err)
		}
		digest := prooftest.ResponsesDigest(strings.Join(events[:3], "") + string(last))
		if !prooftest.VerifyDigests(public, output.Object, boot, prooftest.Digest(request), digest) ||
			output.Object.Receipt.EventsCommitment != output.Commitments.Events {
			t.Fatalf("the receipt does not cover the stream: %+v", output.Object.Receipt)
		}
		if prooftest.VerifyDigests(public, output.Object, boot, prooftest.Digest(request), digest[:64]) {
			t.Fatal("a check of the response alone passed for a check of the stream")
		}
	}
	if recorded[0] != recorded[1] || len(recorded[1].Events) != 128 {
		t.Fatalf("a receipt commits %+v, and a proof key alone %+v", recorded[0], recorded[1])
	}
}

func TestStreamSignsTheAssembledResponseAndFinalMetadataOnce(t *testing.T) {
	service, boot, public := receiptService(t)
	request := []byte(`{"stream":true}`)
	stream, err := service.NewStream(context.Background(), Input{RequestDigest: requestDigest(t, request), Metadata: testMetadata(), Receipt: true})
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Close()
	for _, event := range []string{
		"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"one\"}}]}\n\n",
		"data: {\"object\":\"chat.completion.chunk\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\" two\"}}]}\n\n",
		"data: [DONE]\n\n",
	} {
		stream.SentEvent([]byte(event))
	}
	final := testMetadata()
	final.Usage.BilledCostUSD = "21"
	stream.SetMetadata(final)
	output, err := service.FinishStream(context.Background(), stream)
	if err != nil {
		t.Fatal(err)
	}
	completion := []byte(`{"object":"chat.completion","choices":[{"index":0,"message":{"content":"one two"}}]}`)
	if output.Object.Usage.BilledCostUSD != "21" || !prooftest.VerifyReceipt(public, output.Object, boot, request, completion) {
		t.Fatal("stream signature or final metadata differs")
	}
	stream.SentEvent([]byte("late"))
	if _, err := service.FinishStream(context.Background(), stream); err == nil {
		t.Fatal("stream finalized twice")
	}
	broken, err := service.NewStream(context.Background(), Input{RequestDigest: requestDigest(t, request), Metadata: testMetadata(), Receipt: true})
	if err != nil {
		t.Fatal(err)
	}
	defer broken.Close()
	broken.SentEvent([]byte("data: not json\n\n"))
	broken.SentEvent([]byte("data: [DONE]\n\n"))
	if _, err := service.FinishStream(context.Background(), broken); err == nil {
		t.Fatal("signed a stream whose events carry no response")
	}
}

// Core decides which fields a chunk of a Chat Completions stream can have, and the receipt format needs a rule for
// each. Without one, a client that has the whole stream gets an error in place of its end.
func TestEveryFieldOfAChatChunkHasARule(t *testing.T) {
	const (
		gemini     = "from Google's OpenAI interface for Gemini, which we call natively"
		databricks = "Databricks'"
		perplexity = "Perplexity's"
	)
	unsent := map[string]string{
		"extra_fields": "the gateway keeps them", "search_results": perplexity, "videos": perplexity, "citations": perplexity,
		"choices.0.delta.audio":                      "a request can ask only for text",
		"choices.0.delta.context":                    "answers Azure's data_sources, which no request can name",
		"choices.0.delta.reasoning_details.0.format": "OpenRouter's, in what a client sends back",
		"choices.0.delta.extra_content":              gemini,
		"choices.0.delta.tool_calls.0.extra_content": gemini, "choices.0.delta.tool_calls.0.thoughtSignature": databricks,
		"choices.0.delta.tool_calls.1.extra_content": gemini, "choices.0.delta.tool_calls.1.thoughtSignature": databricks,
	}
	var chunk schemas.BifrostChatResponse
	fill(reflect.ValueOf(&chunk).Elem())
	chunk.Object = "chat.completion.chunk"
	calls := &chunk.Choices[0].Delta.ToolCalls
	*calls = append(*calls, (*calls)[0])
	(*calls)[1].Custom = nil
	full, err := json.Marshal(chunk)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	// Each part of a chunk, within what surrounds it.
	for part, around := range map[string]string{
		"":                                      `{"choices":[]}`,
		"choices.0":                             `{"choices":[{"index":0}]}`,
		"choices.0.logprobs":                    `{"choices":[{"index":0,"logprobs":{}}]}`,
		"choices.0.delta":                       `{"choices":[{"index":0,"delta":{}}]}`,
		"choices.0.delta.tool_calls.0":          `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0}]}}]}`,
		"choices.0.delta.tool_calls.0.custom":   `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0,"custom":{}}]}}]}`,
		"choices.0.delta.tool_calls.1":          `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0},{"index":1}]}}]}`,
		"choices.0.delta.tool_calls.1.function": `{"choices":[{"index":0,"delta":{"tool_calls":[{"index":0},{"index":1,"function":{}}]}}]}`,
		"choices.0.delta.reasoning_details.0":   `{"choices":[{"index":0,"delta":{"reasoning_details":[{"index":0}]}}]}`,
	} {
		fields := gjson.ParseBytes(full)
		if part != "" {
			fields = fields.Get(part)
		}
		for name, value := range fields.Map() {
			switch name {
			case "choices", "delta", "logprobs", "custom", "function", "tool_calls", "reasoning_details":
				continue // a part of its own
			}
			place := strings.TrimPrefix(part+"."+name, ".")
			seen[place] = true
			event, err := sjson.SetRaw(around, place, value.Raw)
			if err != nil {
				t.Fatal(err)
			}
			content := verifier.NewStreamContent()
			err = content.Push([]byte("data: " + event + "\n\n"))
			content.Close()
			if reason := unsent[place]; (reason == "") != (err == nil) {
				t.Errorf("%s: a receipt says %v, and the reason to send none is %q: %s", place, err, reason, event)
			}
		}
	}
	for place := range unsent {
		if !seen[place] {
			t.Errorf("no chunk has %s", place)
		}
	}
	if len(seen) < 45 {
		t.Errorf("only %d fields: %v", len(seen), seen)
	}
}

// fill gives every field of a value some content, apart from those of a reply that is no Chat Completions stream.
func fill(value reflect.Value) {
	switch kind := value.Kind(); kind {
	case reflect.Pointer:
		switch value.Type() {
		case reflect.TypeFor[*schemas.TextCompletionResponseChoice](), reflect.TypeFor[*schemas.ChatNonStreamResponseChoice](),
			reflect.TypeFor[*schemas.TextCompletionLogProb]():
			return
		}
		value.Set(reflect.New(value.Type().Elem()))
		fill(value.Elem())
	case reflect.Struct:
		for index := range value.NumField() {
			if value.Type().Field(index).Tag.Get("json") != "-" {
				fill(value.Field(index))
			}
		}
	case reflect.Slice:
		if value.Type() == reflect.TypeFor[json.RawMessage]() {
			value.SetBytes([]byte(`{"a":1}`))
			return
		}
		value.Set(reflect.MakeSlice(value.Type(), 1, 1))
		fill(value.Index(0))
	case reflect.String:
		value.SetString("x")
	default:
		if value.CanInt() {
			value.SetInt(1)
		} else if value.CanUint() {
			value.SetUint(1)
		} else if value.CanFloat() {
			value.SetFloat(1)
		}
	}
}

func TestReceiptRejectsWrongIdentityAndInvalidOrCancelledWork(t *testing.T) {
	service, boot, _ := receiptService(t)
	for _, candidate := range []struct {
		node string
		keys *verifier.NodeKeys
	}{{"amber-anchor-00", nil}, {"", boottest.Shared(t).Keys}} {
		if _, err := New(boot, candidate.node, candidate.keys); err == nil {
			t.Fatal("invalid receipt identity accepted")
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.Build(ctx, Input{}); err == nil {
		t.Fatal("cancelled receipt built")
	}
	if _, err := service.NewStream(ctx, Input{}); err == nil {
		t.Fatal("cancelled stream created")
	}
	if _, err := service.Build(context.Background(), Input{RequestDigest: requestDigest(t, []byte(`{}`)), ResponseBody: []byte(`{}`), Receipt: true}); err == nil {
		t.Fatal("invalid metadata accepted")
	}
	if _, err := (&Service{}).NewStream(context.Background(), Input{}); err == nil {
		t.Fatal("uninitialized service accepted")
	}
	var absent *Service
	if out, err := absent.Build(context.Background(), Input{}); out != nil || err != nil {
		t.Fatal("absent service is not a no-op")
	}
}

func TestReceiptLeavesRoomForMetadataAndStillBoundsTheCompleteResponseBag(t *testing.T) {
	service, boot, public := receiptService(t)
	input := Input{RequestDigest: requestDigest(t, []byte(`{}`)), ResponseBody: []byte(`{}`), Metadata: testMetadata(), Receipt: true}
	input.Metadata.ProviderAttempts[0].ProviderModel = billing.NullableString(strings.Repeat("x", 7*1024))
	output, err := service.Build(t.Context(), input)
	if err != nil {
		t.Fatal(err)
	}
	if len(output.JSON) <= 8*1024 || !prooftest.VerifyReceipt(public, output.Object, boot, []byte(`{}`), input.ResponseBody) {
		t.Fatal("post-quantum signature crowded out previously supported metadata")
	}
	input.Metadata.ProviderAttempts[0].ProviderModel = billing.NullableString(strings.Repeat("x", proof.MaxObjectBytes))
	if _, err := service.Build(t.Context(), input); err == nil {
		t.Fatal("oversized metadata accepted")
	}
}

// A response must never fail because its metadata is too large, so the caller's part of the
// largest request record must fit the bound with its receipt. The sizes are the record's own
// bounds, as billing's TestLargestRequestLogFitsTheLimit fills them. It holds the 64 meters that the
// metadata accepts.
func TestLargestMetadataFitsTheBound(t *testing.T) {
	service, _, _ := receiptService(t)
	plain := func(n int) string { return strings.Repeat("p", n) }
	usd, count, status := strings.Repeat("9", money.Precision-money.Scale)+"."+strings.Repeat("9", money.Scale), uint32(1<<32-1), 599
	metadata := proof.Metadata{
		RequestID: strings.Repeat("r", 36), CreatedAt: "2026-10-16T12:00:00.000Z", Transport: "attested_tls", CatalogVersion: new(uint64(9007199254740991)),
		PolicyVersionsSHA512: strings.Repeat("f", 128), GatewayVersion: "v" + strings.Repeat("9", 31),
		Performance: proof.Performance{TotalMS: count, GatewayUS: count, RateLimitWaitMS: count, TTFCMS: &count, TTFTMS: &count, TTFATMS: &count},
		Usage:       billing.RequestUsage{UpstreamCostUSD: usd, BilledCostUSD: usd, CacheReadSavingsUSD: &usd, CacheWriteOverheadUSD: &usd, Meters: billing.EventMeters{}},
	}
	// The data handling that billing's TestLargestRequestLogFitsTheLimit allows a call.
	companies := make([]string, 4)
	for i := range companies {
		companies[i] = fmt.Sprintf("%032d", i)
	}
	dataHandling, err := json.Marshal(map[string]any{
		"processingLocation": strings.Repeat("l", 32), "storageLocation": strings.Repeat("l", 32), "endToEndEncrypted": true,
		"retentionDays": 9007199254740991, "trainingUse": true, "zeroDataRetention": true, "tee": true, "teeVerified": true,
		"isolatedPromptCache": true, "sharedWith": companies, "certifications": append(slices.Clone(policy.Certifications), "hipaa"),
	})
	if err != nil {
		t.Fatal(err)
	}
	var droppedParams []string
	for name, canLack := range policy.RequestParams {
		if canLack {
			droppedParams = append(droppedParams, name)
		}
	}
	for range 12 {
		metadata.ProviderAttempts = append(metadata.ProviderAttempts, proof.ProviderAttempt{
			CatalogChainHash: billing.NullableString("sha512:" + strings.Repeat("f", 128)), ResolvedCatalogChainHash: billing.NullableString("sha512:" + strings.Repeat("e", 128)),
			Provider: billing.NullableString(plain(64)), Status: "context_length_exceeded", StatusCode: &status, ErrorCode: billing.NullableString(strings.Repeat("e", 48)),
			StartMS: count, LatencyMS: count, OutputObserved: true, ProviderRequestID: billing.NullableString(plain(128)), ProviderResponseID: billing.NullableString(plain(256)),
			ProviderModel: billing.NullableString(plain(128)), ProviderAttestation: map[string]string{strings.Repeat("a", 24): strings.Repeat("f", 128), strings.Repeat("b", 24): strings.Repeat("f", 128), strings.Repeat("c", 24): strings.Repeat("f", 128)},
			FinishReason: billing.NullableString(plain(128)), DroppedParams: droppedParams, DataHandling: dataHandling,
		})
	}
	// A meter's rate and amount stay under the settlement ceiling of 10^12 dollars.
	rate, metered := strings.Repeat("r", 64), strings.Repeat("9", 12)+"."+strings.Repeat("9", money.Scale)
	for i := range 64 {
		metadata.Usage.Meters[fmt.Sprintf("%064d", i)] = billing.EventMeter{Quantity: "18446744073709551615", RateKey: &rate, RateUSD: &metered, USD: &metered}
	}
	output, err := service.Build(t.Context(), Input{RequestDigest: requestDigest(t, []byte(`{}`)), ResponseBody: []byte(`{}`), Metadata: metadata, Receipt: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("largest metadata: %d of %d bytes", len(output.JSON), proof.MaxObjectBytes)
}

func testMetadata() proof.Metadata {
	ttft := uint32(4)
	return proof.Metadata{
		RequestID:      "req_1",
		CreatedAt:      "2026-08-24T12:34:56.789Z",
		CatalogVersion: new(uint64(7)),
		ProviderAttempts: []proof.ProviderAttempt{{
			CatalogChainHash: testCatalogDigest, Provider: "openai", Status: "success", StartMS: 1, LatencyMS: 15,
			DataHandling: json.RawMessage(`{"processingLocation":"US","storageLocation":"none","retentionDays":0,"trainingUse":false}`),
		}},
		Usage: billing.RequestUsage{
			Meters: map[string]proof.Meter{
				"input_tokens": billing.PricedMeter("10", "input_tokens", "2", "20"),
			},
			UpstreamCostUSD: "20", BilledCostUSD: "20",
		},
		Performance: proof.Performance{
			TotalMS: 20,
			TTFTMS:  &ttft,
		},
	}
}

// The boot's key signs a log batch over leaves that a separate checker computes from the rows,
// and signs nothing once the runtime closes.
func TestLogBatchesSignUnderTheBootKeyUntilClosed(t *testing.T) {
	service, boot, public := receiptService(t)
	if service.NodeID() != "amber-anchor-00" {
		t.Fatalf("the service names node %q", service.NodeID())
	}
	// Key order and spacing never change a leaf.
	rows := [][]byte{
		[]byte(`{"node_id":"amber-anchor-00","log_batch":{"sequence":7,"index":0},"metadata":{"b":"<&>","a":"\u00e9"}}`),
		[]byte(`{ "log_batch": {"index": 1, "sequence": 7}, "node_id": "amber-anchor-00", "usage": {"input": 0.5} }`),
	}
	leaves := make([][64]byte, len(rows))
	raw := []byte{}
	for i, row := range rows {
		leaf, err := service.LogRowLeaf(row)
		if err != nil {
			t.Fatal(err)
		}
		if want, err := batchtest.Leaf(row); err != nil || leaf != want {
			t.Fatalf("row %d has leaf %x, the checker computes %x: %v", i, leaf, want, err)
		}
		leaves[i] = leaf
		raw = append(raw, leaf[:]...)
	}
	opened := time.UnixMilli(1_790_000_000_123)
	signed, err := service.SignLogBatch(7, opened, opened.Add(time.Minute), leaves)
	if err != nil {
		t.Fatal(err)
	}
	line := append(bytes.TrimSuffix(signed, []byte("}")), `,"leaves":"`+base64.RawURLEncoding.EncodeToString(raw)+`"}`...)
	batch, err := batchtest.Verify(public, boot, line, rows...)
	if err != nil {
		t.Fatal(err)
	}
	if batch.Sequence != 7 || batch.NodeID != "amber-anchor-00" ||
		batch.OpenedAt != "2026-09-21T14:13:20.123Z" || batch.SealedAt != "2026-09-21T14:14:20.123Z" {
		t.Fatalf("the batch is %+v", batch)
	}
	service.Close()
	if _, err := service.SignLogBatch(8, opened, opened, leaves); err == nil {
		t.Fatal("the service signed after closing")
	}
}
