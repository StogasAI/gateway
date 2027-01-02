package stogashttp

import (
	"context"
	"math/rand/v2"
	"net/http"
	"strings"
	"sync"
	"time"

	providerutils "github.com/maximhq/bifrost/core/providers/utils"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/processing"
)

// classification has the models of a pair's policy classify the request (policy.ModelClassifier). The gateway asks
// them once the provider serves the request, so one that fails costs nothing more and the client waits for nothing.
// The record of the request waits for the answers. Each question is a request of the gateway's own, which passes
// through admission, policies, limits, provider calls and settlement like a client's.
type classification struct {
	questions []stogas.ClassifierQuestion
	// asked counts the questions without an answer. labels and requests are what came of each.
	asked    sync.WaitGroup
	labels   []map[string]string
	requests []processing.ClassifierRequest
}

// prepareClassification keeps what the models read of the request, because the pair lets go of its input before it
// calls its provider. It leaves out a model whose sample does not take this request.
func (r *providerRun) prepareClassification(pair *providerPair, resolution *catalog.ResolvedRequest) error {
	var questions []stogas.ClassifierQuestion
	for _, model := range resolution.ModelClassifiers() {
		if model.Sample == nil || rand.Float64() < *model.Sample {
			questions = append(questions, stogas.ClassifierQuestion{
				Model: model, Metadata: r.state.SentMetadata, Policy: r.sentPolicy, EncryptionKeys: r.sentEncryptionKeys,
			})
		}
	}
	if len(questions) == 0 {
		return nil
	}
	return r.work(func() error {
		transcript := resolution.Transcript()
		for i := range questions {
			questions[i].Transcript = transcript
		}
		pair.classification = &classification{questions: questions}
		return nil
	})
}

// classify asks the models of the bound pair about the request.
func (r *providerRun) classify() {
	asking := r.pair.classification
	if asking == nil {
		return
	}
	asking.labels = make([]map[string]string, len(asking.questions))
	asking.requests = make([]processing.ClassifierRequest, len(asking.questions))
	for i := range asking.questions {
		ctx := r.classifierRequest()
		asking.asked.Go(func() { asking.labels[i], asking.requests[i] = r.server.ask(ctx, &asking.questions[i]) })
	}
}

// classifierRequest is a request of the gateway's own with the key of the run's, still without its body. It counts as
// coming from where the run's request came from, so the policies that let that one in let this one in too, and its
// caller's choice of policies holds for it. It names the gateway as its application and its client.
func (r *providerRun) classifierRequest() *requestContext {
	request, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "/v1/chat/completions", nil)
	request.Header = http.Header{
		"User-Agent":       {"stogas-gateway/" + strings.TrimPrefix(stogas.GatewayVersion, "v")},
		"Stogas-App-Title": {stogas.ClassifierApp},
	}
	if accepted := r.client.request.Header.Values(acceptPoliciesHeader); len(accepted) > 0 {
		request.Header[acceptPoliciesHeader] = accepted
	}
	credential := r.credential
	credential.EncryptionKeys = nil // The body has them.
	if credential.Token != nil {
		credential.Token = new(*credential.Token) // Each request notes in it what it reads of the key.
	}
	return &requestContext{
		request: request, writer: &keptResponse{header: http.Header{}}, startedAt: time.Now(),
		credential: &credential, claims: credential.Claims, tokenCredential: credential.Token, classifies: &r.arrival,
	}
}

// ask has a model answer a question. The answer comes within the 30 seconds that policy.ForClassifier leaves a request.
func (s *Server) ask(ctx *requestContext, question *stogas.ClassifierQuestion) (labels map[string]string, asked processing.ClassifierRequest) {
	asked.Error = stogas.ClassificationFailed
	defer func() {
		if recover() != nil {
			stogas.RecordPanic("classification_panicked")
		}
		if ctx.held {
			asked.ID = ctx.requestID
		}
	}()
	body, err := question.Body()
	// What the client sent lies in the body of its request, which nothing else needs any longer.
	*question = stogas.ClassifierQuestion{Model: question.Model}
	if err != nil {
		return nil, asked
	}
	ctx.body = body
	s.inference(ctx)
	labels, asked.Error = question.Labels(ctx.writer.(*keptResponse).body)
	return labels, asked
}

// finishClassification waits for the models that classify a request which has ended, and adds their answers to its
// record. The request runs no more, so it leaves the concurrency limits first, and its times end here.
func (r *providerRun) finishClassification() {
	if r.pair == nil || r.pair.classification == nil {
		return
	}
	asking := r.pair.classification
	r.pair.classification = nil
	stogas.EndState(r.server.runtime.Billing(), r.state)
	stogas.PrepareFinalState(r.state)
	providerutils.SetPreparedRequestBody(r.pair.ctx, nil)
	r.hold()
	asking.asked.Wait()
	r.state.Classified(asking.labels, asking.requests)
}

// keptResponse keeps the response to a request of the gateway's own.
type keptResponse struct {
	header http.Header
	body   []byte
}

func (k *keptResponse) Header() http.Header { return k.header }

func (k *keptResponse) WriteHeader(int) {}

func (k *keptResponse) Write(data []byte) (int, error) {
	k.body = append(k.body, data...)
	return len(data), nil
}

func (k *keptResponse) SetWriteDeadline(time.Time) error { return nil }

func (k *keptResponse) FlushError() error { return nil }
