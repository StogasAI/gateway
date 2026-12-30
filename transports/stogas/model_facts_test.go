package stogas

import (
	"bytes"
	"strings"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/tidwall/gjson"
)

// TestTheCatalogSaysWhichModelsTakeAsyncToolsAndVideos compares the catalog with what each provider answered each
// model, because no page names them all. Most of the requests hold a call without its output, which costs nothing: a
// provider that takes the tools then refuses the request for the output alone.
func TestTheCatalogSaysWhichModelsTakeAsyncToolsAndVideos(t *testing.T) {
	catalogtest.UseFallback(t)
	deployments := gjson.ParseBytes(activeCatalogRecords(t, "deployments"))
	for _, test := range []struct {
		provider, capture, capability string
		models                        int
	}{
		{"openai", "async-tools", "asyncTools", 29},
		{"azure", "async-tools", "asyncTools", 24},
		{"anthropic", "async-tools", "asyncTools", 12},
		{"openai", "video-read-models", "videoRead", 19},
		{"azure", "video-read-models", "videoRead", 1},
	} {
		asked := map[string]bool{}
		for name, exchange := range providerCapture(t, test.provider+"/"+test.capture) {
			// The other exchanges of a capture show what a tool does and not which model takes it.
			model := exchange.model(t)
			if probe, _, _ := strings.Cut(name, ","); probe != model {
				continue
			}
			took := exchange.Response.Status == 200 || bytes.Contains(exchange.Response.Body, []byte("No tool output found"))
			compareCapability(t, deployments, test.provider, model, test.capability, took)
			asked[model] = true
		}
		if len(asked) != test.models {
			t.Errorf("%s asked %d models of %s", test.capture, len(asked), test.provider)
		}
	}
}
