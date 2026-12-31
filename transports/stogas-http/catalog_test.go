package stogashttp

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
)

func catalogRequest(t *testing.T, path string, headers map[string]string) *requestContext {
	t.Helper()
	ctx := newTestRequest(t)
	ctx.request.Method = http.MethodGet
	testRequestURI(ctx, path)
	for name, value := range headers {
		ctx.request.Header.Set(name, value)
	}
	return ctx
}

func hexDigest(data []byte) string {
	sum := sha512.Sum512(data)
	return hex.EncodeToString(sum[:])
}

func TestCatalogServesEveryFileThatItsRootNames(t *testing.T) {
	server := &Server{}
	current := catalogRequest(t, "/v1/catalog", nil)
	server.catalog(current)
	var payload struct {
		Digest   string  `json:"digest"`
		Sequence *uint64 `json:"sequence"`
		Schema   string  `json:"schema"`
	}
	body := testResponse(current).Body.Bytes()
	if err := json.Unmarshal(body, &payload); err != nil || testResponse(current).Code != http.StatusOK ||
		testResponse(current).Header().Get("Content-Type") != "application/json" {
		t.Fatalf("catalog = %d, %v", testResponse(current).Code, err)
	}
	identity, _ := catalog.ActiveIdentity()
	if payload.Digest != identity.Digest || payload.Sequence == nil || *payload.Sequence != identity.Sequence || payload.Schema != "stogas.catalog.v1" {
		t.Fatalf("catalog names %s %v %s, want the active release", payload.Digest, payload.Sequence, payload.Schema)
	}
	files, err := catalog.FilesInEffect(body, time.Time{})
	if err != nil || len(files) < 2 {
		t.Fatalf("the catalog names no parts: %v", err)
	}
	paths := []string{catalogPartsPath + strings.Repeat("0", 128), catalogPartsPath}
	for _, file := range files {
		ctx := catalogRequest(t, catalogPartsPath+file.SHA512, nil)
		server.catalogPart(ctx)
		response := testResponse(ctx)
		if response.Code != http.StatusOK || hexDigest(response.Body.Bytes()) != file.SHA512 || int64(response.Body.Len()) != file.Size {
			t.Fatalf("file %s = %d with other bytes", file.SHA512, response.Code)
		}
		if response.Header().Get("Cache-Control") != "public, max-age=31536000, immutable" {
			t.Fatalf("file %s is not cacheable: %q", file.SHA512, response.Header().Get("Cache-Control"))
		}
		paths = append(paths, catalogPartsPath+file.SHA512+".json")
	}
	for _, path := range paths {
		ctx := catalogRequest(t, path, nil)
		server.catalogPart(ctx)
		if response := testResponse(ctx); response.Code != http.StatusNotFound || !strings.Contains(response.Body.String(), "no catalog file with this SHA-512") {
			t.Fatalf("%s = %d %s, want 404 with the reason", path, response.Code, response.Body)
		}
	}
}

// One model answers for each name of the list with its entry there, and for any other name that a request
// can send. An encoded slash or space in the path is one of the name.
func TestAModelIsFoundByAnyNameThatARequestCanSend(t *testing.T) {
	server := &Server{}
	if err := server.routes(); err != nil {
		t.Fatal(err)
	}
	get := func(path string) (int, string) {
		ctx := catalogRequest(t, path, nil)
		server.server.Handler.ServeHTTP(ctx.writer, ctx.request)
		return testResponse(ctx).Code, strings.TrimRight(testResponse(ctx).Body.String(), " ")
	}
	var listed struct{ Data []json.RawMessage }
	if status, list := get("/v1/models"); json.Unmarshal([]byte(list), &listed) != nil || len(listed.Data) < 100 {
		t.Fatalf("the list = %d with %d models", status, len(listed.Data))
	}
	for _, entry := range listed.Data {
		var model struct{ ID string }
		if err := json.Unmarshal(entry, &model); err != nil {
			t.Fatal(err)
		}
		if status, body := get("/v1/models/" + url.PathEscape(model.ID)); status != http.StatusOK || body != string(entry) {
			t.Errorf("%s = %d %s, want %s", model.ID, status, body, entry)
		}
	}
	for name, want := range map[string]struct{ id, code, message string }{
		"openai/gpt-5.6-sol":             {id: "openai/gpt-5.6-sol"},
		"openai%2Fgpt-5.6-sol":           {id: "openai/gpt-5.6-sol"},
		"provider%3Aazure%20GPT_5.6_Sol": {id: "provider:azure GPT_5.6_Sol"},
		"AUTO":                           {id: "AUTO"},
		"gpt-9":                          {code: "model_not_found", message: "The catalog has no model gpt-9. GET /v1/models lists the IDs."},
		"provider:openai claude-opus-5":  {code: "model_not_found", message: "Stogas does not serve the requested model. Choose another model."},
		"claude":                         {code: "invalid_request", message: "claude is a group, not a model. Write group:claude."},
		"%FF":                            {code: "model_not_found", message: "The catalog has no model \uFFFD. GET /v1/models lists the IDs."},
	} {
		status, body := get("/v1/models/" + name)
		var answer struct {
			ID, Object string
			Error      struct{ Type, Code, Message, Param string }
		}
		if err := json.Unmarshal([]byte(body), &answer); err != nil || !utf8.ValidString(body) {
			t.Fatalf("%s = %q, %v", name, body, err)
		}
		if want.id != "" && (status != http.StatusOK || answer.ID != want.id || answer.Object != "model") ||
			want.id == "" && (status != http.StatusNotFound || answer.Error != struct{ Type, Code, Message, Param string }{"invalid_request_error", want.code, want.message, "model"}) {
			t.Errorf("%s = %d %s, want %+v", name, status, body, want)
		}
	}
	for _, path := range []string{"/v1/models/", "/v1/models/%20"} {
		if status, body := get(path); status != http.StatusNotFound || !strings.Contains(body, `"Route not found: `+path+`"`) {
			t.Errorf("%s = %d %s", path, status, body)
		}
	}
}

// Each public document goes out compressed to a client that accepts gzip, as text to any other, and
// not at all to a client that holds its current version. An encrypted session does the same but
// carries no tag, so its client always gets the document.
func TestPublicDocumentsAreCompressedAndRevalidated(t *testing.T) {
	server := &Server{}
	for path, handler := range map[string]requestHandler{"/v1/catalog": server.catalog, "/v1/models": server.models} {
		plain := catalogRequest(t, path, nil)
		handler(plain)
		text, tag := testResponse(plain).Body.Bytes(), testResponse(plain).Header().Get("ETag")
		if !json.Valid(text) || tag != `W/"`+hexDigest(text)+`"` || testResponse(plain).Header().Get("Vary") != "Accept-Encoding" ||
			testResponse(plain).Header().Get("Content-Length") != strconv.Itoa(len(text)) {
			t.Fatalf("%s: %d bytes with %v", path, len(text), testResponse(plain).Header())
		}
		for accepts, compressed := range map[string]bool{
			"gzip": true, "br, GZIP;q=0.5": true, "*": true, "gzip; q=0": false, "*, gzip;q=0.000": false, "identity": false, "br": false, "": false,
		} {
			ctx := catalogRequest(t, path, map[string]string{"Accept-Encoding": accepts})
			handler(ctx)
			response := testResponse(ctx)
			body := response.Body.Bytes()
			if response.Header().Get("Content-Length") != strconv.Itoa(len(body)) || (response.Header().Get("Content-Encoding") == "gzip") != compressed {
				t.Fatalf("%s for %q: %d bytes with %v", path, accepts, len(body), response.Header())
			}
			if compressed {
				body = unzipped(t, body)
			}
			if !bytes.Equal(body, text) {
				t.Fatalf("%s for %q differs from its text", path, accepts)
			}
		}
		for names, held := range map[string]bool{
			tag: true, strings.TrimPrefix(tag, "W/"): true, `"other", ` + tag: true, "*": true, `"other"`: false, `W/"other"`: false,
		} {
			ctx := catalogRequest(t, path, map[string]string{"If-None-Match": names})
			handler(ctx)
			if response := testResponse(ctx); (response.Code == http.StatusNotModified) != held || (response.Body.Len() == 0) != held || response.Header().Get("ETag") != tag {
				t.Fatalf("%s with If-None-Match %s = %d with %d bytes", path, names, response.Code, response.Body.Len())
			}
		}
		for accepts, compressed := range map[string]bool{"gzip": true, "": false} {
			encrypted := catalogRequest(t, path, map[string]string{"Accept-Encoding": accepts, "If-None-Match": tag})
			encrypted.encrypted = new(channel.ServerRequest)
			handler(encrypted)
			response := testResponse(encrypted)
			body := response.Body.Bytes()
			if compressed {
				body = unzipped(t, body)
			}
			if response.Code != http.StatusOK || (response.Header().Get("Content-Encoding") == "gzip") != compressed || !bytes.Equal(body, text) {
				t.Fatalf("%s in an encrypted session for %q = %d with %v", path, accepts, response.Code, response.Header())
			}
		}
	}
}
