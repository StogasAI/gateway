package utils

import (
	"context"
	"testing"

	"github.com/maximhq/bifrost/core/schemas"
)

type testRequestBody struct{}

func (*testRequestBody) GetExtraParams() map[string]interface{} { return nil }

// A provider sends the body that its caller prepared without converting the request, and converts
// the request again once the caller cleared it.
func TestCheckContextAndGetRequestBodyUsesThePreparedBody(t *testing.T) {
	const prepared = `{"model":"wire-model","messages":[]}`
	ctx := schemas.NewBifrostContext(context.Background(), schemas.NoDeadline)
	converted := false
	get := func() string {
		converted = false
		body, bifrostErr := CheckContextAndGetRequestBody(ctx, &schemas.BifrostChatRequest{Provider: schemas.OpenAI, Model: "request-model"}, func() (*testRequestBody, error) {
			converted = true
			return &testRequestBody{}, nil
		})
		if bifrostErr != nil {
			t.Fatal(bifrostErr.Error)
		}
		return string(body)
	}
	SetPreparedRequestBody(ctx, []byte(prepared))
	if body := get(); body != prepared || converted {
		t.Fatalf("sent %q, converted %t", body, converted)
	}
	SetPreparedRequestBody(ctx, nil)
	if body := get(); body == prepared || !converted {
		t.Fatalf("sent %q after the body was cleared, converted %t", body, converted)
	}
}
