package exporter

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/maximhq/bifrost/transports/stogas/processing/exporter/exportconfig"
)

// Two organizations can name the same receiver, down to the role that signs for it. Each request then
// holds the records of one of them, under the credentials that AWS gives that one for the role. Otherwise
// an organization could write into the storage of another, or have its records refused.
func TestOrganizationsShareNoRequest(t *testing.T) {
	type request struct {
		key string
		ids []string
	}
	synctest.Test(t, func(t *testing.T) {
		var mu sync.Mutex
		var got []request
		server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
			_, credential, _ := strings.Cut(r.Header.Get("Authorization"), "Credential=")
			key, _, _ := strings.Cut(credential, "/")
			body, _ := io.ReadAll(r.Body)
			sent := request{key: key}
			for line := range bytes.Lines(body) {
				var record struct {
					ID string `json:"request_id"`
				}
				if json.Unmarshal(line, &record) != nil {
					t.Error("a line is no record")
				}
				sent.ids = append(sent.ids, record.ID)
			}
			mu.Lock()
			defer mu.Unlock()
			got = append(got, sent)
		})
		options.RoleCredentials = func(_ context.Context, organization, _, _ string) (aws.Credentials, error) {
			return aws.Credentials{AccessKeyID: "KEY-OF-" + organization, SecretAccessKey: "secret", SessionToken: "token"}, nil
		}
		e := New(context.Background(), options)
		config := &exportconfig.Config{Destinations: []exportconfig.Destination{{
			URL: "http://receiver.example/records", Format: exportconfig.FormatNDJSON,
			SigV4: &exportconfig.SigV4{Region: "eu-central-1", Service: "execute-api", RoleARN: "arn:aws:iam::123456789012:role/export"},
		}}}
		for i := range 6 {
			organization := []string{"first", "second", "third"}[i%3]
			id := fmt.Sprint(organization, "-", i)
			e.Start(config, organization, id, "", Trace{}).Finish(id, "success", testRecord(id))
			synctest.Wait()
		}
		time.Sleep(time.Second)
		e.Close()
		server.Close()
		slices.SortFunc(got, func(a, b request) int { return strings.Compare(a.key, b.key) })
		if fmt.Sprint(got) != "[{KEY-OF-first [first-0 first-3]} {KEY-OF-second [second-1 second-4]} {KEY-OF-third [third-2 third-5]}]" {
			t.Fatalf("requests %v", got)
		}
		if d := e.Diagnostics(); d.Delivered != 6 || d.ReservedBytes != 0 {
			t.Fatalf("diagnostics %+v", d)
		}
	})
}

// A receiver that answers nothing holds up the records of the organization that sends it the most, and
// those of no other.
func TestABusyOrganizationHoldsUpNoOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		server, options := memoryReceiver(func(_ http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("busy")) {
				<-r.Context().Done()
			}
		})
		e := New(context.Background(), options)
		config := testConfig("http://receiver.example/")
		for i := range 2 * destinationAttempts {
			id := fmt.Sprint("busy-", i)
			e.Start(config, "busy", id, "", Trace{}).Finish(id, "success", testRecord(id))
		}
		synctest.Wait()
		started := time.Now()
		e.Start(config, "other", "id", "", Trace{}).Finish("id", "success", testRecord("id"))
		synctest.Wait()
		if d := e.Diagnostics(); d.Delivered != 1 || time.Since(started) != 0 {
			t.Fatalf("the record of the other organization waits: %+v", d)
		}
		e.cancel()
		e.Close()
		server.Close()
	})
}
