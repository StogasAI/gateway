package channel

import (
	"bytes"
	"errors"
	"math/rand/v2"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	ref "github.com/StogasAI/stogas/go/reference"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel/channeltest"
)

// The core accepts a request this long after a later one arrived.
const lateRequests = 5 * time.Minute

func TestAForgedStartUsesNoKeyHoweverFarAheadItIs(t *testing.T) {
	session, client := testServerSession(t, ref.MLKEM1024P384)
	defer session.Close()
	for _, number := range []uint64{1 << 30, 1 << 50, ^uint64(0)} {
		if request, _, err := session.AcceptStart(number, client.Start(0)); request != nil || !errors.Is(err, ErrRecordLimit) {
			t.Fatalf("admitted a number after a session's last one: %d %v", number, err)
		}
	}
	for _, number := range []uint64{3_000, 0, 2_999} {
		forged := client.Start(number)
		forged[len(forged)-1] ^= 1
		if request, _, err := session.AcceptStart(number, forged); request != nil || !errors.Is(err, ErrAuthentication) {
			t.Fatal(number, err)
		}
		request, _, err := session.AcceptStart(number, client.Start(number))
		if err != nil {
			t.Fatal(number, err)
		}
		request.Close()
	}
}

func TestLateRequestsExpireAndAdmittedWorkDoesNot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session, client := testServerSession(t, ref.MLKEM1024)
		defer session.Close()
		upload := client.Request(3)
		request, _, err := session.AcceptStart(3, upload.Seal(byte(Metadata), []byte("credentials")))
		if err != nil {
			t.Fatal(err)
		}
		defer request.Close()
		time.Sleep(lateRequests - time.Nanosecond)
		delayed, _, err := session.AcceptStart(1, client.Start(1))
		if err != nil {
			t.Fatal("expired early", err)
		}
		delayed.Close()
		later, _, err := session.AcceptStart(5, client.Start(5))
		if err != nil {
			t.Fatal(err)
		}
		later.Close()
		time.Sleep(time.Nanosecond)
		if _, _, err = session.AcceptStart(0, client.Start(0)); !errors.Is(err, ErrReplay) {
			t.Fatal("accepted expired number", err)
		}
		live := client.Start(4)
		live[len(live)-1] ^= 1
		if _, _, err = session.AcceptStart(4, live); !errors.Is(err, ErrAuthentication) {
			t.Fatal("a request that became late now expired early", err)
		}
		time.Sleep(time.Hour)
		session.expire(time.Now())
		if _, _, err = session.AcceptStart(4, client.Start(4)); !errors.Is(err, ErrReplay) {
			t.Fatal("maintenance retained expired key", err)
		}
		// Neither a slow upload nor a long response has the late request's deadline.
		if _, _, err = request.Open(upload.Seal(byte(Data), []byte("late upload"))); err != nil {
			t.Fatal(err)
		}
		if _, _, err = request.Open(upload.Seal(byte(Finished), nil)); err != nil {
			t.Fatal(err)
		}
		if err = request.Complete(); err != nil {
			t.Fatal(err)
		}
		response, err := request.Seal(Metadata, []byte("status=200"))
		if err != nil {
			t.Fatal(err)
		}
		if _, data, err := client.Reply(3).Open(response); err != nil || !bytes.Equal(data, []byte("status=200")) {
			t.Fatal("active response expired", err)
		}
	})
}

// Each request arrives once, in any order and at any distance, until five minutes after a later one.
func TestReorderedStartsMatchTheModel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		session, client := testServerSession(t, ref.MLKEM1024)
		defer session.Close()
		random := rand.New(rand.NewPCG(16, 42))
		// The newest number rises by about 150 in five minutes, so the lowest of the 256 numbers
		// that a step picks from are too late.
		const steps, each, spread = 1600, 2, 256
		encoded := make([][]byte, steps/each+spread)
		for number := range encoded {
			encoded[number] = client.Start(uint64(number))
		}
		seen := make(map[uint64]bool)
		expiry := make(map[uint64]time.Time)
		late := 0
		var next uint64
		for index := range steps {
			if index%97 == 0 {
				time.Sleep(95 * time.Second)
			}
			number := uint64(index/each) + random.Uint64N(spread)
			now := time.Now()
			allowed := !seen[number] && (number >= next || now.Before(expiry[number]))
			forged := index%5 == 0
			first := slices.Clone(encoded[number])
			if forged {
				first[len(first)-1] ^= 1
			}
			request, _, err := session.AcceptStart(number, first)
			if (err == nil) != (allowed && !forged) {
				t.Fatalf("step %d number %d next %d allowed %t forged %t: %v", index, number, next, allowed, forged, err)
			}
			if err != nil {
				if !seen[number] && !forged {
					late++
				}
				continue
			}
			request.Close()
			seen[number] = true
			for ; next <= number; next++ {
				expiry[next] = now.Add(lateRequests)
			}
		}
		if len(seen) < len(encoded)/2 || late < 50 {
			t.Fatalf("%d of %d requests arrived, and %d came too late", len(seen), len(encoded), late)
		}
	})
}

// Every response opens another turn of the ratchet, and late requests of older ones still arrive.
func TestTurnsOfOneSession(t *testing.T) {
	for _, exchange := range channeltest.KeyExchanges {
		session, client := testServerSession(t, exchange)
		defer session.Close()
		answer := func(number uint64) {
			t.Helper()
			request, metadata, err := session.AcceptStart(number, client.Start(number))
			if err != nil || string(metadata) != "credentials" || request.KeyExchange != byte(exchange) {
				t.Fatalf("%s: request %d: %v", exchange.Name(), number, err)
			}
			defer request.Close()
			response, err := request.Seal(Metadata, []byte("status=200"))
			if err != nil {
				t.Fatal(err)
			}
			if _, data, err := client.Reply(number).Open(response); err != nil || string(data) != "status=200" {
				t.Fatalf("%s: response %d: %v", exchange.Name(), number, err)
			}
		}
		for turn := range uint64(5) {
			first := 3 * turn
			// All three belong to one turn, because no response arrived in between.
			client.Message(first + 2)
			answer(first + 1)
			if turn > 0 {
				answer(first - 3)
			}
			answer(first + 2)
		}
	}
}
