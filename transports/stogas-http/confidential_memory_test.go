package stogashttp

import (
	"crypto/tls"
	"net"
	"sync"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/ingress"
)

func TestColdStateCannotConsumeRequestAdmissionHeadroom(t *testing.T) {
	memory := newRequestMemoryAdmission()
	const bodyBytes = 128 * 1024 * 1024
	if err := memory.protectRequestMemory(bodyBytes); err != nil {
		t.Fatal(err)
	}
	releases := make(chan func(), int(memory.budgetBytes()/encryptedSessionRetainedBytes))
	var workers sync.WaitGroup
	for range 8 {
		workers.Go(func() {
			for {
				release, ok := memory.confidentialReservation(encryptedSessionRetainedBytes)()
				if !ok {
					return
				}
				releases <- release
			}
		})
	}
	workers.Wait()
	close(releases)
	defer func() {
		for release := range releases {
			release()
		}
	}()
	if len(releases) == 0 {
		t.Fatal("cold admission refused an empty gateway")
	}
	request, ok := memory.acquire(bodyBytes)
	if !ok {
		t.Fatal("idle state prevented a maximum request")
	}
	defer request.release()
	if err := request.admitJSON(catalog.MaxRequestJSONValues, catalog.MaxRequestJSONValues/4); err != nil {
		t.Fatal("idle state prevented structural admission", err)
	}
	if err := request.prepare(bodyBytes, 0); err != nil {
		t.Fatal("idle state prevented request preparation", err)
	}
	request.hold(2 * heldByteCost * bodyBytes)
	if !request.ReserveResponse(maxInferenceStreamResponseBytes, 0) {
		t.Fatal("idle state prevented a bounded response")
	}
	request.release()
	if release, ok := memory.confidentialReservation(encryptedSessionRetainedBytes)(); ok {
		release()
		t.Fatal("completion lent protected headroom to more idle state")
	}
}

func TestConfidentialMemoryConfigurationCanFitOneCompleteSession(t *testing.T) {
	const bodyBytes = 128 * 1024 * 1024
	memory := newRequestMemoryAdmission()
	if err := memory.protectRequestMemory(bodyBytes); err != nil {
		t.Fatal(err)
	}
	minimumBudget := budgetToStart(memory.confidentialHeadroom + encryptedSessionRetainedBytes + connectionRetainedBytes + quoteRetainedBytes)
	for _, budget := range []int64{minimumBudget - 16, minimumBudget} {
		admission := &requestMemoryAdmission{budget: budget}
		err := admission.protectRequestMemory(bodyBytes)
		if (err != nil) != (budget < minimumBudget) {
			t.Fatalf("budget %d: %v", budget, err)
		}
		if err == nil {
			for _, size := range []int{encryptedSessionRetainedBytes, connectionRetainedBytes, quoteRetainedBytes} {
				release, ok := admission.confidentialReservation(size)()
				if !ok {
					t.Fatal("valid configuration refused session setup")
				}
				defer release()
			}
			request, ok := admission.acquire(bodyBytes)
			if !ok || request.admitJSON(catalog.MaxRequestJSONValues, catalog.MaxRequestJSONValues/4) != nil {
				t.Fatal("valid configuration refused maximum request")
			}
			defer request.release()
			if request.prepare(bodyBytes, 0) != nil {
				t.Fatal("valid configuration refused maximum request preparation")
			}
			request.hold(2 * heldByteCost * bodyBytes)
			if !request.ReserveResponse(maxInferenceStreamResponseBytes, 0) {
				t.Fatal("valid configuration refused bounded response")
			}
		}
	}
}

func TestConfidentialReservationsFollowConnectionAndSetupOwners(t *testing.T) {
	memory := &requestMemoryAdmission{budget: budgetToStart(connectionRetainedBytes + quoteRetainedBytes)}
	socketRelease, ok := memory.confidentialReservation(connectionRetainedBytes)()
	if !ok {
		t.Fatal("socket admission failed")
	}
	quoteRelease, ok := memory.confidentialReservation(quoteRetainedBytes)()
	if !ok {
		t.Fatal("quote admission failed")
	}
	if release, ok := memory.confidentialReservation(15)(); ok || release != nil {
		t.Fatal("overcommitted confidential state")
	}
	stats := memory.diagnostics()
	if stats.CapacityRefusals != 1 || stats.LastCapacityRefusedAt == nil {
		t.Fatalf("a refused reservation is not reported: %+v", stats)
	}
	if stats.ConfidentialReservedBytes != connectionRetainedBytes+quoteRetainedBytes || stats.ConfidentialReservationFailures != 1 ||
		stats.ScratchReservedBytes != 0 || stats.RequestReservedBytes != 0 || stats.ReservedBytes != stats.ConfidentialReservedBytes {
		t.Fatalf("confidential owners mixed with inference reservations: %+v", stats)
	}
	quoteRelease()
	quoteRelease()
	if got := memory.reserved.Load(); got != connectionRetainedBytes {
		t.Fatal("quote release freed socket state", got)
	}
	if got := memory.diagnostics().ConfidentialReservedBytes; got != connectionRetainedBytes {
		t.Fatal("quote release did not preserve the socket's diagnostic charge", got)
	}
	client, server := net.Pipe()
	defer client.Close()
	conn := &ingressTLSConn{Conn: ingress.NewTurns().Server(server, &tls.Config{})}
	if !conn.hold(socketRelease) {
		t.Fatal("open socket refused its charge")
	}
	var group sync.WaitGroup
	group.Go(conn.evict)
	for range 8 {
		group.Go(func() { _ = conn.Close() })
	}
	group.Wait()
	if memory.reserved.Load() != 0 || memory.diagnostics().ConfidentialReservedBytes != 0 {
		t.Fatal("closed socket leaked reservation")
	}
	// Eviction can close a socket while its admission is still charging it.
	late, ok := memory.confidentialReservation(connectionRetainedBytes)()
	if !ok || conn.hold(late) || memory.reserved.Load() != 0 {
		t.Fatal("closed socket kept a late charge")
	}
	var absent *requestMemoryAdmission
	if _, ok := absent.confidentialReservation(1)(); ok {
		t.Fatal("missing admission silently accepted setup")
	}
}
