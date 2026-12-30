// Package boottest makes boots for the gateway's tests.
package boottest

import (
	"encoding/json"
	"sync"
	"testing"

	verifier "github.com/StogasAI/stogas/go"
	"github.com/StogasAI/stogas/go/reference"
)

// Boot has the keys of a boot and the document that names them, over a report that no hardware
// signed.
type Boot struct {
	Keys     *verifier.NodeKeys
	Document []byte
	// Public is what the document says about the keys, as Control reads it.
	Public reference.PublicKey
}

var shared = sync.OnceValues(boot)

// Shared returns a boot that all tests of a process have in common, because its keys take two to
// three seconds of a processor to make. No test may close them.
func Shared(t testing.TB) Boot {
	t.Helper()
	b, err := shared()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// New returns a boot of the test's own, for one that closes its keys.
func New(t testing.TB) Boot {
	t.Helper()
	b, err := boot()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(b.Keys.Close)
	return b
}

func boot() (b Boot, err error) {
	if b.Keys, err = verifier.GenerateNodeKeys(nil); err != nil {
		return b, err
	}
	tlsKeys := verifier.TLSKeyDigests{ECDSAP256: [64]byte{1}, ECDSAP384: [64]byte{1}}
	challenge, report := [32]byte{2}, make([]byte, 0x4a0)
	data, err := b.Keys.ReportData(1, tlsKeys, challenge)
	if err != nil {
		return b, err
	}
	copy(report[0x50:], data[:])
	if b.Document, err = b.Keys.BootDocument(1, tlsKeys, challenge, report, [64]byte{3}); err != nil {
		return b, err
	}
	var document struct {
		ReportData struct {
			SigningPublicKey reference.PublicKey `json:"signing_public_key"`
		} `json:"report_data"`
	}
	err = json.Unmarshal(b.Document, &document)
	b.Public = document.ReportData.SigningPublicKey
	return b, err
}
