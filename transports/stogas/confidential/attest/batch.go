package attest

import (
	"crypto/tls"
	"errors"

	verifier "github.com/StogasAI/stogas/go"
)

// MaxBatchLeaves bounds the channels committed by one hardware report.
const MaxBatchLeaves = verifier.MaxQuoteBatchLeaves

type Environment byte

const (
	Production Environment = 1
	Staging    Environment = 2
)

// Leaf commits one channel. Only this package's constructors create it, so
// neither network handlers nor the quote service accept arbitrary report data.
type Leaf struct{ hash [64]byte }

// TLSConnectionLeaf binds the boot and what one connection exports, which only its two ends know. It
// reads that from the connection, so the gateway signs no bytes that somebody sends.
func TLSConnectionLeaf(environment Environment, bootSHA512 [64]byte, connection *tls.ConnectionState) (Leaf, error) {
	if connection == nil || connection.Version != tls.VersionTLS13 {
		return Leaf{}, ErrConnection
	}
	exported, err := connection.ExportKeyingMaterial(verifier.TLSExporterLabel, nil, 64)
	if err != nil {
		return Leaf{}, err
	}
	hash, err := verifier.TLSLeaf(byte(environment), bootSHA512, [64]byte(exported))
	return Leaf{hash}, err
}

// E2EESessionLeaf binds the boot and the complete setup transcript: the client
// challenge, recipient key, session/node identity, suite, idle time and lifetime.
func E2EESessionLeaf(environment Environment, bootSHA512, transcriptSHA512 [64]byte) (Leaf, error) {
	hash, err := verifier.E2EELeaf(byte(environment), bootSHA512, transcriptSHA512)
	return Leaf{hash}, err
}

var errAbsentLeaf = errors.New("attestation requires a channel leaf")
