package stogashttp

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	verifier "github.com/StogasAI/stogas/go"
	ref "github.com/StogasAI/stogas/go/reference"
	stogas "github.com/maximhq/bifrost/transports/stogas"
	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/attest"
	"github.com/maximhq/bifrost/transports/stogas/confidential/channel"
	"github.com/maximhq/bifrost/transports/stogas/confidential/proofhttp"
)

// fixtureNode rebuilds the synthetic boot vector from its public seeds: bytes of
// 42 for the signing keys and bytes 0 through 31 for provisioning.
func fixtureNode(path string) (*verifier.NodeKeys, []byte, string, error) {
	encoded, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, "", err
	}
	var fixture struct {
		Record struct {
			GatewayReleaseID string `json:"gateway_release_id"`
			Report           string `json:"report"`
			ReportData       struct {
				RegistrationChallenge string           `json:"registration_challenge"`
				TLSSPKISHA512         verifier.TLSKeys `json:"tls_spki_sha512"`
			} `json:"report_data"`
		} `json:"record"`
	}
	if err := json.Unmarshal(encoded, &fixture); err != nil {
		return nil, nil, "", err
	}
	p256, p256Err := hex.DecodeString(fixture.Record.ReportData.TLSSPKISHA512.ECDSAP256)
	p384, p384Err := hex.DecodeString(fixture.Record.ReportData.TLSSPKISHA512.ECDSAP384)
	challenge, challengeErr := hex.DecodeString(fixture.Record.ReportData.RegistrationChallenge)
	release, releaseErr := hex.DecodeString(fixture.Record.GatewayReleaseID)
	if errors.Join(p256Err, p384Err, challengeErr, releaseErr) != nil || len(p256) != 64 || len(p384) != 64 || len(challenge) != 32 || len(release) != 64 {
		return nil, nil, "", errors.New("invalid boot fixture digest")
	}
	report, err := base64.RawURLEncoding.DecodeString(fixture.Record.Report)
	if err != nil || len(report) != 0x4a0 {
		return nil, nil, "", fmt.Errorf("invalid boot fixture report")
	}
	seeds := bytes.Repeat([]byte{42}, ref.SecretBytes)
	for i := range 32 {
		seeds = append(seeds, byte(i))
	}
	keys, err := verifier.GenerateNodeKeys(bytes.NewReader(seeds))
	if err != nil {
		return nil, nil, "", err
	}
	document, err := keys.BootDocument(byte(attest.Production), verifier.TLSKeyDigests{ECDSAP256: [64]byte(p256), ECDSAP384: [64]byte(p384)}, [32]byte(challenge), report, [64]byte(release))
	if err != nil {
		keys.Close()
		return nil, nil, "", err
	}
	return keys, document, ref.SNPNodeID([32]byte(report[0x140:0x160])), nil
}

// The compiled test binary can host the real request pipeline for external SDK
// conformance. Synthetic hardware is confined to this test binary. Production
// startup and the hardware-verification suites never accept this fixture.
func TestMain(m *testing.M) {
	if err := installFixtureCatalog(); err != nil {
		fmt.Fprintln(os.Stderr, "client conformance catalog failed:", err)
		os.Exit(1)
	}
	fixture := os.Getenv("STOGAS_CLIENT_FIXTURE_BOOT")
	if fixture == "" {
		os.Exit(m.Run())
	}
	if err := serveClientFixture(fixture); err != nil {
		fmt.Fprintln(os.Stderr, "client conformance fixture failed:", err)
		os.Exit(1)
	}
}

// The tests read the test catalog. Client conformance serves the catalog that its suite names,
// with every file that its root names.
func installFixtureCatalog() error {
	dir := os.Getenv("STOGAS_CLIENT_FIXTURE_CATALOG_DIR")
	if dir == "" {
		return catalogtest.Install()
	}
	root, files, err := catalog.ReadBuild(os.DirFS(dir))
	if err != nil {
		return err
	}
	return catalog.InstallApproved(root, files, catalog.Identity{
		Sequence: 1,
		Digest:   fmt.Sprintf("sha512:%x", sha512.Sum512(root)),
	}, time.Now())
}

func serveClientFixture(path string) error {
	config, err := stogas.LoadFromEnv()
	if err != nil {
		return err
	}
	flag.StringVar(&config.Host, "host", "127.0.0.1", "fixture host")
	flag.StringVar(&config.Port, "port", config.Port, "fixture port")
	flag.StringVar(&config.PrivateReadinessPort, "private-readiness-port", config.PrivateReadinessPort, "fixture readiness")
	flag.TextVar(&config.LogLevel, "log-level", config.LogLevel, "fixture log level")
	flag.StringVar(&config.LogOutputStyle, "log-style", config.LogOutputStyle, "fixture log style")
	flag.Parse()
	if address := net.ParseIP(config.Host); address == nil || !address.IsLoopback() || config.Confidential.Enabled {
		return fmt.Errorf("client fixture requires a non-confidential loopback listener")
	}
	slog.SetDefault(config.Logger())
	server, err := New(context.Background(), config)
	if err != nil {
		return err
	}
	defer server.shutdown()
	// Confidential startup keeps room for one maximum request beside retained
	// session state; the fixture has no Control configuration that would do so.
	if err := server.memory.protectRequestMemory(config.MaxRequestBodyMiB * 1024 * 1024); err != nil {
		return err
	}
	keys, document, nodeID, err := fixtureNode(path)
	if err != nil {
		return err
	}
	defer keys.Close()
	server.proofs, err = proofhttp.New(sha512.Sum512(document), nodeID, keys)
	if err != nil {
		return err
	}
	defer server.proofs.Close()
	server.sessionNodeID = nodeID
	batcher, err := attest.NewBatcher(new(sessionTestAttester), keys, server.memory.confidentialReservation(quoteRetainedBytes))
	if err != nil {
		return err
	}
	defer batcher.Close(context.Background())
	setup, err := channel.NewServerSetup(attest.Production, attest.BootEvidence{Document: document, Inclusion: []byte(`{}`)}, time.Minute, batcher, server.turns)
	if err != nil {
		return err
	}
	server.sessions, err = channel.NewStore(setup, server.memory.confidentialReservation(encryptedSessionRetainedBytes))
	if err != nil {
		return err
	}
	defer server.sessions.Close()
	// The confidential runtime expires idle sessions on this schedule.
	go func() {
		for range time.Tick(time.Minute) {
			server.sessions.ExpireIdle()
		}
	}()
	return server.Start()
}
