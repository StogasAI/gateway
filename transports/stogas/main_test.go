package stogas

import (
	"cmp"
	"os"
	"testing"

	"github.com/maximhq/bifrost/transports/stogas/catalog"
	"github.com/maximhq/bifrost/transports/stogas/catalog/catalogtest"
	"github.com/maximhq/bifrost/transports/stogas/policy"
)

// The tests read a catalog that they own, so a change to the real catalog cannot change what
// they check. A test that checks the gateway against every record of the real catalog calls
// catalogtest.UseFallback.
func TestMain(m *testing.M) {
	if err := catalogtest.Install(); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

// testState gives a state that a test wrote by hand what NewState makes for each request.
func testState(state *State) *State {
	if state.Resolution == nil {
		state.Resolution = &catalog.ResolvedRequest{}
	}
	made := NewState(state.Resolution, state.RawAPIKey)
	state.Adapter = cmp.Or(state.Adapter, made.Adapter)
	state.reply, state.Attempts.clock = made.reply, made.Attempts.clock
	return state
}

// organizationPolicy is the policy of an organization that has only this one.
func organizationPolicy(t testing.TB, document string) *policy.Config {
	t.Helper()
	source, err := policy.CompileSource([]byte(document))
	if err != nil {
		t.Fatal(err)
	}
	config, err := policy.ComposeSources([]policy.ScopedSource{{Scope: policy.OrganizationScope, Value: source}})
	if err != nil {
		t.Fatal(err)
	}
	return config
}
