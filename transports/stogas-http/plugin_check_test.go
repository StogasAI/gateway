package stogashttp

import (
	"testing"
	"time"

	"github.com/maximhq/bifrost/transports/stogas/billing"
)

// Each answer gets the verdict and the words that the dashboard and the CLI show as they are.
func TestPluginTestResultDescribesEachAnswer(t *testing.T) {
	yes, no := true, false
	export, screening := billing.PluginExport, billing.PluginScreening
	for _, test := range []struct {
		plugin  string
		status  int
		failure string
		allowed *bool
		waited  time.Duration
		passed  bool
		message string
	}{
		{export, 204, "", nil, 0, true, "Accepted (204)"},
		{export, 401, "", nil, 0, false, "Refused (401)"},
		{export, 308, "", nil, 0, false, "Redirected (308). Use the URL that it redirects to."},
		{screening, 200, "", &yes, 0, true, "Allowed the test request (200)"},
		{screening, 200, "", &no, 0, true, "Refused the test request (200)"},
		{screening, 200, "", nil, 0, false, "Answered 200 without allowing or refusing the test request"},
		{screening, 0, "timeout", nil, 10 * time.Second, false, "No answer within 10 seconds"},
		{screening, 0, "timeout", nil, time.Second, false, "No answer within 1 second"},
		{export, 0, "dns", nil, 0, false, "Host not found"},
		{export, 0, "credentials", nil, 0, false, "AWS refused the role. Check its trust policy."},
		{export, 0, "later", nil, 0, false, "Connection failed"},
	} {
		result := pluginTestResult{pluginTestPlace: pluginTestPlace{Plugin: test.plugin}, Status: test.status, Error: test.failure, Allowed: test.allowed}
		result.describe(test.waited)
		if result.Passed != test.passed || result.Message != test.message {
			t.Errorf("%s %d %q: got %v %q, want %v %q", test.plugin, test.status, test.failure, result.Passed, result.Message, test.passed, test.message)
		}
	}
}
