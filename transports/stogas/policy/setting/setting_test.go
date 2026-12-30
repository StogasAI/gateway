package setting

import (
	"errors"
	"testing"
)

func TestNumberSeparatesThousands(t *testing.T) {
	for number, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 65535: "65,535", 1234567: "1,234,567", 1000000000: "1,000,000,000"} {
		if got := Number(number); got != want {
			t.Errorf("%d reads %s, want %s", number, got, want)
		}
	}
}

// An issue of a part stands in the whole at the place of the part. Other errors say nothing about a policy, so they pass
// as they are.
func TestWithinPutsAnIssueInItsPlace(t *testing.T) {
	for _, tc := range []struct{ place, part, want string }{
		{"rules.night", "output.maxTokens", "rules.night.output.maxTokens"},
		{"rules.night", "", "rules.night"},
		{"", "output", "output"},
		{"", "", ""},
	} {
		issue, ok := errors.AsType[*Issue](Within(tc.place, At(tc.part, "Use %d", 1)))
		if !ok || issue.Path != tc.want || issue.Message != "Use 1" || !errors.Is(issue, ErrInvalid) {
			t.Errorf("%q in %q: %+v", tc.part, tc.place, issue)
		}
	}
	other := errors.New("no memory")
	if Within("rules", other) != other || Within("rules", nil) != nil || errors.Is(other, ErrInvalid) {
		t.Error("an error that names no setting changed")
	}
}
