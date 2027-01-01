package clock

import (
	"math"
	"testing"
)

func TestCorrectionIsInPartsPerMillion(t *testing.T) {
	correction := CorrectionPPM()
	if correction == nil {
		t.Skip("this system lets no process read the clock's correction")
	}
	// The kernel accepts no correction beyond 500.
	if math.Abs(*correction) > 500 {
		t.Fatalf("correction = %g parts per million", *correction)
	}
}
