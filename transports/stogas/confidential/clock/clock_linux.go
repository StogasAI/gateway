package clock

import "golang.org/x/sys/unix"

// Synchronized reads the kernel's NTP synchronization state.
func Synchronized() bool {
	var timex unix.Timex
	_, err := unix.Adjtimex(&timex)
	return err == nil && timex.Status&unix.STA_UNSYNC == 0
}

// CorrectionPPM reads by how many parts per million the daemon speeds the clock
// up, or slows it down when negative. It corrects at most 495 and sets a clock
// that runs further off than that again and again. Nil means an unknown one.
func CorrectionPPM() *float64 {
	var timex unix.Timex
	if _, err := unix.Adjtimex(&timex); err != nil {
		return nil
	}
	// The kernel counts in units of 2^-16 parts per million.
	correction := float64(timex.Freq) / (1 << 16)
	return &correction
}
