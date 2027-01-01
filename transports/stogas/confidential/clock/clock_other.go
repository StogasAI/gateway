//go:build !linux

package clock

// Synchronized requires the Linux kernel's NTP state.
func Synchronized() bool {
	return false
}

// CorrectionPPM requires the Linux kernel's NTP state.
func CorrectionPPM() *float64 {
	return nil
}
