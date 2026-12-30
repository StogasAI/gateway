package redaction

import "testing"

// MAC addresses match in the three ways that IEEE 802 writes them, and longer runs of groups, decimal digits
// alone and the broadcast address stay.
func TestMACAddressesMatchAsWholeRuns(t *testing.T) {
	t.Parallel()
	requirePresetRedacts(t, PatternIPAddress, []struct{ input, want string }{
		{"MAC 00:1A:2B:3C:4D:5E", "MAC <MAC_ADDRESS>"},
		{"hwaddr:00:1a:2b:3c:4d:5e", "hwaddr:<MAC_ADDRESS>"},
		{"00-1A-2B-3C-4D-5E", "<MAC_ADDRESS>"},
		{"Cisco 001a.2b3c.4d5e.", "Cisco <MAC_ADDRESS>."},
		{`{"mac":"aa:bb:cc:dd:ee:ff"}`, `{"mac":"<MAC_ADDRESS>"}`},
		{"link/ether 3c:22:fb:12:34:56 brd ff:ff:ff:ff:ff:ff", "link/ether <MAC_ADDRESS> brd ff:ff:ff:ff:ff:ff"},
		{"12:34:56:78:90:12", "12:34:56:78:90:12"},
		{"2024.1201.0001", "2024.1201.0001"},
		{"00:1a:2b:3c:4d:5e:6f", "00:1a:2b:3c:4d:5e:6f"},
		{"00:1a:2b:3c:4d", "00:1a:2b:3c:4d"},
		{"00:1a-2b:3c:4d:5e", "00:1a-2b:3c:4d:5e"},
		{"x00:1a:2b:3c:4d:5e", "x00:1a:2b:3c:4d:5e"},
		{"00:1a:2b:3c:4d:5e_x", "00:1a:2b:3c:4d:5e_x"},
		{"1234.5678.9abc.def0", "1234.5678.9abc.def0"},
		{"fingerprint 16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48", "fingerprint 16:27:ac:a5:76:28:2d:36:63:1b:56:4d:eb:df:a6:48"},
		{"2001:db8:aa:bb:cc:dd:ee:ff", "<IP_ADDRESS>"},
		{"fe80::aa:bb:cc:dd:ee:ff", "<IP_ADDRESS>"},
	})
}
