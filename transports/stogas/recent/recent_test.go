package recent

import "testing"

func TestMapForgetsWhatWasPutLongestAgo(t *testing.T) {
	m := NewMap[int, string](3)
	if m.Get(1) != "" || m.Len() != 0 {
		t.Fatal("an empty map holds something")
	}
	for key := range 5 {
		m.Put(key, "first")
	}
	// Whatever is put again stays, however many others come between its uses.
	for key := 5; key < 100; key++ {
		m.Put(0, "again")
		m.Put(key, "later")
		for _, recent := range []int{0, key, key - 1} {
			if m.Get(recent) == "" {
				t.Fatalf("forgot %d after %d", recent, key)
			}
		}
		if m.Len() < 3 || m.Len() > 6 {
			t.Fatalf("holds %d entries", m.Len())
		}
	}
	if m.Get(1) != "" || m.Get(90) != "" || m.Get(0) != "again" {
		t.Fatal("kept what nobody used, or an earlier value")
	}
}
