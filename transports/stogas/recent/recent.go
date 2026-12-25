// Package recent holds what was used lately and forgets the rest.
package recent

// Map keeps at least the size entries that were put last, and at most twice as many. It forgets in
// halves, so no entry needs a list or a timer of its own, and no call searches the others.
type Map[K comparable, V any] struct {
	size       int
	young, old map[K]V
}

func NewMap[K comparable, V any](size int) *Map[K, V] {
	return &Map[K, V]{size: size, young: make(map[K]V)}
}

// Get returns the entry of a key, or the zero value of one that is unknown or forgotten.
func (m *Map[K, V]) Get(key K) V {
	if value, found := m.young[key]; found {
		return value
	}
	return m.old[key]
}

// Put replaces the entry of a key.
func (m *Map[K, V]) Put(key K, value V) {
	if _, found := m.young[key]; !found && len(m.young) >= m.size {
		m.young, m.old = make(map[K]V), m.young
	}
	delete(m.old, key)
	m.young[key] = value
}

func (m *Map[K, V]) Len() int { return len(m.young) + len(m.old) }
