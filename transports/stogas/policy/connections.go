package policy

// Connections returns the connection modes and the key exchanges that the policies accept from
// every request, in the order in which this release lists them. It reads their access lists and
// those of their rules without a condition. A rule with one can refuse more, which only a request
// decides.
func (c *Config) Connections() (modes, exchanges []string, err error) {
	var access Access
	if c != nil {
		if c.conditional {
			if c, err = c.activate(c.unconditional()); err != nil {
				return nil, nil, err
			}
		}
		if c.Access != nil {
			access = *c.Access
		}
	}
	return access.Transports.admitted(transports), access.KeyExchanges.admitted(keyExchanges), nil
}

// unconditional matches the rules that have no condition, as activate reads the matches.
func (c *Config) unconditional() []byte {
	var matched []byte
	for _, entry := range c.sources {
		for _, rule := range entry.Value.Rules {
			switch {
			case rule.ReportOnly:
			case rule.When == nil:
				matched = append(matched, 1)
			default:
				matched = append(matched, 0)
			}
		}
		// A limit counts requests and refuses no connection.
		matched = append(matched, make([]byte, len(entry.Value.Limits))...)
	}
	return matched
}

// admitted returns the values that the lists admit, never nil.
func (l *Lists) admitted(values []string) []string {
	admitted := []string{}
	for _, value := range values {
		if l.admits(value) {
			admitted = append(admitted, value)
		}
	}
	return admitted
}
