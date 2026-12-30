package stogas

// ChutesAdapter serves the open models that Chutes runs, which have no tool that a provider bills.
type ChutesAdapter struct {
	DefaultAdapter
}

func (a ChutesAdapter) SanitizeRequest(state *State) error {
	if err := a.DefaultAdapter.SanitizeRequest(state); err != nil {
		return err
	}
	state.Resolution.SendReasoningOffAsSwitch(true)
	return nil
}
