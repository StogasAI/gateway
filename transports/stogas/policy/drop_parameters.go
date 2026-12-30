package policy

import (
	"bytes"
	"encoding/json"
	"slices"
)

// DropParameters says which parameters of a request a deployment without them may leave out: every one with true,
// which is what applies without a policy, none with false, or else those that allow, when present, lists and deny does
// not. A deployment that would leave out another one does not serve the request, and the request fails when none is
// left. OpenRouter offers the same choice for all parameters together, as require_parameters, and so does LiteLLM, as
// drop_params.
type DropParameters Lists

func (d *DropParameters) UnmarshalJSON(raw []byte) error {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		*d = DropParameters{sorted: true}
		return nil
	case "false":
		*d = DropParameters{Allow: []string{}, sorted: true}
		return nil
	}
	var lists Lists
	if decodeStrict(raw, &lists) != nil {
		return configError("routing.dropParameters must be true, false, or an object with allow or deny lists of parameters")
	}
	if lists.Allow != nil && len(lists.Allow) == 0 {
		return configError("routing.dropParameters.allow requires at least one parameter; use false to allow none")
	}
	for _, value := range slices.Concat(lists.Allow, lists.Deny) {
		if name, known := meantParam(value); known && name != value && RequestParams[name] {
			return configError("routing.dropParameters has %q; use %q", value, name)
		}
	}
	if err := lists.validate("routing.dropParameters", "parameter", droppedDomain.hint, droppedDomain.valid); err != nil {
		return err
	}
	*d = DropParameters(lists)
	return nil
}

func (d DropParameters) MarshalJSON() ([]byte, error) {
	lists := Lists(d)
	switch {
	case d.Allow == nil && len(d.Deny) == 0:
		return []byte("true"), nil
	case d.Allow != nil && !slices.ContainsFunc(d.Allow, lists.admits):
		return []byte("false"), nil
	}
	return json.Marshal(lists)
}

// Refuses returns the parameters among dropped that a deployment may not leave out.
func (d *DropParameters) Refuses(dropped []string) []string {
	return slices.DeleteFunc(slices.Clone(dropped), (*Lists)(d).admits)
}

// DropParameters returns which parameters the policies let a deployment leave out, or nil where none says.
func (c *Config) DropParameters() *DropParameters {
	if c == nil {
		return nil
	}
	return c.Routing.DropParameters
}

// DropParametersOrigin locates the first policy that does not let a deployment leave out one of these parameters.
func (c *Config) DropParametersOrigin(dropped []string) (Origin, bool) {
	return c.first(permissionDropParameters, func(source *Source, _ Permission) bool {
		return len(source.Config.Routing.DropParameters.Refuses(dropped)) > 0
	})
}
