package policy

import (
	"bytes"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"slices"

	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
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
	if jsontext.Value(raw).Kind() != '{' {
		return configError(`Use true | false, or an object with "allow", "deny" or both, each a list of parameters`)
	}
	var lists Lists
	if err := setting.Decode(raw, &lists); err != nil {
		return err
	}
	if lists.Allow != nil && len(lists.Allow) == 0 {
		return setting.At("allow", noneAllowed)
	}
	if err := lists.validate(func(name string) string {
		if RequestParams[name] {
			return ""
		}
		if meant := ParamOf(name); RequestParams[meant] {
			return fmt.Sprintf("Use %q", meant)
		}
		return `Use the name of a parameter that a deployment can leave out, such as "seed", or "unknown_fields"`
	}); err != nil {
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
