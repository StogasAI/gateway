package policy

import (
	"cmp"
	"crypto/sha512"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"math/big"
	"slices"
	"sort"
	"strings"
	"unsafe"

	"cel.dev/cel-go/common/types"
)

// Query shares each source's checked filter instead of compiling a new
// concatenation for every key. Sort expressions run once per candidate.
type Query struct {
	Filters []*CELExpression `json:"filters,omitempty"`
	OrderBy []Sort           `json:"orderBy"`
}

// Sort is one routing criterion: a CEL expression in By, which Direction
// orders asc by default, or a list of selectors in Models, which ranks a
// candidate by the first one that holds it. Missing values and unlisted
// candidates sort last. A random() criterion has no direction.
type Sort struct {
	By         string     `json:"by,omitempty"`
	Direction  string     `json:"direction,omitempty"`
	Models     *Selectors `json:"models,omitempty"`
	expression *CELExpression
	// rank gives the place of a candidate among what a list names, and whether
	// the list names it.
	rank func(names *Names, path *Path) (place int, listed bool)
}

const sortKinds = "each routing.sort criterion takes by or models"

// UnmarshalJSON requires exactly one kind, so an empty by cannot sit beside
// a list unnoticed.
func (s *Sort) UnmarshalJSON(raw []byte) error {
	var members map[string]json.RawMessage
	if err := json.Unmarshal(raw, &members); err != nil {
		return err
	}
	type plain Sort
	var value plain
	if err := decodeStrict(raw, &value); err != nil {
		return err
	}
	_, by := members["by"]
	if _, models := members["models"]; by == models {
		return configError(sortKinds)
	}
	*s = Sort(value)
	return nil
}

// key identifies what a criterion compares. A later criterion with the key
// of an earlier one can never break its ties, whatever its direction: values
// that tie one way tie the other. Composition keeps the first.
func (s *Sort) key() string {
	if s.Models != nil {
		return "models\x00" + strings.Join(s.Models.entries, "\x00")
	}
	by := strings.TrimSpace(s.By)
	if s.expression != nil && s.expression.normalized != "" {
		by = s.expression.normalized
	}
	return "by\x00" + by
}

// CompositionBytes estimates this configuration's own retained structures.
// Sources own their strings, programs and plugins; composition borrows them.
func (c *Config) CompositionBytes() int64 {
	if c == nil {
		return 0
	}
	total := int64(unsafe.Sizeof(*c)) + int64(cap(c.sources))*int64(unsafe.Sizeof(ScopedSource{})) + c.copiedBytes
	total += int64(cap(c.PluginSources))*8 + int64(cap(c.pluginOrigins))*int64(unsafe.Sizeof(Origin{}))
	total += int64(cap(c.ActiveEncryptedPlugins))*int64(unsafe.Sizeof(EncryptedPlugins{})) + int64(cap(c.RequiredEncryptionKeys))*16
	total += int64(cap(c.ActiveLimits)) * int64(unsafe.Sizeof(LimitMatch{}))
	if c.Access != nil {
		total += int64(unsafe.Sizeof(*c.Access)) + int64(c.Access.schedule().periods())*int64(unsafe.Sizeof(Window{}))
	}
	if c.Routing.Query != nil {
		total += int64(unsafe.Sizeof(*c.Routing.Query)) + int64(cap(c.Routing.Query.Filters))*8
	}
	// The model lists are the policies' own, which count them.
	return total + int64(cap(c.Routing.Models))*8
}

func (e *CELExpression) MarshalJSON() ([]byte, error) { return json.Marshal(e.Source) }

// ProviderOrder ranks providers by their position in ids, as a request's
// provider.order lists them.
func ProviderOrder(ids []string) Sort {
	return Sort{rank: func(_ *Names, path *Path) (int, bool) {
		place := slices.Index(ids, path.Selection[ProviderKind])
		return place, place >= 0
	}}
}

// DeploymentsFirst ranks the listed deployments, which run at the service tier
// that a request prefers, before the rest and leaves them tied with each other.
func DeploymentsFirst(ids map[string]bool) Sort {
	return Sort{rank: func(_ *Names, path *Path) (int, bool) { return 0, ids[path.Selection[DeploymentKind]] }}
}

// WithSort returns a query that sorts by q's criteria with criterion placed at
// index at. It shares q's filters and leaves q unchanged.
func (q *Query) WithSort(at int, criterion Sort) *Query {
	out := &Query{}
	if q != nil {
		out.Filters = q.Filters
		out.OrderBy = slices.Insert(slices.Clone(q.OrderBy), min(at, len(q.OrderBy)), criterion)
	} else {
		out.OrderBy = []Sort{criterion}
	}
	return out
}

func CompileRouting(filter string, order []Sort) (*Query, error) {
	return compileRouting(filter, order, &celCompiler{prepare: true})
}

// A combined view uses stored, already validated expressions. It does not
// execute them and need not type-check every unchanged ancestor again.
func compileRouting(filter string, order []Sort, compiler *celCompiler) (*Query, error) {
	query := &Query{OrderBy: append([]Sort{}, order...)}
	if filter != "" {
		query.Filters = []*CELExpression{{Source: filter, kind: "boolean"}}
	}
	if err := query.validate(); err != nil {
		return nil, err
	}
	for i, filter := range query.Filters {
		expression, err := compiler.compile(filter.Source, true)
		if err != nil {
			return nil, err
		}
		query.Filters[i] = expression
	}
	for i := range query.OrderBy {
		criterion := &query.OrderBy[i]
		if criterion.Models != nil {
			criterion.rank = criterion.Models.Find
			continue
		}
		expression, err := compiler.compile(criterion.By, false)
		if err != nil {
			return nil, err
		}
		// A key that is the same for every candidate would order nothing.
		// random() differs per deployment without reading a field.
		switch {
		case expression.random && i != len(query.OrderBy)-1:
			return nil, configError("random() must be the last sort criterion")
		case expression.random && criterion.Direction != "":
			return nil, configError("random() takes no sort direction")
		case !expression.random && compiler.prepare && expression.reads&readsRecords == 0:
			return nil, configError("routing.sort expressions must read author, model, deployment, route, provider or credential fields")
		case !expression.random && criterion.Direction == "":
			criterion.Direction = "asc"
		}
		criterion.expression = expression
	}
	return query, nil
}

// ExpressionBytes accounts for the checked programs retained by this source.
// Shared source references are charged once by the owning policy cache.
func (c *Config) ExpressionBytes() int64 {
	seen := map[*CELExpression]bool{}
	var total int64
	c.visitExpressions(func(expression *CELExpression) {
		if expression != nil && !seen[expression] {
			seen[expression] = true
			total += expression.bytes
		}
	})
	return total
}

func (c *Config) visitExpressions(add func(*CELExpression)) {
	if c == nil || c.Routing.Query == nil {
		return
	}
	for _, expression := range c.Routing.Query.Filters {
		add(expression)
	}
	for _, criterion := range c.Routing.Query.OrderBy {
		add(criterion.expression)
	}
}

func (q *Query) validate() error {
	if q == nil {
		return nil
	}
	if len(q.Filters) == 0 && len(q.OrderBy) == 0 {
		return configError("routing requires a filter or sort")
	}
	if len(q.OrderBy) > MaxSorts {
		return configError("use no more than four sort criteria")
	}
	for _, filter := range q.Filters {
		if filter == nil || strings.TrimSpace(filter.Source) == "" || len(filter.Source) > MaxCELBytes {
			return configError("routing filter is invalid")
		}
	}
	seen := map[string]bool{}
	for i := range q.OrderBy {
		item := &q.OrderBy[i]
		if (item.By != "") == (item.Models != nil) {
			return configError(sortKinds)
		}
		key := item.key()
		if seen[key] {
			return configError("routing.sort criteria must be unique")
		}
		seen[key] = true
		if item.Models != nil {
			if err := item.validateModels(); err != nil {
				return err
			}
			continue
		}
		if item.Direction != "" && item.Direction != "asc" && item.Direction != "desc" {
			return configError("sort direction must be asc or desc")
		}
		if strings.TrimSpace(item.By) == "" || len(item.By) > MaxCELBytes {
			return configError("routing sort expression size is invalid")
		}
	}
	return nil
}

// validateModels checks a criterion's list, whose order is that in which to try what it names.
func (s *Sort) validateModels() error {
	if s.Direction != "" {
		return configError("a models list of routing.sort takes no direction; list the models in the order to try")
	}
	if len(s.Models.entries) == 0 {
		return configError("a models list of routing.sort requires at least one entry")
	}
	if err := s.Models.validate("routing.sort models"); err != nil {
		return err
	}
	seen := make(map[string]bool, len(s.Models.entries))
	for _, entry := range s.Models.entries {
		if seen[entry] {
			return configError("routing.sort models lists %s twice", entry)
		}
		seen[entry] = true
	}
	return nil
}

// FirstFailure returns the index of the first filter that removes a candidate,
// or -1, and whether that filter read only available fields.
func (q *Query) FirstFailure(values Values) (index int, known bool, err error) {
	if q == nil {
		return -1, true, nil
	}
	for i, filter := range q.Filters {
		known, matches, _, err := filter.Evaluate(values)
		if err != nil {
			return i, true, fmt.Errorf("routing filter evaluation failed: %w", err)
		}
		if !known || !matches {
			return i, known, nil
		}
	}
	return -1, true, nil
}

// Refuses returns the index of the first filter that is false for a model whatever deployment
// serves it, or -1, reading the model and its author alone from the values that facts returns. A
// request that names no model leaves such a model out before it reads the model's deployments. A
// filter that fails here refuses nothing, since it fails again for each candidate.
func (q *Query) Refuses(facts func() Values) int {
	if q == nil {
		return -1
	}
	var values Values
	for i, filter := range q.Filters {
		if !filter.model {
			continue
		}
		if values == nil {
			values = facts()
		}
		if known, matches, _, err := filter.Evaluate(values); err == nil && known && !matches {
			return i
		}
	}
	return -1
}

// Sort returns indexes in order and, for each position after the first,
// whether that candidate ties the one before it on every criterion. Missing
// values and unlisted candidates sort last in either direction, and tied ones
// keep their input order. Evaluation errors reject the whole ordering.
//
// random(weight) gives each deployment the key -ln(u) / weight, with u in (0, 1)
// taken from SHA-512 of the request's seed, the criterion's position and the
// deployment's ID, and sorts the keys ascending (Efraimidis and Spirakis, as
// weighted rendezvous hashing). Over many seeds each deployment comes first in
// the share that its weight sets, and the rest follow as weighted sampling
// without replacement, while one seed always gives one order, and a deployment
// that is added or removed moves only the seeds that it takes or held. A weight
// below 1 counts as missing. seed runs only for a random() criterion. Without
// one, as in a simulation, which has no request, random() orders deployments by
// weight, the heaviest first, then by ID.
func (q *Query) Sort(candidates []Values, seed func() uint64) ([]int, []bool, error) {
	order := make([]int, len(candidates))
	for i := range order {
		order[i] = i
	}
	ties := make([]bool, len(candidates))
	if q == nil || len(q.OrderBy) == 0 {
		for i := 1; i < len(ties); i++ {
			ties[i] = true
		}
		return order, ties, nil
	}
	type item struct {
		value   Value
		number  float64
		present bool
	}
	type drawKey struct {
		criterion  int
		deployment string
	}
	keys := make([][]item, len(candidates))
	draws := map[drawKey]float64{}
	for i, candidate := range candidates {
		keys[i] = make([]item, len(q.OrderBy))
		for j := range q.OrderBy {
			criterion := &q.OrderBy[j]
			if criterion.rank != nil {
				context := candidate.PolicyContext()
				if place, listed := criterion.rank(context.Names, &context.Records.Path); listed {
					keys[i][j] = item{number: float64(place), present: true}
				}
				continue
			}
			if criterion.expression == nil {
				return nil, nil, configError("routing sort has not been compiled")
			}
			result, _, err := criterion.expression.evaluate(candidate)
			if err != nil {
				return nil, nil, fmt.Errorf("routing sort evaluation failed: %w", err)
			}
			if types.IsUnknown(result) {
				continue
			}
			if criterion.expression.random {
				weight, ok := result.(types.Int)
				if !ok {
					return nil, nil, configError("routing sort returned an invalid value")
				}
				id, present := candidate.PolicyValue("deployment.id")
				if weight < 1 || !present {
					continue
				}
				number := -float64(weight)
				if seed != nil {
					key := drawKey{j, id.String}
					draw, drawn := draws[key]
					if !drawn {
						draw = rendezvousDraw(seed(), j, id.String)
						draws[key] = draw
					}
					number = draw / float64(weight)
				}
				keys[i][j] = item{value: id, number: number, present: true}
				continue
			}
			value := Value{Type: criterion.expression.kind}
			switch result := result.(type) {
			case types.Bool:
				value.Boolean = bool(result)
			case types.Int:
				value.Integer = big.NewInt(int64(result))
			case types.String:
				value.String = string(result)
			case celDecimal:
				value.Decimal = result.Decimal
			default:
				return nil, nil, configError("routing sort returned an invalid value")
			}
			keys[i][j] = item{value: value, present: true}
		}
	}
	// compare orders two candidates: negative when a comes first.
	compare := func(a, b int) int {
		left, right := keys[a], keys[b]
		for i := range q.OrderBy {
			criterion := &q.OrderBy[i]
			if left[i].present != right[i].present {
				if left[i].present {
					return -1
				}
				return 1
			}
			if !left[i].present {
				continue
			}
			var comparison int
			if criterion.rank != nil {
				comparison = cmp.Compare(left[i].number, right[i].number)
			} else if criterion.expression.random {
				// Candidates of one deployment tie, and other deployments follow by ID.
				comparison = cmp.Or(cmp.Compare(left[i].number, right[i].number), strings.Compare(left[i].value.String, right[i].value.String))
			} else {
				comparison = compareValues(left[i].value, right[i].value)
			}
			if comparison == 0 {
				continue
			}
			if criterion.Direction == "desc" {
				return -comparison
			}
			return comparison
		}
		return 0
	}
	sort.SliceStable(order, func(a, b int) bool { return compare(order[a], order[b]) < 0 })
	for i := 1; i < len(order); i++ {
		ties[i] = compare(order[i-1], order[i]) == 0
	}
	return order, ties, nil
}

// rendezvousDraw is Exp(1) from SHA-512 of a request's seed, a random() criterion's position and
// a deployment's ID: -ln(u), with u in (0, 1) from the hash's first 53 bits.
func rendezvousDraw(seed uint64, criterion int, deployment string) float64 {
	input := make([]byte, 16, 16+len(deployment))
	binary.BigEndian.PutUint64(input[:8], seed)
	binary.BigEndian.PutUint64(input[8:], uint64(criterion))
	sum := sha512.Sum512(append(input, deployment...))
	return -math.Log((float64(binary.BigEndian.Uint64(sum[:8])>>11) + 0.5) / (1 << 53))
}
