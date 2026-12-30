package policy

import (
	"errors"
	"sync"

	"cel.dev/cel-go/cel"
	celcost "cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

const (
	// MaxPolicyCELCost is what one policy's expressions may cost for one
	// candidate of a request. A unit takes about 200 ns, so that is 20 ms, and
	// also the longest that one evaluation holds a processor.
	MaxPolicyCELCost = 100_000
	// MaxRequestCELCost is what all policies of one request may cost together,
	// for all of its candidates: about 0.8 seconds. It holds one allowance for
	// each policy of the longest chain and for the request's own, so for one
	// candidate no chain can pass it.
	MaxRequestCELCost = (MaxSources + 1) * MaxPolicyCELCost
	// celCostModel is the revision of cel-go's cost rules that charges every
	// expression. It is pinned so that a newer cel-go cannot change which
	// requests a saved policy passes; move it when the new units are measured.
	celCostModel = 1
	// celPatternWork is how many instructions of a pattern cost one unit: a
	// match runs 32 of them in about 150 ns.
	celPatternWork = 32
)

var ErrPolicyWorkLimit = errors.New("policy evaluation exceeded the work limit")

// WorkLimitError holds the policy to simplify: the one whose expressions cost
// more than its allowance.
type WorkLimitError struct {
	// Total is set when the policies of the request together cost more than its
	// total. The error then holds the one that cost the most.
	Total bool
	work  *policyWork
	// unstarted is set when the expression did not run, because another one
	// had used the allowance or the total up.
	unstarted bool
}

// Unstarted reports whether err is the work limit of an expression that did
// not run, so that a report names only the rule that used the allowance up.
func Unstarted(err error) bool {
	var limit *WorkLimitError
	return errors.As(err, &limit) && limit.unstarted
}

func (e *WorkLimitError) Error() string { return ErrPolicyWorkLimit.Error() }
func (e *WorkLimitError) Unwrap() error { return ErrPolicyWorkLimit }

// policyWork is the identity of one compiled policy, to which its expressions
// charge what they cost.
type policyWork struct{ expressions int }

// CELBudget belongs to one request. It bounds what the request's expressions
// cost and holds the results that they share.
//
// A policy's allowance bounds what its expressions cost for one candidate, so
// it never depends on how many deployments a request reaches. Each policy has
// its own, so no policy can use up another's, and policies of equal content,
// which compile once, share one. The total bounds what the request costs
// altogether. An evaluation stops at the step that passes either, so no
// expression has a bound of its own: one that runs once for a request, over a
// list as long as the client chose, may use the whole allowance.
type CELBudget struct {
	policies map[*policyWork]*policyCost
	total    uint64
	// dearest is the policy that has cost the most, which the request's total
	// names once it is used up.
	dearest *policyCost
	stopped bool
	// results holds what each expression gave for the records that it reads. The
	// candidates that share those records, and the policies that hold an equal
	// expression, take it for one unit instead of running it again.
	results map[resultKey]ref.Val
	// activated holds what a chain's policies combine to under each set of
	// matched rules and limits. The candidates of a request mostly match the
	// same ones.
	activated map[activationKey]*Config
}

// policyCost is what the expressions of one policy have cost in a request.
type policyCost struct {
	work *policyWork
	// highest is the most that one evaluation of each expression cost, and
	// candidate their sum, which is the most that the policy cost for one
	// candidate.
	highest          []uint64
	candidate, total uint64
	stopped          bool
}

func NewCELBudget() *CELBudget {
	return &CELBudget{policies: make(map[*policyWork]*policyCost), results: make(map[resultKey]ref.Val), activated: make(map[activationKey]*Config)}
}

// ForgetResults drops what the expressions gave, once the facts of the request
// change. What they cost still counts.
func (b *CELBudget) ForgetResults() { clear(b.results) }

// activationKey is a chain and which of its rules and limits matched, a byte
// for each in the chain's order.
type activationKey struct {
	chain   *Config
	matched string
}

func (b *CELBudget) policy(work *policyWork) *policyCost {
	policy := b.policies[work]
	if policy == nil {
		policy = &policyCost{work: work, highest: make([]uint64, work.expressions)}
		b.policies[work] = policy
	}
	return policy
}

// left is what an evaluation of one of the policy's expressions may cost.
func (b *CELBudget) left(policy *policyCost, expression int) uint64 {
	return min(MaxPolicyCELCost-policy.candidate+policy.highest[expression], MaxRequestCELCost-b.total)
}

// charge counts an evaluation, and fails when it cost more than what was left.
// Nothing more then runs: of the policy, or of the request when its total is
// what was used up.
func (b *CELBudget) charge(policy *policyCost, expression int, cost uint64) error {
	if highest := &policy.highest[expression]; cost > *highest {
		policy.candidate += cost - *highest
		*highest = cost
	}
	policy.total += cost
	b.total += cost
	if b.dearest == nil || policy.total > b.dearest.total {
		b.dearest = policy
	}
	switch {
	case policy.candidate > MaxPolicyCELCost:
		policy.stopped = true
		return &WorkLimitError{work: policy.work}
	case b.total > MaxRequestCELCost:
		b.stopped = true
		return &WorkLimitError{Total: true, work: b.dearest.work}
	}
	return nil
}

// celCosts costs the calls that cel-go charges without regard to their work.
// A function of one string, such as size and the conversions, reads the
// string, and cel-go charges it one unit at any length; it costs what cel-go
// charges every other read of a string.
type celCosts struct{}

func (celCosts) CallCost(function, _ string, args []ref.Val, _ ref.Val) *uint64 {
	var cost uint64
	switch {
	case function == overloads.Matches:
		work, _ := args[1].(types.Uint)
		cost = 1 + uint64(work)/celPatternWork
	case len(args) == 1 && args[0].Type() == types.StringType:
		cost = 1 + celcost.SafeCeil(float64(len(args[0].(types.String)))*0.1)
	default:
		return nil
	}
	return &cost
}

// celCostTracker holds the cost rules. Each evaluation takes a copy with its
// own limit, which a program of its own would fix when it is built.
var celCostTracker = sync.OnceValues(func() (*celcost.Tracker, error) {
	return celcost.NewTracker(celCosts{}, celcost.ModelVersion(celCostModel))
})

// celRun evaluates a program and returns what it cost. It stops at the step
// that passes limit, and inside a pattern's match.
func celRun(program cel.Program, activation celPolicyActivation, limit uint64) (ref.Val, uint64, error) {
	shared, err := celCostTracker()
	if err != nil {
		return nil, 0, err
	}
	frame, err := interpreter.NewExecutionFrame(activation)
	if err != nil {
		return nil, 0, err
	}
	defer frame.Close()
	tracker, _ := shared.Clone()
	tracker.Limit = &limit
	frame.SetCostTracker(tracker)
	result, _, err := program.Eval(frame)
	return result, tracker.ActualCost(), err
}
