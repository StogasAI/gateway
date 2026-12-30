package policy

import (
	"errors"
	"fmt"
	"reflect"
	"regexp/syntax"
	"slices"
	"strings"
	"sync"
	"time"
	"unique"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	celcost "cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"

	"github.com/maximhq/bifrost/transports/stogas/meteredregexp"
)

const (
	MaxCELBytes = 16 << 10
	// MaxPolicyCELCost is what one policy's expressions may cost for one
	// candidate of a request. A unit takes about 200 ns, so that is 20 ms, and
	// also the longest that one evaluation holds a processor.
	MaxPolicyCELCost = 100_000
	// celCostModel is the revision of cel-go's cost rules that charges every
	// expression. It is pinned so that a newer cel-go cannot change which
	// requests a saved policy passes; move it when the new units are measured.
	celCostModel = 1
	// celPatternWork is how many instructions of a pattern cost one unit: a
	// match runs 32 of them in about 150 ns.
	celPatternWork = 32
	// MaxCELPatternInstructions bounds one compiled pattern.
	MaxCELPatternInstructions = 4_096
	// MaxFolderSources is how deep folders nest, and MaxRoleSources is how many
	// roles one member holds. Control enforces both when it saves.
	MaxFolderSources = 4
	MaxRoleSources   = 30
	// MaxSources is the most saved policies that one request can have: the
	// organization's, each holding folder's, each role's, the member's, the
	// credential's and the key's.
	MaxSources = 1 + MaxFolderSources + MaxRoleSources + 3
	// MaxRequestCELCost is what all policies of one request may cost together,
	// for all of its candidates: about 0.8 seconds. It holds one allowance for
	// each policy of the longest chain and for the request's own, so for one
	// candidate no chain can pass it.
	MaxRequestCELCost = (MaxSources + 1) * MaxPolicyCELCost
	MaxSourceCELNodes = 4_096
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

// CELExpression is immutable and can be evaluated concurrently. Source remains
// the reviewable representation; programs live only in the gateway's cache.
type CELExpression struct {
	Source     string
	normalized string
	// text is normalized as one value for every equal expression.
	text    unique.Handle[string]
	program cel.Program
	kind    string
	bytes   int64
	// reads is what a checked expression reads.
	reads recordSet
	// model is set on checked expressions that read the candidate's model or its author and test no
	// other record's fact for presence, so a filter among them can be false for a model whatever
	// deployment serves it (Query.Refuses). A fact that is missing reads as unknown, but has() reads
	// it as absent.
	model bool
	// random marks a sort criterion that is one random(weight) call.
	random bool
	// work is the policy that evaluations charge, and index the expression's
	// place among those of the policy.
	work  *policyWork
	index int
	// named is set on an expression that compares a catalog ID with a constant, which each
	// catalog's names read again.
	named *namedProgram
}

var celEnvironment = sync.OnceValues(newCELEnvironment)

type celCompiler struct {
	prepare     bool
	nodes       int
	expressions map[string]*CELExpression
	policy      *policyWork
}

// work is the one identity of everything that this compiler compiles.
func (c *celCompiler) work() *policyWork {
	if c.policy == nil {
		c.policy = new(policyWork)
	}
	return c.policy
}

func CompileCEL(source string) (*CELExpression, error) {
	return compileCEL(source, true)
}

func compileCEL(source string, condition bool) (*CELExpression, error) {
	return (&celCompiler{prepare: true}).compile(source, condition)
}

func (c *celCompiler) compile(source string, condition bool) (*CELExpression, error) {
	if len(source) == 0 || len(source) > MaxCELBytes {
		return nil, configError("CEL expression must contain 1–%d bytes", MaxCELBytes)
	}
	if expression := c.expressions[source]; expression != nil {
		if c.prepare && condition && expression.kind != "boolean" {
			return nil, configError("CEL condition must return a boolean")
		}
		return expression, nil
	}
	environment, err := celEnvironment()
	if err != nil {
		return nil, err
	}
	parsed, issues := environment.Parse(source)
	if issues.Err() != nil {
		return nil, configError("invalid CEL expression: %v", issues.Err())
	}
	nodes := 0
	ast.PostOrderVisit(parsed.NativeRep().Expr(), ast.NewExprVisitor(func(ast.Expr) { nodes++ }))
	if c.nodes+nodes > MaxSourceCELNodes {
		return nil, configError("source policy exceeds the %d-node CEL compilation limit", MaxSourceCELNodes)
	}
	c.nodes += nodes
	if c.expressions == nil {
		c.expressions = make(map[string]*CELExpression)
	}
	if !c.prepare {
		// Stored policies need their AST identity and size for preview, but
		// do not need checked execution programs rebuilt on every detail read.
		normalized, err := cel.AstToString(parsed)
		if err != nil {
			return nil, configError("cannot normalize CEL expression: %v", err)
		}
		expression := &CELExpression{Source: source, normalized: normalized, random: randomCall(parsed.NativeRep().Expr())}
		c.expressions[source] = expression
		return expression, nil
	}
	checked, issues := environment.Check(parsed)
	if issues.Err() != nil {
		return nil, configError("invalid CEL expression: %s%v", listAdvice(parsed.NativeRep().Expr()), issues.Err())
	}
	if condition && !checked.OutputType().IsExactType(cel.BoolType) {
		return nil, configError("CEL condition must return a boolean")
	}
	kind := ""
	for name, valueType := range map[string]*cel.Type{"boolean": cel.BoolType, "integer": cel.IntType, "string": cel.StringType, "decimal": decimalCELType} {
		if checked.OutputType().IsExactType(valueType) {
			kind = name
		}
	}
	if kind == "" {
		return nil, configError("CEL sort expression must return a boolean, integer, string, or exact decimal")
	}
	var validationErr error
	// testsOther says that the expression tests a fact of a record other than the model and its
	// author for presence.
	testsOther := false
	patternBytes := 0
	// joined holds the calls that join two lists, and collected those of them
	// that a map or filter macro wrote to collect its result.
	joined, collected := map[int64]bool{}, map[int64]bool{}
	root := checked.NativeRep().Expr()
	ast.PostOrderVisit(root, ast.NewExprVisitor(func(expression ast.Expr) {
		if validationErr != nil {
			return
		}
		if expression.Kind() == ast.SelectKind {
			selection := expression.AsSelect()
			parent := checked.NativeRep().GetType(selection.Operand().ID())
			if parent.IsExactType(cel.DynType) {
				validationErr = configError("conditional settings require typed field access")
			}
			testsOther = testsOther || selection.IsTestOnly() && !modelCELType(parent)
		}
		// Every list holds text, numbers or booleans. cel-go charges a
		// comparison of two lists by their length alone, and a map or a list
		// of lists would hide the work of comparing what they hold.
		if read := checked.NativeRep().GetType(expression.ID()); read.Kind() == types.MapKind || expression.Kind() == ast.StructKind ||
			read.Kind() == types.ListKind && slices.ContainsFunc(read.Parameters(), func(element *types.Type) bool {
				return element.Kind() == types.ListKind || element.Kind() == types.MapKind
			}) {
			validationErr = configError("expressions cannot build maps, objects or lists of lists")
			return
		}
		if expression.Kind() == ast.ComprehensionKind {
			// map and filter collect with result + [element], which cel-go
			// appends in place.
			comprehension := expression.AsComprehension()
			step := comprehension.LoopStep()
			if step.Kind() == ast.CallKind && step.AsCall().FunctionName() == operators.Conditional && len(step.AsCall().Args()) == 3 {
				step = step.AsCall().Args()[1]
			}
			if step.Kind() == ast.CallKind && len(step.AsCall().Args()) == 2 {
				if result := step.AsCall().Args()[0]; result.Kind() == ast.IdentKind && result.AsIdent() == comprehension.AccuVar() {
					collected[step.ID()] = true
				}
			}
		}
		if expression.Kind() != ast.CallKind {
			return
		}
		call := expression.AsCall()
		args := call.Args()
		if call.FunctionName() == operators.Add && checked.NativeRep().GetType(expression.ID()).Kind() == types.ListKind {
			joined[expression.ID()] = true
		}
		switch call.FunctionName() {
		case overloads.TimeGetFullYear, overloads.TimeGetMonth, overloads.TimeGetDayOfYear, overloads.TimeGetDate,
			overloads.TimeGetDayOfMonth, overloads.TimeGetDayOfWeek, overloads.TimeGetHours, overloads.TimeGetMinutes,
			overloads.TimeGetSeconds, overloads.TimeGetMilliseconds:
			if len(args) == 1 && !validCELTimeZone(call.FunctionName(), args[0]) {
				validationErr = configError("time zone must be a quoted IANA name or UTC offset")
			}
		case "decimal":
			if len(args) != 1 || args[0].Kind() != ast.LiteralKind {
				validationErr = configError("decimal requires a quoted constant")
				return
			}
			text, ok := args[0].AsLiteral().(types.String)
			if _, valid := DecimalValue(string(text)); !ok || !valid {
				validationErr = configError("invalid exact decimal")
			}
		case "blendedPrice":
			if len(args) != 2 && len(args) != 3 {
				validationErr = configError("invalid price expression")
				return
			}
			for _, arg := range args {
				number, ok := arg.AsLiteral().(types.Int)
				if !ok || number < 0 || number > types.Int(maxPriceArgument) {
					validationErr = configError("price weights and prompt size must be nonnegative safe integer constants")
					return
				}
			}
			if args[0].AsLiteral().(types.Int)+args[1].AsLiteral().(types.Int) == 0 {
				validationErr = configError("price weights must have a positive total")
			}
		case "random":
			if condition || expression.ID() != root.ID() {
				validationErr = configError("random() can only be a whole sort criterion")
			}
		case overloads.Matches:
			// A pattern from the request or the catalog would compile on every
			// evaluation, at a size that no save checked, and fail on its first
			// unbalanced bracket.
			if len(args) == 0 || args[len(args)-1].Kind() != ast.LiteralKind {
				validationErr = configError("matches requires a quoted constant pattern")
				return
			}
			pattern, _ := args[len(args)-1].AsLiteral().(types.String)
			program, err := compileCELPattern(string(pattern))
			if err != nil {
				validationErr = err
				return
			}
			patternBytes += 512 + len(pattern) + len(program.Inst)*64
		case operators.Divide, operators.Modulo:
			if len(args) == 2 && args[1].Kind() == ast.LiteralKind && args[1].AsLiteral().Equal(types.IntZero) == types.True {
				validationErr = configError("division by zero")
			}
		}
	}))
	if validationErr != nil {
		return nil, validationErr
	}
	for id := range joined {
		// cel-go charges one unit to join lists of any length and reads the
		// joined list through every join, so a few joins would build a list
		// that costs far more to read than its length shows.
		if !collected[id] {
			return nil, configError("lists cannot be joined with +")
		}
	}
	constants := map[int64]string{}
	if err := checkFieldLiterals(checked.NativeRep(), root, nil, constants); err != nil {
		return nil, err
	}
	program, reads, err := celProgram(environment, checked)
	if err != nil {
		return nil, configError("invalid CEL program: %v", err)
	}
	// Account for the retained checked program separately from the source text.
	// Each node may retain its checked type, attributes, and evaluation wrapper.
	normalized, err := cel.AstToString(checked)
	if err != nil {
		return nil, configError("cannot normalize CEL expression: %v", err)
	}
	work := c.work()
	expression := &CELExpression{Source: source, normalized: normalized, text: unique.Make(normalized), program: program, kind: kind, bytes: int64(nodes*384 + 512 + patternBytes),
		reads: reads, model: reads&(readsAuthor|readsModel) != 0 && !testsOther, random: randomCall(root), work: work, index: work.expressions}
	work.expressions++
	if len(constants) > 0 {
		// It may hold a second program, for the names of the catalog in use.
		expression.named, expression.bytes = &namedProgram{checked: checked, constants: constants}, 2*expression.bytes
	}
	c.expressions[source] = expression
	return expression, nil
}

// celProgram builds the program of a checked expression, and returns what the
// expression reads.
func celProgram(environment *cel.Env, checked *cel.Ast) (cel.Program, recordSet, error) {
	parts := map[int64]resultKey{}
	reads := readsOf(ast.NavigateAST(checked.NativeRep()), checked.NativeRep().SourceInfo(), parts)
	program, err := environment.Program(checked, cel.EvalOptions(cel.OptOptimize), cel.OptimizeRegex(celMatches...), holdRequestParts(parts))
	return program, reads, err
}

// compileCELPattern compiles a pattern in regexp's steps, for the matcher
// that counts its work.
func compileCELPattern(pattern string) (*meteredregexp.Program, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, configError("invalid matches pattern: %v", err)
	}
	program, err := syntax.Compile(parsed.Simplify())
	if err != nil || len(program.Inst) > MaxCELPatternInstructions {
		return nil, configError("matches pattern compiles to more than %d instructions", MaxCELPatternInstructions)
	}
	return meteredregexp.NewProgram(program), nil
}

// celMatches puts a celMatch in place of every matches call when a program is
// built. cel-go's own replacement runs regexp, and an overload's name is what
// puts these ahead of it.
var celMatches = []*interpreter.RegexOptimization{
	{Function: overloads.Matches, OverloadID: overloads.Matches, RegexIndex: 1, Factory: newCELMatch},
	{Function: overloads.Matches, OverloadID: overloads.MatchesString, RegexIndex: 1, Factory: newCELMatch},
}

// celMatch is a matches call. It runs the pattern for as long as the
// evaluation's limit allows and costs the work that the match did. regexp
// cannot stop inside a match, and cel-go guesses a match's cost from the
// lengths of the text and the pattern, which is 250 times too little for a
// short pattern that compiles to a large program.
type celMatch struct {
	interpreter.InterpretableCall
	program *meteredregexp.Program
}

func newCELMatch(call interpreter.InterpretableCall, pattern string) (interpreter.InterpretableCall, error) {
	program, err := compileCELPattern(pattern)
	return &celMatch{InterpretableCall: call, program: program}, err
}

var celMatchers = sync.Pool{New: func() any { return new(meteredregexp.Machine) }}

func (m *celMatch) Eval(vars interpreter.Activation) ref.Val {
	return interpreter.EvalActivation(vars, m.Exec)
}

func (m *celMatch) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	value := m.Args()[0].Exec(frame)
	text, ok := value.(types.String)
	if !ok {
		return types.MaybeNoSuchOverloadErr(value)
	}
	tracker := frame.CostTracker()
	left := *tracker.Limit - min(*tracker.Limit, tracker.ActualCost())
	machine := celMatchers.Get().(*meteredregexp.Machine)
	matched := machine.Match(m.program, string(text), celcost.SafeMultiply(left, celPatternWork))
	work := machine.Work
	celMatchers.Put(machine)
	// The tracker costs a call from its arguments, so the work takes the
	// pattern's place. A match that the limit stopped costs more than what is
	// left, which ends the evaluation here.
	tracker.EvalBinary(frame, m.ID(), m, text, types.Uint(work), types.Bool(matched))
	return types.Bool(matched)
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

func randomCall(expression ast.Expr) bool {
	return expression.Kind() == ast.CallKind && expression.AsCall().FunctionName() == "random" && !expression.AsCall().IsMemberFunction()
}

// listAdvice says how to test a list field that an expression compares with a text, because
// cel-go's own error names only their types. It is a line of its own, or empty.
func listAdvice(root ast.Expr) (advice string) {
	comparisons := []string{operators.Equals, operators.NotEquals, overloads.Contains, overloads.StartsWith, overloads.EndsWith, overloads.Matches}
	ast.PostOrderVisit(root, ast.NewExprVisitor(func(expression ast.Expr) {
		if advice != "" || expression.Kind() != ast.CallKind || !slices.Contains(comparisons, expression.AsCall().FunctionName()) {
			return
		}
		call := expression.AsCall()
		operands := call.Args()
		if call.IsMemberFunction() {
			operands = append([]ast.Expr{call.Target()}, operands...)
		}
		for index, operand := range operands {
			path := selectedPath(operand)
			if fieldType, _ := FieldType(path); fieldType != "string_list" || len(operands) != 2 {
				continue
			}
			if text, ok := operands[1-index].AsLiteral().(types.String); ok {
				advice = fmt.Sprintf("%s is a list. Write '%s' in %s, or test each item, as in %s.exists(item, item == '%s').\n", path, text, path, path, text)
			}
		}
	}))
	return advice
}

// selectedPath is the dotted path that an unchecked expression reads, such as model.groupIds.
func selectedPath(expression ast.Expr) string {
	switch expression.Kind() {
	case ast.IdentKind:
		return expression.AsIdent()
	case ast.SelectKind:
		return selectedPath(expression.AsSelect().Operand()) + "." + expression.AsSelect().FieldName()
	}
	return ""
}

// Evaluate preserves CEL's unknown value during early catalog filtering. A
// complete evaluation must be true to permit a request; unknown never means yes.
func (e *CELExpression) Evaluate(values Values) (known, matches bool, cost uint64, err error) {
	result, cost, err := e.evaluate(values)
	if err != nil {
		return false, false, cost, err
	}
	if types.IsUnknown(result) {
		return false, false, cost, nil
	}
	matched, ok := result.(types.Bool)
	if !ok {
		return false, false, cost, configError("CEL condition did not return a boolean")
	}
	return true, bool(matched), cost, nil
}

func (e *CELExpression) evaluate(values Values) (ref.Val, uint64, error) {
	if e == nil || e.program == nil {
		return nil, 0, configError("expression has not been compiled")
	}
	context := values.PolicyContext()
	budget := context.Budget
	if budget == nil {
		budget = NewCELBudget()
	}
	policy := budget.policy(e.work)
	if policy.stopped || budget.stopped {
		return nil, 0, &WorkLimitError{work: e.work, unstarted: true}
	}
	key, keyed := e.resultKey(&context.Records)
	catalog := keyed && context.Results != nil && e.reads&(readsRequest|readsRequestOnDeployment) == 0
	if catalog {
		key.policy = e.work
		if held := context.Results.load(key); held != nil {
			return held.value, held.cost, budget.charge(policy, e.index, held.cost)
		}
	} else if keyed {
		if result, found := budget.results[key]; found {
			return result, 1, budget.charge(policy, e.index, 1)
		}
	}
	program := e.program
	if e.named != nil {
		program = e.named.program(program, context.Names)
	}
	result, cost, err := celRun(program, celPolicyActivation{values: values, now: context.Time, budget: budget}, budget.left(policy, e.index))
	// A constant expression still costs one evaluation.
	cost = max(cost, 1)
	if err := budget.charge(policy, e.index, cost); err != nil {
		return nil, cost, err
	}
	switch {
	case err != nil:
	case catalog:
		context.Results.store(key, result, cost)
	case keyed:
		budget.results[key] = result
	}
	return result, cost, err
}

// CEL resolves time zones only during evaluation. Checking the constant with
// CEL's own parser at save keeps a misspelled zone from failing every request.
// Local depends on the host, so it is not a portable choice.
func validCELTimeZone(function string, arg ast.Expr) bool {
	if arg.Kind() != ast.LiteralKind {
		return false
	}
	zone, ok := arg.AsLiteral().(types.String)
	return ok && zone != "Local" && !types.IsError(types.Timestamp{}.Receive(function, "", []ref.Val{zone}))
}

func newCELEnvironment() (*cel.Env, error) {
	provider := newCELFieldProvider()
	options := []cel.EnvOption{
		cel.CustomTypeProvider(provider),
		cel.EnableMacroCallTracking(),
		cel.ParserExpressionSizeLimit(MaxCELBytes),
		cel.ParserRecursionLimit(64),
		cel.ASTValidators(cel.ValidateComprehensionNestingLimit(2)),
		cel.HomogeneousAggregateLiterals(),
		cel.Function("decimal", cel.Overload("policy_decimal_string", []*cel.Type{cel.StringType}, decimalCELType,
			cel.UnaryBinding(func(value ref.Val) ref.Val {
				decimal, ok := DecimalValue(string(value.(types.String)))
				if !ok {
					return types.NewErr("invalid exact decimal")
				}
				return celDecimal{decimal.Decimal}
			}))),
		// random(weight) evaluates to its weight, and random() to 1. Query.Sort
		// ranks the deployments by the request's seed.
		cel.Function("random",
			cel.Overload("policy_random", []*cel.Type{}, cel.IntType,
				cel.FunctionBinding(func(...ref.Val) ref.Val { return types.Int(1) })),
			cel.Overload("policy_random_weight", []*cel.Type{cel.IntType}, cel.IntType,
				cel.UnaryBinding(func(weight ref.Val) ref.Val { return weight }))),
	}
	for _, name := range celRoots {
		options = append(options, cel.Variable(name, cel.ObjectType(celNodeTypeName(name))))
	}
	for _, operator := range []string{operators.Less, operators.LessEquals, operators.Greater, operators.GreaterEquals} {
		options = append(options, cel.Function(operator, cel.Overload("policy_decimal"+operator,
			[]*cel.Type{decimalCELType, decimalCELType}, cel.BoolType)))
	}
	deploymentType := cel.ObjectType(celNodeTypeName("deployment"))
	blendedPrice := cel.FunctionBinding(func(args ...ref.Val) ref.Val {
		var numbers [3]int64
		for index, arg := range args[1:] {
			numbers[index] = int64(arg.(types.Int))
			if numbers[index] < 0 || numbers[index] > maxPriceArgument {
				return types.NewErr("invalid price arguments")
			}
		}
		divisor := priceWeightGCD(numbers[0], numbers[1])
		if divisor == 0 {
			return types.NewErr("invalid price arguments")
		}
		blend := &BlendedPrice{InputWeight: numbers[0] / divisor, OutputWeight: numbers[1] / divisor, PromptTokens: numbers[2]}
		value, ok := blendedPriceValue(blend, args[0].(*celPolicyNode).values)
		return celPolicyValue(value, ok, "blendedPrice")
	})
	options = append(options,
		cel.Macros(cel.GlobalVarArgMacro("blendedPrice", func(factory cel.MacroExprFactory, _ ast.Expr, args []ast.Expr) (ast.Expr, *cel.Error) {
			return factory.NewMemberCall("blendedPrice", factory.NewIdent("deployment"), args...), nil
		})),
		cel.Function("blendedPrice",
			cel.MemberOverload("policy_blended_price",
				[]*cel.Type{deploymentType, cel.IntType, cel.IntType}, decimalCELType, blendedPrice),
			cel.MemberOverload("policy_blended_price_prompt",
				[]*cel.Type{deploymentType, cel.IntType, cel.IntType, cel.IntType}, decimalCELType, blendedPrice)),
	)
	return cel.NewEnv(options...)
}

var decimalCELType = types.NewObjectType("stogas.policy.Decimal", traits.ComparerType)

type celDecimal struct{ *Decimal }

func (d celDecimal) Type() ref.Type { return decimalCELType }
func (d celDecimal) Value() any     { return d.Decimal }
func (d celDecimal) ConvertToNative(target reflect.Type) (any, error) {
	if target == reflect.TypeFor[*Decimal]() {
		return d.Decimal, nil
	}
	return nil, fmt.Errorf("exact decimal cannot convert to %v", target)
}
func (d celDecimal) ConvertToType(target ref.Type) ref.Val {
	if target == types.TypeType {
		return decimalCELType
	}
	if target == decimalCELType {
		return d
	}
	return types.NewErr("exact decimal cannot convert to %s", target.TypeName())
}
func (d celDecimal) Equal(other ref.Val) ref.Val {
	value, ok := other.(celDecimal)
	if !ok {
		return types.MaybeNoSuchOverloadErr(other)
	}
	return types.Bool(d.Cmp(value.Decimal) == 0)
}
func (d celDecimal) Compare(other ref.Val) ref.Val {
	value, ok := other.(celDecimal)
	if !ok {
		return types.MaybeNoSuchOverloadErr(other)
	}
	return types.Int(d.Cmp(value.Decimal))
}

type celFieldProvider struct {
	types.Provider
	fields map[string]map[string]*cel.Type
	// leaves lists the fields beneath each object. An object is present when
	// the candidate states at least one of them.
	leaves map[string][]string
}

func newCELFieldProvider() *celFieldProvider {
	registry, _ := types.NewRegistry()
	provider := &celFieldProvider{Provider: registry, fields: map[string]map[string]*cel.Type{}, leaves: map[string][]string{}}
	for _, path := range FieldPaths() {
		kind, _ := FieldType(path)
		valueType := map[string]*cel.Type{"boolean": cel.BoolType, "integer": cel.IntType, "decimal": decimalCELType, "string": cel.StringType, "string_list": cel.ListType(cel.StringType), "timestamp": cel.TimestampType}[kind]
		parts := strings.Split(path, ".")
		for i := 1; i < len(parts); i++ {
			parent := celNodeTypeName(strings.Join(parts[:i], "."))
			if provider.fields[parent] == nil {
				provider.fields[parent] = map[string]*cel.Type{}
			}
			fieldType := valueType
			if i < len(parts)-1 {
				object := strings.Join(parts[:i+1], ".")
				fieldType = cel.ObjectType(celNodeTypeName(object))
				provider.leaves[object] = append(provider.leaves[object], path)
			}
			provider.fields[parent][parts[i]] = fieldType
		}
	}
	return provider
}

// celRoots are the values that an expression reads fields from: the candidate's catalog records,
// the credential that would send the request, and the request.
var celRoots = []string{"author", "model", "deployment", "route", "provider", "credential", "request"}

func celNodeTypeName(path string) string { return "stogas.policy." + path }

// requestWideFacts are the request fields that every candidate of a request
// reads alike. request.store is not one: a deployment that keeps nothing for
// a container reads it as false. Nor are the parameters that a deployment runs
// the request with or drops. A new field stays out until its values are known
// to be the same for every candidate.
var requestWideFacts = map[string]bool{
	"authentication": true, "bodyBytes": true, "clientCountry": true, "clientTools": true, "clientWithin": true,
	"estimatedTextTokens": true, "hostedTools": true, "interface": true, "keyExchange": true, "mcpServers": true,
	"mcpServersWithoutApproval": true, "mcpTools": true, "model": true, "params": true, "storedInput": true,
	"systemMessages": true, "time": true, "transport": true,
}

// factsOfDeployments names the fields that can differ between the candidates of a request: those of the catalog and of
// the credential, and the request's own that are not request-wide.
func factsOfDeployments() string {
	return "author, model, deployment, route, provider or credential fields, or " + Enumerated(slices.DeleteFunc(FieldPaths(), func(path string) bool {
		name, request := strings.CutPrefix(path, "request.")
		return !request || requestWideFacts[name]
	}), "or")
}

// modelCELType says whether a value is the candidate's model or author, or an object in one.
func modelCELType(value *cel.Type) bool {
	path, ok := strings.CutPrefix(value.TypeName(), celNodeTypeName(""))
	root, _, _ := strings.Cut(path, ".")
	return ok && (root == "model" || root == "author")
}

func (p *celFieldProvider) FindStructType(name string) (*types.Type, bool) {
	if _, ok := p.fields[name]; ok {
		return types.NewTypeTypeWithParam(cel.ObjectType(name)), true
	}
	return p.Provider.FindStructType(name)
}
func (p *celFieldProvider) FindStructFieldNames(name string) ([]string, bool) {
	fields, ok := p.fields[name]
	if !ok {
		return p.Provider.FindStructFieldNames(name)
	}
	names := make([]string, 0, len(fields))
	for name := range fields {
		names = append(names, name)
	}
	return names, true
}
func (p *celFieldProvider) FindStructFieldType(name, field string) (*types.FieldType, bool) {
	fieldType, ok := p.fields[name][field]
	if !ok {
		return p.Provider.FindStructFieldType(name, field)
	}
	path := strings.TrimPrefix(name, "stogas.policy.") + "." + field
	_, nested := p.fields[fieldType.TypeName()]
	return &types.FieldType{Type: fieldType,
		IsSet: func(target any) bool {
			if path == "request.time" {
				return true
			}
			values := target.(*celPolicyNode).values
			if nested {
				for _, leaf := range p.leaves[path] {
					if _, ok := values.PolicyValue(leaf); ok {
						return true
					}
				}
				return false
			}
			_, ok := values.PolicyValue(path)
			return ok
		},
		GetFrom: func(target any) (any, error) {
			node := target.(*celPolicyNode)
			if nested {
				return &celPolicyNode{path: path, values: node.values, now: node.now}, nil
			}
			if path == "request.time" {
				return types.Timestamp{Time: node.now}, nil
			}
			value, exists := node.values.PolicyValue(path)
			return celPolicyValue(value, exists, path), nil
		},
	}, true
}

type celPolicyNode struct {
	path   string
	values Values
	now    time.Time
}

func (n *celPolicyNode) Type() ref.Type { return cel.ObjectType(celNodeTypeName(n.path)) }
func (n *celPolicyNode) Value() any     { return n }
func (n *celPolicyNode) ConvertToNative(target reflect.Type) (any, error) {
	if target == reflect.TypeFor[*celPolicyNode]() {
		return n, nil
	}
	return nil, fmt.Errorf("policy object cannot convert to %v", target)
}
func (n *celPolicyNode) ConvertToType(target ref.Type) ref.Val {
	if target == types.TypeType {
		return n.Type().(ref.Val)
	}
	return types.NewErr("policy object cannot convert to %s", target.TypeName())
}
func (n *celPolicyNode) Equal(other ref.Val) ref.Val { return types.MaybeNoSuchOverloadErr(other) }

type celPolicyActivation struct {
	values Values
	now    time.Time
	budget *CELBudget
}

func (a celPolicyActivation) Parent() interpreter.Activation { return nil }
func (a celPolicyActivation) ResolveName(name string) (any, bool) {
	if slices.Contains(celRoots, name) {
		return &celPolicyNode{path: name, values: a.values, now: a.now}, true
	}
	return nil, false
}

func celPolicyValue(value Value, exists bool, path string) ref.Val {
	if !exists {
		return types.NewUnknown(0, types.NewAttributeTrail(path))
	}
	switch value.Type {
	case "boolean":
		return types.Bool(value.Boolean)
	case "integer":
		if value.Integer != nil && value.Integer.IsInt64() {
			return types.Int(value.Integer.Int64())
		}
	case "decimal":
		if value.Decimal != nil {
			return celDecimal{value.Decimal}
		}
	case "string":
		return types.String(value.String)
	case "string_list":
		return types.NewStringList(types.DefaultTypeAdapter, value.Strings)
	}
	return types.NewErr("invalid policy value for %s", path)
}
