package policy

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	celcost "cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"
)

const (
	MaxCELBytes = 16 << 10
	// MaxPolicyCELCost is what one policy's expressions may cost in one
	// request. A unit takes about 200 ns, so a policy evaluates for 20 ms at
	// most, which a policy of the largest size needs on a model with about 37
	// candidates when every comparison in it reads the candidate.
	MaxPolicyCELCost = 100_000
	// celCostModel is the revision of cel-go's cost rules that charges every
	// expression. It is pinned so that a newer cel-go cannot change which
	// requests a saved policy passes; move it when the new units are measured.
	celCostModel = 1
	// MaxFolderSources is how deep folders nest, and MaxRoleSources is how many
	// roles one member holds. Control enforces both when it saves.
	MaxFolderSources = 4
	MaxRoleSources   = 30
	// MaxSources is the most saved policies that one request can have: the
	// organization's, each holding folder's, each role's, the member's, the
	// credential's and the key's.
	MaxSources = 1 + MaxFolderSources + MaxRoleSources + 3
	// MaxRequestCELCost is what all policies of one request may cost together:
	// the allowances of the longest chain of saved policies and the request's
	// own, so no chain can reach it. A key can use thousands of credentials,
	// each with a policy of its own, and without it each of them would add an
	// allowance to one request.
	MaxRequestCELCost = (MaxSources + 1) * MaxPolicyCELCost
	MaxSourceCELNodes = 4_096
)

var ErrPolicyWorkLimit = errors.New("policy evaluation exceeded the work limit")

// WorkLimitError holds the policy whose expressions used up its allowance, or
// none when the request's policies used up theirs together.
type WorkLimitError struct {
	work *policyWork
	// unstarted is set when the expression did not run, because another one
	// had used the allowance up.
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

// policyWork is what the expressions of one compiled policy charge their cost
// to. It has a size so that each policy's has its own address.
type policyWork struct{ _ byte }

// CELBudget belongs to one request. Each policy has its own allowance in it,
// which its conditions, filters and sort criteria share over the request's
// candidates, so no policy can use up another's and a chain of policies that
// each pass alone always passes. Policies of equal content compile once and
// share one allowance. Only the policies of many credentials can use up the
// request's total. An evaluation stops at the step that passes what its policy
// and the request have left, so no expression has a bound of its own: one
// that runs once for a request, over a list as long as the client chose, may
// use all of it.
type CELBudget struct {
	spent map[*policyWork]uint64
	total uint64
	// results holds the value of each expression that every candidate of the
	// request evaluates alike, which therefore runs and is charged once.
	results map[*CELExpression]ref.Val
	// stopped holds the expression that met the limit of each policy's
	// allowance first, and under nil that of the request's total.
	stopped map[*policyWork]*CELExpression
}

func NewCELBudget() *CELBudget {
	return &CELBudget{spent: make(map[*policyWork]uint64), results: make(map[*CELExpression]ref.Val), stopped: make(map[*policyWork]*CELExpression)}
}

// limit is the work limit that an expression meets on a policy's allowance,
// or on the request's total for no policy. The first expression to meet it is
// the one that used it up, for every candidate, and the others did not run.
func (b *CELBudget) limit(expression *CELExpression, work *policyWork) *WorkLimitError {
	if _, found := b.stopped[work]; !found {
		b.stopped[work] = expression
	}
	return &WorkLimitError{work: work, unstarted: b.stopped[work] != expression}
}

// charge takes cost from a policy's allowance, or fails when the allowance
// holds less.
func (b *CELBudget) charge(work *policyWork, cost uint64) error {
	if b == nil {
		return nil
	}
	spent := b.spent[work]
	if cost > MaxPolicyCELCost-spent {
		b.spent[work] = MaxPolicyCELCost
		return &WorkLimitError{work: work}
	}
	if cost > MaxRequestCELCost-b.total {
		b.total = MaxRequestCELCost
		return &WorkLimitError{}
	}
	b.spent[work], b.total = spent+cost, b.total+cost
	return nil
}

func (b *CELBudget) result(expression *CELExpression) (ref.Val, bool) {
	if b == nil {
		return nil, false
	}
	result, found := b.results[expression]
	return result, found
}

func celBudget(values Values) *CELBudget {
	if bounded, ok := values.(interface{ PolicyCELBudget() *CELBudget }); ok {
		return bounded.PolicyCELBudget()
	}
	return nil
}

// CELExpression is immutable and can be evaluated concurrently. Source remains
// the reviewable representation; programs live only in the gateway's cache.
type CELExpression struct {
	Source     string
	normalized string
	program    cel.Program
	kind       string
	bytes      int64
	// candidate is set on checked expressions that read a candidate's author,
	// model, deployment, route, provider or credential. Request facts are the
	// same for all.
	candidate bool
	// shared is set on checked expressions that read only request facts that
	// every candidate of a request reads alike (requestWideFacts), so a
	// request evaluates them once.
	shared bool
	// random marks a sort criterion that is one random(weight) call.
	random bool
	// work is the policy that evaluations charge.
	work *policyWork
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
		return nil, configError("invalid CEL expression: %v", issues.Err())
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
	candidate := false
	// requestReads counts the reads of the request, and wideReads those of
	// them that read a fact that every candidate reads alike.
	requestReads, wideReads := 0, 0
	root := checked.NativeRep().Expr()
	ast.PostOrderVisit(root, ast.NewExprVisitor(func(expression ast.Expr) {
		if validationErr != nil {
			return
		}
		// A comprehension variable may reuse a policy variable's name, but
		// not its type, so the checked type identifies a candidate read.
		if expression.Kind() == ast.IdentKind {
			read := checked.NativeRep().GetType(expression.ID())
			candidate = candidate || candidateCELType(read)
			if read.TypeName() == celNodeTypeName("request") {
				requestReads++
			}
		}
		if expression.Kind() == ast.SelectKind {
			selection := expression.AsSelect()
			parent := checked.NativeRep().GetType(selection.Operand().ID())
			if selection.Operand().Kind() == ast.IdentKind && parent.TypeName() == celNodeTypeName("request") && requestWideFacts[selection.FieldName()] {
				wideReads++
			}
			if parent.IsExactType(cel.DynType) {
				validationErr = configError("conditional settings require typed field access")
			}
		}
		if expression.Kind() != ast.CallKind {
			return
		}
		call := expression.AsCall()
		args := call.Args()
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
			}
		case operators.Divide, operators.Modulo:
			if len(args) == 2 && args[1].Kind() == ast.LiteralKind && args[1].AsLiteral().Equal(types.IntZero) == types.True {
				validationErr = configError("division by zero")
			}
		}
	}))
	if validationErr != nil {
		return nil, validationErr
	}
	constants := map[int64]string{}
	if err := checkFieldLiterals(checked.NativeRep(), root, nil, constants); err != nil {
		return nil, err
	}
	program, err := celProgram(environment, checked)
	if err != nil {
		return nil, configError("invalid CEL program: %v", err)
	}
	// Account for the retained checked program separately from the source text.
	// Each node may retain its checked type, attributes, and evaluation wrapper.
	normalized, err := cel.AstToString(checked)
	if err != nil {
		return nil, configError("cannot normalize CEL expression: %v", err)
	}
	expression := &CELExpression{Source: source, normalized: normalized, program: program, kind: kind, bytes: int64(nodes*384 + 512), candidate: candidate, shared: !candidate && requestReads == wideReads && !randomCall(root), random: randomCall(root), work: c.work()}
	if len(constants) > 0 {
		// It may hold a second program, for the names of the catalog in use.
		expression.named, expression.bytes = &namedProgram{checked: checked, constants: constants}, 2*expression.bytes
	}
	c.expressions[source] = expression
	return expression, nil
}

func celProgram(environment *cel.Env, checked *cel.Ast) (cel.Program, error) {
	// An evaluation outside a request has no allowance, so it stops at one.
	return environment.Program(checked, cel.EvalOptions(cel.OptOptimize, cel.OptPartialEval), cel.CostLimit(MaxPolicyCELCost))
}

// celCostTracker counts as the programs' own trackers do. An evaluation in a
// request takes a copy with what is left of the allowance as its limit, which
// a program fixes when it is built.
var celCostTracker = sync.OnceValues(func() (*celcost.Tracker, error) {
	return celcost.NewTracker(nil, celcost.ModelVersion(celCostModel))
})

// run evaluates a program and returns what it cost. In a request it stops at
// the step that passes what the policy and the request have left.
func (b *CELBudget) run(program cel.Program, work *policyWork, activation interpreter.Activation) (ref.Val, uint64, error) {
	if b == nil {
		result, details, err := program.Eval(activation)
		if details == nil || details.ActualCost() == nil {
			return result, 0, err
		}
		return result, *details.ActualCost(), err
	}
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
	left := min(MaxPolicyCELCost-b.spent[work], MaxRequestCELCost-b.total)
	tracker.Limit = &left
	frame.SetCostTracker(tracker)
	result, _, err := program.Eval(frame)
	return result, tracker.ActualCost(), err
}

func randomCall(expression ast.Expr) bool {
	return expression.Kind() == ast.CallKind && expression.AsCall().FunctionName() == "random" && !expression.AsCall().IsMemberFunction()
}

// Evaluate preserves CEL's unknown value during early catalog filtering. A
// complete evaluation must be true to permit a request; unknown never means yes.
func (e *CELExpression) Evaluate(values Values, now time.Time) (known, matches bool, cost uint64, err error) {
	result, cost, err := e.evaluate(values, now)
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

func (e *CELExpression) evaluate(values Values, now time.Time) (ref.Val, uint64, error) {
	if e == nil || e.program == nil {
		return nil, 0, configError("expression has not been compiled")
	}
	budget := celBudget(values)
	if budget != nil {
		if budget.spent[e.work] >= MaxPolicyCELCost {
			return nil, 0, budget.limit(e, e.work)
		}
		if budget.total >= MaxRequestCELCost {
			return nil, 0, budget.limit(e, nil)
		}
	}
	// A stored result costs what a constant does.
	if result, found := budget.result(e); found {
		return result, 1, budget.charge(e.work, 1)
	}
	program := e.program
	if e.named != nil {
		program = e.named.program(program, policyNames(values))
	}
	result, cost, err := budget.run(program, e.work, celPolicyActivation{values: values, now: now})
	// Constant expressions still consume one evaluation in the policy's budget.
	cost = max(cost, 1)
	if err := budget.charge(e.work, cost); err != nil {
		var limit *WorkLimitError
		errors.As(err, &limit)
		return nil, cost, budget.limit(e, limit.work)
	}
	var cancelled interpreter.EvalCancelledError
	if errors.As(err, &cancelled) && cancelled.Cause == interpreter.CostLimitExceeded {
		return nil, cost, &WorkLimitError{work: e.work}
	}
	if e.shared && budget != nil && err == nil && !types.IsUnknown(result) {
		budget.results[e] = result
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
		cel.ASTValidators(cel.ValidateComprehensionNestingLimit(2), cel.ValidateRegexProgramSizeLimit(4096)),
		cel.HomogeneousAggregateLiterals(),
		cel.CostModelVersion(celCostModel),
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
// a container reads it as false. A new field stays out until its values are
// known to be the same for every candidate.
var requestWideFacts = map[string]bool{
	"bodyBytes": true, "clientTools": true, "estimatedTextTokens": true, "hostedTools": true, "interface": true, "mcpServers": true,
	"mcpServersWithoutApproval": true, "mcpTools": true, "model": true, "storedInput": true,
	"systemMessages": true, "time": true,
}

func candidateCELType(value *cel.Type) bool {
	switch value.TypeName() {
	case celNodeTypeName("author"), celNodeTypeName("model"), celNodeTypeName("deployment"), celNodeTypeName("route"),
		celNodeTypeName("provider"), celNodeTypeName("credential"):
		return true
	}
	return false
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
