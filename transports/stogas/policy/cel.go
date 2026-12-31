package policy

import (
	"cmp"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
	"unique"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"github.com/maximhq/bifrost/transports/stogas/policy/setting"
)

const (
	MaxCELBytes = 16 << 10
	// MaxCELPatternInstructions bounds one compiled pattern.
	MaxCELPatternInstructions = 4_096
	MaxSourceCELNodes         = 4_096
)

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

// compile checks an expression, and with prepare also builds its program. A condition must return a
// boolean, and any other expression is a criterion of routing.sort.
func (c *celCompiler) compile(source string, condition bool) (*CELExpression, error) {
	if strings.TrimSpace(source) == "" {
		return nil, configError("Write an expression")
	}
	if err := setting.Bytes("", source, MaxCELBytes); err != nil {
		return nil, err
	}
	if expression := c.expressions[source]; expression != nil {
		if c.prepare && condition && expression.kind != "boolean" {
			return nil, noCondition(withArticle(expression.kind))
		}
		return expression, nil
	}
	environment, err := celEnvironment()
	if err != nil {
		return nil, err
	}
	parsed, issues := environment.Parse(source)
	if issues.Err() != nil {
		return nil, expressionError(issues.Errors()[0], source)
	}
	nodes := 0
	ast.PostOrderVisit(parsed.NativeRep().Expr(), ast.NewExprVisitor(func(ast.Expr) { nodes++ }))
	if c.nodes+nodes > MaxSourceCELNodes {
		return nil, configError("Use at most %s names, constants and operators in all expressions of a policy together", setting.Number(MaxSourceCELNodes))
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
			return nil, err
		}
		expression := &CELExpression{Source: source, normalized: normalized, random: randomCall(parsed.NativeRep().Expr())}
		c.expressions[source] = expression
		return expression, nil
	}
	checked, issues := environment.Check(parsed)
	if issues.Err() != nil {
		if err := listAdvice(parsed.NativeRep(), source); err != nil {
			return nil, err
		}
		return nil, expressionError(issues.Errors()[0], source)
	}
	kind := resultKind(checked.OutputType())
	switch {
	case condition && kind != "boolean":
		return nil, noCondition(typeName(checked.OutputType().String()))
	case kind == "":
		return nil, configError("This returns %s, but a sort needs a number, a string or a boolean", typeName(checked.OutputType().String()))
	}
	check := celCheck{tree: checked.NativeRep(), source: source, condition: condition}
	if err := check.run(); err != nil {
		return nil, err
	}
	root := check.tree.Expr()
	constants := map[int64]string{}
	if err := (&fieldLiterals{check.tree, source, constants}).check(root, nil); err != nil {
		return nil, err
	}
	program, reads, err := celProgram(environment, checked)
	if err != nil {
		return nil, constantError(err)
	}
	// Account for the retained checked program separately from the source text.
	// Each node may retain its checked type, attributes, and evaluation wrapper.
	normalized, err := cel.AstToString(checked)
	if err != nil {
		return nil, err
	}
	work := c.work()
	expression := &CELExpression{Source: source, normalized: normalized, text: unique.Make(normalized), program: program, kind: kind, bytes: int64(nodes*384 + 512 + check.patternBytes),
		reads: reads, model: reads&(readsAuthor|readsModel) != 0 && !check.testsOther, random: randomCall(root), work: work, index: work.expressions}
	work.expressions++
	if len(constants) > 0 {
		// It may hold a second program, for the names of the catalog in use.
		expression.named, expression.bytes = &namedProgram{checked: checked, constants: constants}, 2*expression.bytes
	}
	c.expressions[source] = expression
	return expression, nil
}

func noCondition(kind string) error {
	return configError("This returns %s, but a condition must be true or false, such as provider.id == 'openai'", kind)
}

// constantError is what an expression gets whose constants do not evaluate, which cel-go does once for all requests.
func constantError(err error) error {
	switch message := err.Error(); {
	case strings.Contains(message, "RFC 3339"):
		return configError("timestamp() needs a time such as timestamp('2026-01-31T09:00:00Z')")
	case strings.Contains(message, "google.protobuf.Duration"):
		return configError("duration() needs a length such as duration('1h30m')")
	default:
		return configError("This expression does not run: %s", message)
	}
}

// celMistakes say cel-go's words for common mistakes in the words of someone who writes an expression.
var celMistakes = []struct {
	cel   *regexp.Regexp
	words string
}{
	{regexp.MustCompile(`^token recognition error at: '=.*`), "Use == to compare"},
	{regexp.MustCompile(`^(?:token recognition error at: '&|\w+ input 'and').*`), "Use && between two conditions"},
	{regexp.MustCompile(`^(?:token recognition error at: '\||\w+ input 'or').*`), "Use || between two conditions"},
	{regexp.MustCompile(`^token recognition error at: '[‘’“”].*`), `Use straight quotes, ' or "`},
	{regexp.MustCompile("^\\w+ input '`.*"), `Put text in ' or ", not in backticks`},
	{regexp.MustCompile(`^token recognition error at: '[\p{Z}\p{C}].*`), "Remove this special space or invisible character"},
	{regexp.MustCompile(`^token recognition error at: '(["'][^\\\n]*)\n?'$`), "Add the closing quote of $1"},
	{regexp.MustCompile(`^.*'<EOF>'.*`), "The expression is incomplete"},
	{regexp.MustCompile(`^(?:token recognition error at:|\w+ input|no viable alternative at input|unsupported syntax) '(.*?)'(?: expecting .*)?$`), "Unexpected $1"},
	{regexp.MustCompile(`^reserved identifier: (\w+)$`), "Expressions have no $1"},
	{regexp.MustCompile(`^invalid argument to has\(\) macro$`), "has() needs one field, as in " + testedField},
}

const (
	negate       = "Use ! to negate, as in !(provider.id == 'openai')"
	testedField  = "has(deployment.dataHandling.retentionDays)"
	quotedAmount = "decimal() needs an amount in quotes, as in decimal('2.50')"
	pricedAmount = "Compare a price with an amount such as decimal('2.50')"
	wholeWeights = "blendedPrice() takes whole numbers, as in blendedPrice(3, 1, 200000)"
)

// notWord ends an expression up to the mistake that cel-go finds after the word not.
var notWord = regexp.MustCompile(`(?i)(?:^|\W)not\s+$`)

// What cel-go says of a name that it does not know, of a value of another type and of a call that takes other values.
var (
	fieldless    = regexp.MustCompile(`^type '(.*)' does not support field selection`)
	undeclared   = regexp.MustCompile(`^undeclared reference to '(.*?)'`)
	undefined    = regexp.MustCompile(`^undefined field '(.*)'$`)
	otherType    = regexp.MustCompile(`^expected type '(.*)' but found '(.*)'`)
	otherOperand = regexp.MustCompile(`^found no matching overload for '(.*)' applied to '(?:(.*)\.)?\((.*)\)'`)
)

// expressionError is the first mistake that cel-go finds in an expression, whose other ones mostly follow from it.
func expressionError(mistake *cel.Error, source string) error {
	message, syntax := strings.CutPrefix(mistake.Message, "Syntax error: ")
	at := textAt(source, mistake.Location)
	switch parts := otherOperand.FindStringSubmatch(message); {
	case syntax && notWord.MatchString(at.before):
		return at.mistake(negate)
	case parts != nil:
		return at.mistake(otherOperands(parts[1], parts[2], parts[3]))
	}
	if name := undeclared.FindStringSubmatch(message); name != nil {
		return at.mistake(unknownReference(name[1], at))
	}
	if name := undefined.FindStringSubmatch(message); name != nil {
		return at.mistake(unknownField(name[1], at))
	}
	if kind := fieldless.FindStringSubmatch(message); kind != nil {
		return at.mistake("No field can follow " + typeName(kind[1]))
	}
	if kinds := otherType.FindStringSubmatch(message); kinds != nil {
		return at.mistake(fmt.Sprintf("This needs %s, not %s", typeName(kinds[1]), typeName(kinds[2])))
	}
	for _, known := range celMistakes {
		if known.cel.MatchString(message) {
			return at.mistake(typeNames(known.cel.ReplaceAllString(message, known.words)))
		}
	}
	return at.mistake(strings.ToUpper(message[:1]) + message[1:])
}

// position is one in an expression, between what stands before it and the rest.
type position struct {
	source, before, rest string
	line, character      int
}

// textAt finds a location of cel-go, which gives a call the place of its parenthesis and a field that of its dot, and
// moves it to the start of the name.
func textAt(source string, at common.Location) position {
	lines := strings.SplitAfter(source, "\n")
	line := min(max(at.Line()-1, 0), len(lines)-1)
	runes := []rune(lines[line])
	column := min(max(at.Column(), 0), len(runes))
	if column < len(runes) {
		switch runes[column] {
		case '(':
			for column > 0 && (runes[column-1] == '_' || unicode.IsLetter(runes[column-1]) || unicode.IsDigit(runes[column-1])) {
				column--
			}
		case '.':
			column++
		}
	}
	return position{source, strings.Join(lines[:line], "") + string(runes[:column]), string(runes[column:]), line + 1, column + 1}
}

// mistake is what an expression gets whose mistake stands here.
func (p position) mistake(message string) error {
	issue := &setting.Issue{Message: message, Character: p.character}
	if strings.Contains(p.source, "\n") {
		issue.Line = p.line
	}
	return issue
}

// mistakeAt is what the part of a checked expression gets that no policy can use.
func mistakeAt(tree *ast.AST, source string, part int64, format string, arguments ...any) error {
	return textAt(source, tree.SourceInfo().GetStartLocation(part)).mistake(fmt.Sprintf(format, arguments...))
}

// celFunctionNames lists the functions that an expression can call.
var celFunctionNames = sync.OnceValue(func() (names []string) {
	environment, err := celEnvironment()
	if err != nil {
		return nil
	}
	for name := range environment.Functions() {
		if unicode.IsLetter(rune(name[0])) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
})

// unknownReference says what to write instead of a name that an expression starts with or calls.
func unknownReference(name string, at position) string {
	// Its last part, where the name is that of a function in a package, such as optional.none().
	after := strings.TrimPrefix(at.rest, name[strings.LastIndexByte(name, '.')+1:])
	switch {
	case strings.EqualFold(name, "not"):
		return negate
	case slices.Contains([]string{"all", "exists", "exists_one", "filter", "map"}, name):
		return name + "() needs a name for each item and a test, as in model.groupIds.exists(item, item == 'claude')"
	case strings.HasPrefix(after, "("):
		if meant := setting.Nearest(name, celFunctionNames()); meant != "" {
			return fmt.Sprintf("Unknown function %s(). Did you mean %s()?", name, meant)
		}
		return "Unknown function " + name + "()"
	}
	if meant := setting.Nearest(name, celRoots); meant != "" {
		return fmt.Sprintf("Unknown field %s. Did you mean %s?", name, meant)
	}
	if strings.HasPrefix(after, ".") || !strings.HasPrefix(at.rest, name) {
		return "Unknown field " + name
	}
	return fmt.Sprintf("Unknown field %s. Write text in quotes, as in '%[1]s'", name)
}

// parentPath ends an expression before the dot of a field.
var parentPath = regexp.MustCompile(`[A-Za-z_][\w.]*\.$`)

// unknownField says that a record has no field of a name, and which one its writer can have meant.
func unknownField(name string, at position) string {
	parent := parentPath.FindString(at.before)
	var fields []string
	for _, path := range FieldPaths() {
		if field, ok := strings.CutPrefix(path, parent); ok {
			field, _, _ = strings.Cut(field, ".")
			fields = append(fields, field)
		}
	}
	if meant := setting.Nearest(name, fields); parent != "" && meant != "" {
		return fmt.Sprintf("Unknown field %s%s. Did you mean %[1]s%[3]s?", parent, name, meant)
	}
	return "Unknown field " + parent + name
}

// otherOperands says of a function or an operator that it does not take the types of some values. A method also has
// the type that it is called on.
func otherOperands(name, target, types string) string {
	operands := strings.Split(types, ", ")
	if types == "" {
		operands = nil
	}
	decimals := slices.Contains(operands, decimalCELType.TypeName())
	switch {
	case (name == operators.Equals || name == operators.NotEquals) && slices.Contains(operands, "null"):
		return "Use has() to test whether a field has a value, as in " + testedField
	case name == operators.In && len(operands) == 2:
		return "in needs a list after it, as in provider.id in ['openai', 'anthropic']"
	case name == "decimal":
		return quotedAmount
	case name == "blendedPrice":
		return wholeWeights
	case target == "" && slices.Contains([]string{"contains", "startsWith", "endsWith", "matches"}, name):
		return fmt.Sprintf("Write %s() after the text that it reads, as in model.id.%[1]s('gpt')", name)
	case name == "random" && len(operands) > 0:
		return "random() takes one whole number as a weight, as in random(3)"
	case decimals && comparison.MatchString(name):
		return pricedAmount
	}
	values := make([]string, len(operands))
	for index, operand := range operands {
		values[index] = typeName(operand)
	}
	if symbol, ok := operators.FindReverse(name); ok {
		return fmt.Sprintf("Cannot use %s with %s", cmp.Or(symbol, strings.ReplaceAll(name, "_", "")), Enumerated(values, "and"))
	}
	if len(values) == 0 {
		return fmt.Sprintf("%s() does not work on %s", name, typeName(target))
	}
	return fmt.Sprintf("%s() does not take %s", name, Enumerated(values, "and"))
}

var comparison = regexp.MustCompile(`^_(?:[<>]=?|[!=]=)_$`)

// typeName is a type of cel-go in a sentence, such as an integer.
func typeName(name string) string {
	name = typeNames(name)
	if items, ok := strings.CutPrefix(name, "list("); ok {
		return "a list of " + strings.TrimSuffix(items, ")") + "s"
	}
	if name == "null" {
		return name
	}
	return withArticle(name)
}

// typeNames writes cel-go's names of types as the field reference does.
func typeNames(text string) string {
	return celType.ReplaceAllStringFunc(text, func(name string) string {
		switch name {
		case decimalCELType.TypeName():
			return "decimal"
		case "int":
			return "integer"
		case "bool":
			return "boolean"
		case "null_type":
			return "null"
		}
		name = strings.TrimPrefix(name, "google.protobuf.")
		if name == "Timestamp" || name == "Duration" {
			return strings.ToLower(name)
		}
		return strings.TrimPrefix(name, celNodeTypeName(""))
	})
}

var celType = regexp.MustCompile(`\bstogas\.policy\.\w+|\bgoogle\.protobuf\.\w+|\b(?:int|bool|null_type)\b`)

// celProgram builds the program of a checked expression, and returns what the
// expression reads.
func celProgram(environment *cel.Env, checked *cel.Ast) (cel.Program, recordSet, error) {
	parts := map[int64]resultKey{}
	reads := readsOf(ast.NavigateAST(checked.NativeRep()), checked.NativeRep().SourceInfo(), parts)
	program, err := environment.Program(checked, cel.EvalOptions(cel.OptOptimize), cel.OptimizeRegex(celMatches...), holdRequestParts(parts))
	return program, reads, err
}

func randomCall(expression ast.Expr) bool {
	return expression.Kind() == ast.CallKind && expression.AsCall().FunctionName() == "random" && !expression.AsCall().IsMemberFunction()
}

// listAdvice says how to test a list field that an expression compares with a text, because
// cel-go's own error names only their types. It is nil for an expression that does neither.
func listAdvice(tree *ast.AST, source string) (advice error) {
	comparisons := []string{operators.Equals, operators.NotEquals, overloads.Contains, overloads.StartsWith, overloads.EndsWith, overloads.Matches}
	ast.PostOrderVisit(tree.Expr(), ast.NewExprVisitor(func(expression ast.Expr) {
		if advice != nil || expression.Kind() != ast.CallKind || !slices.Contains(comparisons, expression.AsCall().FunctionName()) {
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
				advice = mistakeAt(tree, source, expression.ID(), "%s is a list. Write '%s' in %s", path, text, path)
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
		return false, false, cost, errors.New("a condition did not return a boolean")
	}
	return true, bool(matched), cost, nil
}

func (e *CELExpression) evaluate(values Values) (ref.Val, uint64, error) {
	if e == nil || e.program == nil {
		return nil, 0, errors.New("an expression was not compiled")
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
