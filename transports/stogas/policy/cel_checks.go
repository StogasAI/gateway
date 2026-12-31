package policy

import (
	"slices"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/operators"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
)

// resultKind names the type that an expression returns, or is "" for one that no policy reads.
func resultKind(result *cel.Type) string {
	for name, valueType := range map[string]*cel.Type{"boolean": cel.BoolType, "integer": cel.IntType, "string": cel.StringType, "decimal": decimalCELType} {
		if result.IsExactType(valueType) {
			return name
		}
	}
	return ""
}

// celCheck refuses what cel-go compiles and a policy cannot use, and notes what the compiler needs
// of the expression it reads.
type celCheck struct {
	tree      *ast.AST
	source    string
	condition bool
	// testsOther says that the expression tests a fact of a record other than the model and its
	// author for presence.
	testsOther bool
	// patternBytes is what the compiled patterns take.
	patternBytes int
	// joined holds the calls that join two lists, and collected those of them
	// that a map or filter macro wrote to collect its result.
	joined, collected map[int64]bool
}

func (c *celCheck) run() error {
	c.joined, c.collected = map[int64]bool{}, map[int64]bool{}
	var err error
	ast.PostOrderVisit(c.tree.Expr(), ast.NewExprVisitor(func(expression ast.Expr) {
		if err == nil {
			err = c.visit(expression)
		}
	}))
	if err != nil {
		return err
	}
	for id := range c.joined {
		// cel-go charges one unit to join lists of any length and reads the
		// joined list through every join, so a few joins would build a list
		// that costs far more to read than its length shows.
		if !c.collected[id] {
			return c.mistake(id, "+ cannot join lists")
		}
	}
	return nil
}

func (c *celCheck) visit(expression ast.Expr) error {
	// Every list holds text, numbers or booleans. cel-go charges a
	// comparison of two lists by their length alone, and a map or a list
	// of lists would hide the work of comparing what they hold.
	if read := c.tree.GetType(expression.ID()); read.Kind() == types.MapKind || expression.Kind() == ast.StructKind ||
		read.Kind() == types.ListKind && slices.ContainsFunc(read.Parameters(), func(element *types.Type) bool {
			return element.Kind() == types.ListKind || element.Kind() == types.MapKind
		}) {
		return c.mistake(expression.ID(), "Expressions cannot build maps, objects or lists of lists")
	}
	switch expression.Kind() {
	case ast.SelectKind:
		selection := expression.AsSelect()
		parent := c.tree.GetType(selection.Operand().ID())
		if parent.IsExactType(cel.DynType) {
			return c.mistake(expression.ID(), "Read %s from a value of one type", selection.FieldName())
		}
		c.testsOther = c.testsOther || selection.IsTestOnly() && !modelCELType(parent)
	case ast.ComprehensionKind:
		c.collects(expression.AsComprehension())
	case ast.CallKind:
		return c.call(expression.ID(), expression.AsCall())
	}
	return nil
}

// collects notes the join with which map and filter collect their result, as result + [element],
// which cel-go appends in place.
func (c *celCheck) collects(comprehension ast.ComprehensionExpr) {
	step := comprehension.LoopStep()
	if step.Kind() == ast.CallKind && step.AsCall().FunctionName() == operators.Conditional && len(step.AsCall().Args()) == 3 {
		step = step.AsCall().Args()[1]
	}
	if step.Kind() == ast.CallKind && len(step.AsCall().Args()) == 2 {
		if result := step.AsCall().Args()[0]; result.Kind() == ast.IdentKind && result.AsIdent() == comprehension.AccuVar() {
			c.collected[step.ID()] = true
		}
	}
}

func (c *celCheck) call(id int64, call ast.CallExpr) error {
	args := call.Args()
	switch call.FunctionName() {
	case operators.Add:
		if c.tree.GetType(id).Kind() == types.ListKind {
			c.joined[id] = true
		}
	case overloads.TimeGetFullYear, overloads.TimeGetMonth, overloads.TimeGetDayOfYear, overloads.TimeGetDate,
		overloads.TimeGetDayOfMonth, overloads.TimeGetDayOfWeek, overloads.TimeGetHours, overloads.TimeGetMinutes,
		overloads.TimeGetSeconds, overloads.TimeGetMilliseconds:
		if len(args) == 1 && !validCELTimeZone(call.FunctionName(), args[0]) {
			return c.mistake(args[0].ID(), "Write the time zone in quotes as an IANA name or a UTC offset, such as 'Europe/Berlin' or '+02:00'")
		}
	case "decimal":
		text, ok := args[0].AsLiteral().(types.String)
		if _, valid := DecimalValue(string(text)); !ok || !valid {
			return c.mistake(id, quotedAmount)
		}
	case "blendedPrice":
		return c.blendedPrice(id, args)
	case "random":
		if c.condition || id != c.tree.Expr().ID() {
			return c.mistake(id, "Use random() alone, as the \"by\" of an entry in routing.sort")
		}
	case overloads.Matches:
		// A pattern from the request or the catalog would compile on every
		// evaluation, at a size that no save checked, and fail on its first
		// unbalanced bracket.
		if len(args) == 0 || args[len(args)-1].Kind() != ast.LiteralKind {
			return c.mistake(id, "matches() needs its pattern in quotes, as in model.id.matches('^gpt')")
		}
		pattern, _ := args[len(args)-1].AsLiteral().(types.String)
		program, err := compileCELPattern(string(pattern))
		if err != nil {
			return c.mistake(args[len(args)-1].ID(), "%s", err)
		}
		c.patternBytes += 512 + len(pattern) + len(program.Inst)*64
	case operators.Divide, operators.Modulo:
		if len(args) == 2 && args[1].Kind() == ast.LiteralKind && args[1].AsLiteral().Equal(types.IntZero) == types.True {
			return c.mistake(id, "This divides by zero")
		}
	}
	return nil
}

func (c *celCheck) blendedPrice(id int64, args []ast.Expr) error {
	for _, arg := range args {
		number, ok := arg.AsLiteral().(types.Int)
		if !ok || number < 0 || number > types.Int(maxPriceArgument) {
			return c.mistake(arg.ID(), wholeWeights)
		}
	}
	if args[0].AsLiteral().(types.Int)+args[1].AsLiteral().(types.Int) == 0 {
		return c.mistake(id, "blendedPrice() needs a weight above 0")
	}
	return nil
}

// mistake is what the expression gets for one of its parts.
func (c *celCheck) mistake(part int64, format string, arguments ...any) error {
	return mistakeAt(c.tree, c.source, part, format, arguments...)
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
