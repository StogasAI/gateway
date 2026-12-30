package policy

import (
	"errors"
	"regexp/syntax"
	"sync"

	celcost "cel.dev/cel-go/common/cost"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"

	"github.com/maximhq/bifrost/transports/stogas/meteredregexp"
)

// compileCELPattern compiles a pattern in regexp's steps, for the matcher
// that counts its work.
func compileCELPattern(pattern string) (*meteredregexp.Program, error) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if failure, ok := errors.AsType[*syntax.Error](err); ok {
		return nil, configError("The pattern of matches() is not a regular expression in RE2 syntax: %s", failure.Code)
	}
	program, err := syntax.Compile(parsed.Simplify())
	if err != nil || len(program.Inst) > MaxCELPatternInstructions {
		return nil, configError("The pattern of matches() is too complex, so shorten it or its repetitions")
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
