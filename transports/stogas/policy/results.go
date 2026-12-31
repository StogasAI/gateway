package policy

import (
	"hash/maphash"
	"strings"
	"sync/atomic"
	"time"
	"unique"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/overloads"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"
)

// Context is what an evaluation takes besides the facts of a candidate.
type Context struct {
	// Time is what request.time reads.
	Time time.Time
	// Budget bounds the evaluations of a request and holds what they share. An evaluation without
	// one has a budget of its own.
	Budget *CELBudget
	// Names reads the names that policies give the records of the catalog that the request uses.
	Names *Names
	// Results holds what earlier requests found for the records of that catalog.
	Results *CatalogResults
	Records Records
}

// Records are the catalog records that a candidate reads its facts from, which lists and orders
// find it by. The facts of a model alone, by which a filter rules it out whatever deployment serves
// it, have a path that names only the model.
type Records struct {
	Path
	// Account stands for the facts of the candidate's credential, and for what the request makes
	// the deployment do with its content.
	Account string
}

// holdRequest reports whether the facts include the request's. Those of a model alone do not, so
// what an expression gives without them holds for no candidate, and no result of it is kept.
func (r *Records) holdRequest() bool { return r.Selection[DeploymentKind] != "" }

// recordSet names what an expression reads: the records of a candidate and the request.
type recordSet uint8

const (
	readsAuthor recordSet = 1 << iota
	readsModel
	readsDeployment
	readsRoute
	readsProvider
	readsCredential
	// readsRequest is set for the facts of the request that every candidate reads alike
	// (requestWideFacts), and readsRequestOnDeployment for those that a deployment can change.
	readsRequest
	readsRequestOnDeployment
)

// celReads are the values that an expression reads fields from, by their names.
var celReads = map[string]recordSet{
	"author": readsAuthor, "model": readsModel, "deployment": readsDeployment, "route": readsRoute, "provider": readsProvider,
	"credential": readsCredential, "request": readsRequestOnDeployment,
}

// resultKey names an expression and the records that decide its value: none for one that reads only
// the request.
type resultKey struct {
	text                              unique.Handle[string]
	model, deployment, route, account string
	// policy is set among the results of a catalog, which policies do not share: the time that a
	// request takes would tell one customer that another uses the same expression.
	policy *policyWork
}

// resultKey returns the key of what the expression gives for a candidate, and false when the facts
// do not say which records they come from or lack the request's, which the expression reads.
func (e *CELExpression) resultKey(records *Records) (resultKey, bool) {
	key := resultKey{text: e.text}
	if e.reads&(readsRequest|readsRequestOnDeployment) != 0 && !records.holdRequest() {
		return key, false
	}
	if e.reads&^readsRequest == 0 {
		return key, true
	}
	const onDeployment = readsDeployment | readsRequestOnDeployment
	model, deployment, route := records.Selection[ModelKind], records.Selection[DeploymentKind], records.Selection[RouteKind]
	switch {
	case e.reads&onDeployment != 0 && deployment != "":
		key.deployment, key.route, key.account = deployment, route, records.Account
		return key, true
	case e.reads&(readsAuthor|readsModel|onDeployment) != 0:
		key.model = model
	}
	if e.reads&(readsRoute|readsProvider) != 0 {
		key.route = route
	}
	if e.reads&readsCredential != 0 {
		key.account = records.Account
	}
	return key, model != ""
}

// catalogResultPlaces is how many results a catalog's table holds.
const catalogResultPlaces = 1 << 16

// CatalogResults holds what the expressions that read no fact of the request gave for the records
// of one catalog, which owns the table, so a new catalog starts with none. Requests share the
// results, so that an expression runs about once for each record that they reach. The table never
// grows: a result takes the place of another when their keys meet.
type CatalogResults struct {
	seed   maphash.Seed
	places [catalogResultPlaces]atomic.Pointer[catalogResult]
}

type catalogResult struct {
	key   resultKey
	value ref.Val
	// cost is what the evaluation cost. Every request that takes the result is charged it, so that
	// no request passes or fails for what another left here.
	cost uint64
}

func NewCatalogResults() *CatalogResults { return &CatalogResults{seed: maphash.MakeSeed()} }

func (r *CatalogResults) place(key resultKey) *atomic.Pointer[catalogResult] {
	return &r.places[maphash.Comparable(r.seed, key)%catalogResultPlaces]
}

func (r *CatalogResults) load(key resultKey) *catalogResult {
	if held := r.place(key).Load(); held != nil && held.key == key {
		return held
	}
	return nil
}

func (r *CatalogResults) store(key resultKey, value ref.Val, cost uint64) {
	r.place(key).Store(&catalogResult{key: key, value: value, cost: cost})
}

// requestPart is a part of an expression that reads only the request, in an expression that reads
// the candidate too. It runs once for a request, whatever the number of its candidates and of the
// expressions that hold an equal part: a loop over thousands of tools costs a request the same
// whether it reaches one deployment or all of them.
type requestPart struct {
	interpreter.InterpretableV2
	key resultKey
}

func (p *requestPart) Eval(vars interpreter.Activation) ref.Val {
	return interpreter.EvalActivation(vars, p.Exec)
}

func (p *requestPart) Exec(frame *interpreter.ExecutionFrame) ref.Val {
	activation, ok := frame.Scope().(celPolicyActivation)
	if !ok || !activation.values.PolicyContext().Records.holdRequest() {
		return p.InterpretableV2.Exec(frame)
	}
	if value, found := activation.budget.results[p.key]; found {
		return value
	}
	value := p.InterpretableV2.Exec(frame)
	activation.budget.results[p.key] = value
	return value
}

// readsOf returns what an expression reads, and adds to parts the largest parts of it that read only
// the request. A part inside a loop can read the loop's own variables, so parts leave loops whole.
func readsOf(node ast.NavigableExpr, info *ast.SourceInfo, parts map[int64]resultKey) recordSet {
	name, root := strings.CutPrefix(node.Type().TypeName(), celNodeTypeName(""))
	switch node.Kind() {
	case ast.IdentKind:
		// A loop's variable can reuse the name of a value, but not its type.
		if root {
			return celReads[name]
		}
	case ast.SelectKind:
		selection := node.AsSelect()
		if selection.Operand().Kind() == ast.IdentKind && requestWideFacts[selection.FieldName()] &&
			node.Children()[0].Type().TypeName() == celNodeTypeName("request") {
			return readsRequest
		}
	}
	if node.Kind() == ast.ComprehensionKind {
		parts = nil
	}
	var all recordSet
	children := node.Children()
	reads := make([]recordSet, len(children))
	for i, child := range children {
		reads[i] = readsOf(child, info, parts)
		all |= reads[i]
	}
	if parts != nil && all&^readsRequest != 0 {
		for i, child := range children {
			if reads[i] != readsRequest {
				continue
			}
			if text, err := cel.ExprToString(child, info); err == nil {
				parts[child.ID()] = resultKey{text: unique.Make(text)}
			}
		}
	}
	return all
}

// differs refuses the condition of a setting that applies to a whole request, because it reads what can differ between
// the deployments that the request can go to.
func (e *CELExpression) differs(setting string) error {
	environment, err := celEnvironment()
	if err != nil {
		return err
	}
	checked, issues := environment.Compile(e.Source)
	if issues.Err() != nil {
		return issues.Err()
	}
	tree := checked.NativeRep()
	part := differingPart(ast.NavigateAST(tree))
	at := textAt(e.Source, tree.SourceInfo().GetStartLocation(part.ID()))
	name := selectedPath(part)
	if !strings.HasPrefix(at.rest, name[strings.LastIndexByte(name, '.')+1:]) {
		// A call reads the deployment without naming it, as blendedPrice(3, 1) does.
		name, _, _ = strings.Cut(at.rest, "(")
		name += "()"
	}
	return at.mistake(setting + " applies to the whole request, so its condition cannot read " + name + ", which can differ between deployments")
}

// differingPart finds the first field or value in an expression that reads more than what every deployment of a request
// reads alike.
func differingPart(node ast.NavigableExpr) ast.NavigableExpr {
	if readsOf(node, nil, nil)&^readsRequest == 0 {
		return nil
	}
	if node.Kind() != ast.SelectKind {
		for _, child := range node.Children() {
			if part := differingPart(child); part != nil {
				return part
			}
		}
	}
	return node
}

// holdRequestParts puts a requestPart in place of each part. A match stays as it is, because
// cel-go puts a celMatch in its place later, which reads the call.
func holdRequestParts(parts map[int64]resultKey) cel.ProgramOption {
	return cel.CustomDecoratorV2(func(node interpreter.InterpretableV2) (interpreter.InterpretableV2, error) {
		key, part := parts[node.ID()]
		if call, ok := node.(interpreter.InterpretableCall); !part || ok && call.Function() == overloads.Matches {
			return node, nil
		}
		return &requestPart{node, key}, nil
	})
}
