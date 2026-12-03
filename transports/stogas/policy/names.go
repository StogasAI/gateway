package policy

import (
	"slices"
	"strings"
	"sync/atomic"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
)

// Names reads a name that a policy gives a catalog record as a request's model field reads it: as
// the record's ID, an alias or former ID that the catalog lists for it, or another spelling of
// one. The catalog that a request uses builds them, so a policy that names a record by an alias,
// or by an ID that a later catalog keeps as a former ID, matches the record that the name stands
// for now.
// Policies compile without them, and the lists and expressions that name records resolve again
// for each catalog that a request uses.
type Names struct {
	id func(kind, name string) (string, bool)
}

// NewNames returns the names that id reads. id returns the ID of the record that a name stands
// for among the records of a kind: author, model, group, deployment, route, provider or
// accountOption, whose IDs providers share.
func NewNames(id func(kind, name string) (string, bool)) *Names { return &Names{id} }

// ID returns the ID of the record of kind that name stands for, or name itself when it names
// none, which then matches only a record with that ID.
func (n *Names) ID(kind, name string) string {
	if n != nil {
		if id, ok := n.id(kind, name); ok {
			return id
		}
	}
	return name
}

// selection reads each term of a model field as request.model writes it.
func (n *Names) selection(value string) string {
	terms := strings.Split(value, " ")
	for index, term := range terms {
		if kind, name, ok := strings.Cut(term, ":"); ok {
			terms[index] = kind + ":" + n.ID(kind, name)
		}
	}
	return strings.Join(terms, " ")
}

// read returns the value that a constant of a field of kind stands for.
func (n *Names) read(kind, value string) string {
	if kind == selectionKind {
		return n.selection(value)
	}
	return n.ID(kind, value)
}

// selectionKind marks request.model, whose constants are model fields rather than one name.
const selectionKind = "selection"

// namedFields are the fields that hold the ID of a catalog record, by the kind of record.
var namedFields = map[string]string{
	"author.id":          "author",
	"model.authorId":     "author",
	"model.id":           "model",
	"deployment.modelId": "model",
	"model.groupIds":     "group",
	"deployment.id":      "deployment",
	"route.id":           "route",
	"provider.id":        "provider",
	"route.providerId":   "provider",
	"request.model":      selectionKind,
	// A credential holds account options by their current IDs, which policies can name by former ones.
	"credential.accountOptions":         "accountOption",
	"credential.declaredAccountOptions": "accountOption",
}

// namedLists holds a catalog list with its names read by the Names of the catalog that a request
// last used. A catalog changes rarely, so each list resolves about once for each catalog.
type namedLists struct {
	current atomic.Pointer[resolvedLists]
}

type resolvedLists struct {
	names *Names
	lists *Lists
}

// admitsNamed reports whether the lists of kind admit the record with this ID, reading each listed
// name as names reads it.
func (l *Lists) admitsNamed(kind string, names *Names, id string) bool {
	if l == nil {
		return true
	}
	if l.parts == nil {
		return l.named(kind, names).admits(id)
	}
	for _, part := range l.parts {
		if !part.named(kind, names).admits(id) {
			return false
		}
	}
	return true
}

// named returns the lists of kind with each name read as the ID that it stands for.
func (l *Lists) named(kind string, names *Names) *Lists {
	if l == nil || names == nil || l.resolved == nil {
		return l
	}
	if current := l.resolved.current.Load(); current != nil && current.names == names {
		return current.lists
	}
	out := &Lists{Allow: resolveNames(l.Allow, kind, names), Deny: resolveNames(l.Deny, kind, names), sorted: true}
	l.resolved.current.Store(&resolvedLists{names, out})
	return out
}

// resolveNames returns the IDs that the names stand for, in order and each once. A list of IDs
// alone, the usual case, comes back as it is.
func resolveNames(list []string, kind string, names *Names) []string {
	var out []string
	for index, name := range list {
		id := names.ID(kind, name)
		if out == nil && id != name {
			out = append(make([]string, 0, len(list)), list[:index]...)
		}
		if out != nil {
			out = append(out, id)
		}
	}
	if out == nil {
		return list
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// namedRanks holds a sort list's ranks with each name read by the Names of the catalog that a
// request last used.
type namedRanks struct {
	current atomic.Pointer[resolvedRanks]
}

type resolvedRanks struct {
	names *Names
	ranks map[string]int
}

// namedRanks returns the position of each record that the criterion's list names, by its ID. A
// record that the list names twice takes its first position.
func (s *Sort) namedRanks(names *Names) map[string]int {
	if names == nil || s.named == nil {
		return s.ranks
	}
	if current := s.named.current.Load(); current != nil && current.names == names {
		return current.ranks
	}
	_, field, listed := s.list()
	kind, _, _ := strings.Cut(field, ".")
	ranks := make(map[string]int, len(listed))
	for rank, name := range listed {
		id := names.ID(kind, name)
		if _, ranked := ranks[id]; !ranked {
			ranks[id] = rank
		}
	}
	s.named.current.Store(&resolvedRanks{names, ranks})
	return ranks
}

// namedProgram holds an expression that compares a catalog ID with a constant, as a program for the
// Names that a request last used.
type namedProgram struct {
	checked *cel.Ast
	// constants holds the kind of each constant that names a record, by its expression's ID.
	constants map[int64]string
	current   atomic.Pointer[resolvedProgram]
}

type resolvedProgram struct {
	names   *Names
	program cel.Program
}

// program returns the expression's program with each constant that names a record read as the ID
// that it stands for, or compiled when no catalog's names apply.
func (p *namedProgram) program(compiled cel.Program, names *Names) cel.Program {
	if names == nil {
		return compiled
	}
	if current := p.current.Load(); current != nil && current.names == names {
		return current.program
	}
	program, err := p.resolve(names)
	if err != nil {
		// Replacing one string constant with another keeps every type, so this cannot happen.
		return compiled
	}
	p.current.Store(&resolvedProgram{names, program})
	return program
}

func (p *namedProgram) resolve(names *Names) (cel.Program, error) {
	environment, err := celEnvironment()
	if err != nil {
		return nil, err
	}
	optimizer, err := cel.NewStaticOptimizer(constantNames{p.constants, names})
	if err != nil {
		return nil, err
	}
	resolved, issues := optimizer.Optimize(environment, p.checked)
	if issues.Err() != nil {
		return nil, issues.Err()
	}
	return celProgram(environment, resolved)
}

// constantNames replaces each constant that names a record with the ID that it stands for. The
// optimizer works on a copy that keeps every expression's ID.
type constantNames struct {
	constants map[int64]string
	names     *Names
}

func (c constantNames) Optimize(context *cel.OptimizerContext, checked *ast.AST) *ast.AST {
	ast.PostOrderVisit(checked.Expr(), ast.NewExprVisitor(func(expression ast.Expr) {
		kind, ok := c.constants[expression.ID()]
		if !ok || expression.Kind() != ast.LiteralKind {
			return
		}
		if text, ok := expression.AsLiteral().(types.String); ok {
			if read := c.names.read(kind, string(text)); read != string(text) {
				expression.SetKindCase(context.NewLiteral(types.String(read)))
			}
		}
	}))
	return checked
}

// policyNames returns the Names of the catalog that values come from.
func policyNames(values Values) *Names {
	if named, ok := values.(interface{ PolicyNames() *Names }); ok {
		return named.PolicyNames()
	}
	return nil
}
