package policy

import (
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/ast"
	"cel.dev/cel-go/common/types"
)

// Names reads the name of a catalog record, in a request's model field and in a policy alike: as the
// record's ID, an alias that the catalog lists for it, or another spelling of one. The catalog that
// a request uses builds them, so a policy that names a record by an alias matches the record that
// the alias stands for in that catalog.
// Policies compile without them, and the lists and expressions that name records resolve again
// for each catalog that a request uses.
type Names struct {
	id func(kind, name string) (string, bool)
}

// NewNames returns the names that id reads. id returns the ID of the record that a name stands
// for among the records of a kind: author, model, group, deployment, route, provider,
// accountOption, whose IDs providers share, or one of originKinds.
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

// Selection returns what terms name in the catalog, and the place of the first one that names
// nothing, or -1.
func (n *Names) Selection(terms []Term) (selection Selection, unknown int) {
	for at, term := range terms {
		if n == nil || !n.add(&selection, term) {
			return Selection{}, at
		}
	}
	return selection, -1
}

// add adds the record that a term names to a selection.
func (n *Names) add(selection *Selection, term Term) bool {
	names := []string{term.ID}
	if term.Author != "" {
		author, ok := n.id("author", term.Author)
		if !ok {
			return false
		}
		selection[AuthorKind] = author
		// A model whose name other authors use too has its author at the end of its ID, which a
		// term that names the author can leave out.
		names = []string{term.ID + "-" + author, term.ID}
	}
	for _, name := range names {
		if id, ok := n.id(term.Kind, name); ok {
			selection[slices.Index(SelectionKinds[:], term.Kind)] = id
			return true
		}
	}
	return false
}

// Correction says which records of other kinds have a name that a term gives to a kind without it,
// and how to write the term for them: "claude is a group, not a model. Write group:claude". It is
// empty when no record has the name.
func (n *Names) Correction(term Term) string {
	kind, name, author, model := term.Kind, term.ID, "", ""
	if term.Author != "" {
		if _, ok := n.id("author", term.Author); ok {
			author = "author:" + term.Author + " "
		} else {
			kind, name, model = "author", term.Author, " "+term.ID
		}
	}
	var held, terms []string
	for at, other := range SelectionKinds {
		// A selector names each kind once, and at most one model, group or deployment.
		if _, ok := n.id(other, name); !ok || other == kind || author != "" && at == AuthorKind || model != "" && at >= ModelKind {
			continue
		}
		written := other + ":" + name + model
		switch at {
		case ModelKind:
			written = name
		case ProviderKind, RouteKind:
			// These can hold the models of several authors.
			written = author + written
		}
		held, terms = append(held, withArticle(other)), append(terms, written)
	}
	if held == nil {
		return ""
	}
	return fmt.Sprintf("%s is %s, not %s. Write %s", name, Enumerated(held, "and"), withArticle(kind), Enumerated(terms, "or"))
}

func withArticle(kind string) string {
	if kind == "author" {
		return "an " + kind
	}
	return "a " + kind
}

// Enumerated lists names in a sentence, with the conjunction before the last one.
func Enumerated(names []string, conjunction string) string {
	if last := len(names) - 1; last > 0 {
		return strings.Join(names[:last], ", ") + " " + conjunction + " " + names[last]
	}
	return strings.Join(names, "")
}

// read returns the value that a constant of a field of kind stands for.
func (n *Names) read(kind, value string) string {
	if kind != termKind {
		return n.ID(kind, value)
	}
	kind, name := cutTerm(value)
	return kind + ":" + n.ID(kind, name)
}

// cutTerm splits a constant that request.model is compared with, whose kind ignores case.
func cutTerm(value string) (kind, name string) {
	kind, name, _ = strings.Cut(value, ":")
	return strings.ToLower(kind), name
}

// termKind marks request.model, whose constants are terms that state the kind of the record that
// they name.
const termKind = "term"

// namedFields are the fields that hold the ID of a catalog record, by the kind of record.
var namedFields = map[string]string{
	"author.id":             "author",
	"model.authorId":        "author",
	"model.originAuthorIds": OriginAuthorKind,
	"model.id":              "model",
	"model.baseModelIds":    BaseModelKind,
	"deployment.modelId":    "model",
	"model.groupIds":        "group",
	"deployment.id":         "deployment",
	"route.id":              "route",
	"provider.id":           "provider",
	"route.providerId":      "provider",
	"request.model":         termKind,
	// A credential holds account options by their current IDs, which policies can name by former ones.
	"credential.accountOptions": "accountOption",
}

// Kinds of the names that say where a model's weights come from. They can come from a model or an
// author that Stogas does not serve, so these stand for any that the catalog lists.
const (
	BaseModelKind    = "baseModel"
	OriginAuthorKind = "originAuthor"
)

// originKinds gives the kind of record that each of them names.
var originKinds = map[string]string{BaseModelKind: "model", OriginAuthorKind: "author"}

// recordFields are the fields that a candidate's record of each kind reads as.
var recordFields = map[string]string{
	"author": "author.id", "provider": "provider.id", "route": "route.id",
	"model": "model.id", "group": "model.groupIds", "deployment": "deployment.id",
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
	program, _, err := celProgram(environment, resolved)
	return program, err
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
