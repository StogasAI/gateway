package policy

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"cel.dev/cel-go/cel"
	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/common/types/traits"
	"cel.dev/cel-go/interpreter"
)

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
	"hostedTools": true, "interface": true, "keyExchange": true, "mcpServers": true,
	"mcpServersWithoutApproval": true, "mcpTools": true, "model": true, "params": true, "standardTextTokens": true,
	"storedInput": true, "systemMessages": true, "time": true, "transport": true,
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
