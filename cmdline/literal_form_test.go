package cmdline_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// TestLiteralForm holds the form of lists in the packages golines wraps
// (the golines path-except of .golangci.yaml): golines splits only the
// elements past its width, so a list it touched mixes one-line and
// expanded elements, and nothing else in the lint joins them again.
func TestLiteralForm(t *testing.T) {
	t.Parallel()

	conf, err := os.ReadFile("../.golangci.yaml")
	require.NoError(t, err)

	roots := regexp.MustCompile(`path-except: \^\(([^)]+)\)/`).FindSubmatch(conf)
	require.NotNil(t, roots, "no golines path-except in .golangci.yaml")

	var paths []string

	for root := range strings.SplitSeq(string(roots[1]), "|") {
		before := len(paths)
		// A root that is gone, or holds no Go, is a config that went stale.
		err := filepath.WalkDir(
			filepath.Join("..", root),
			func(path string, d fs.DirEntry, err error) error {
				switch {
				case err != nil:
					return err
				case d.IsDir() && d.Name() == "testdata":
					return fs.SkipDir
				case !d.IsDir() && strings.HasSuffix(path, ".go"):
					paths = append(paths, path)
				}

				return nil
			},
		)
		require.NoError(t, err)
		require.Greater(
			t,
			len(paths),
			before,
			"golines path-except names %s, which holds no Go",
			root,
		)
	}

	lists := listTypes(t, paths)

	for _, path := range paths {
		for _, pos := range formBreaks(t, path, lists) {
			t.Errorf(
				"%s: in a list, every element of two or more fields is on one line, "+
					"or every one is expanded with its braces and each field on a line "+
					"of their own",
				strings.TrimPrefix(pos.String(), "../"),
			)
		}
	}
}

// TestLiteralFormFixtures: formBreaks finds a break on each line of
// testdata/literal_form.go marked "// break", and on no other.
func TestLiteralFormFixtures(t *testing.T) {
	t.Parallel()

	const path = "testdata/literal_form.go"

	src, err := os.ReadFile(path)
	require.NoError(t, err)

	var want []int

	for i, l := range strings.Split(string(src), "\n") {
		if strings.HasSuffix(l, "// break") {
			want = append(want, i+1)
		}
	}

	breaks := formBreaks(t, path, listTypes(t, []string{path}))
	got := make([]int, 0, len(breaks))

	for _, pos := range breaks {
		got = append(got, pos.Line)
	}

	require.Equal(t, want, got)
}

// formBreaks is where a list in the file at path breaks its form. lists
// are the named types of maps, slices and arrays (listTypes).
func formBreaks(t *testing.T, path string, lists map[string]ast.Expr) []token.Position {
	t.Helper()

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
	require.NoError(t, err)

	line := func(p token.Pos) int { return fset.Position(p).Line }

	var bad []token.Position

	// implied is the type of a literal that leaves it out, an element of
	// a list, as the list gives it.
	implied := map[*ast.CompositeLit]ast.Expr{}

	ast.Inspect(file, func(n ast.Node) bool {
		list, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}

		typ := list.Type
		if typ == nil {
			typ = implied[list]
		}

		elem, isList := listOf(typ, lists)
		if !isList && keyedStruct(list) {
			return true
		}

		for _, e := range list.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				e = kv.Value
			}

			if el, ok := e.(*ast.CompositeLit); ok && el.Type == nil && elem != nil {
				implied[el] = elem
			}
		}

		one, expanded := false, false
		// prev ends the element before: no expanded element starts on its
		// line, so two never share a "}, {" line.
		var prev token.Pos

		for _, e := range list.Elts {
			el := element(e)
			if el == nil {
				prev = e.End()

				continue
			}

			if line(el.Lbrace) == line(el.Rbrace) {
				one = true
				prev = e.End()

				continue
			}

			expanded = true

			if prev.IsValid() && line(e.Pos()) == line(prev) {
				bad = append(bad, fset.Position(e.Pos()))
			}

			// The opening brace, each field and the closing brace are on
			// lines of their own: none starts on the line the one before
			// ends on.
			prev = el.Lbrace
			for _, f := range el.Elts {
				if line(f.Pos()) == line(prev) {
					bad = append(bad, fset.Position(f.Pos()))
				}

				prev = f.End()
			}

			if line(el.Rbrace) == line(prev) {
				bad = append(bad, fset.Position(el.Rbrace))
			}

			prev = e.End()
		}

		if one && expanded {
			bad = append(bad, fset.Position(list.Lbrace))
		}

		return true
	})

	return bad
}

// listTypes is each type declared in the files at paths that is a map, a
// slice or an array, by name, with its declared type.
//
// shortcut: a name is not tied to its package, so a struct named as a list
// elsewhere is held as a list; resolve through go/types if that happens.
func listTypes(t *testing.T, paths []string) map[string]ast.Expr {
	t.Helper()

	lists := map[string]ast.Expr{}

	for _, path := range paths {
		file, err := parser.ParseFile(
			token.NewFileSet(),
			path,
			nil,
			parser.SkipObjectResolution,
		)
		require.NoError(t, err)

		ast.Inspect(file, func(n ast.Node) bool {
			if ts, ok := n.(*ast.TypeSpec); ok {
				switch ts.Type.(type) {
				case *ast.ArrayType, *ast.MapType:
					lists[ts.Name.Name] = ts.Type
				}
			}

			return true
		})
	}

	return lists
}

// listOf says whether typ is a map, a slice or an array, named or not, and
// the type of its elements.
func listOf(typ ast.Expr, lists map[string]ast.Expr) (ast.Expr, bool) {
	switch x := typ.(type) {
	case *ast.Ident:
		typ = lists[x.Name]
	case *ast.SelectorExpr:
		typ = lists[x.Sel.Name]
	case *ast.IndexExpr:
		return listOf(x.X, lists)
	}

	switch x := typ.(type) {
	case *ast.ArrayType:
		return x.Elt, true
	case *ast.MapType:
		return x.Value, true
	}

	return nil, false
}

// element is the literal of two or more fields that e is, if any.
func element(e ast.Expr) *ast.CompositeLit {
	if kv, ok := e.(*ast.KeyValueExpr); ok {
		e = kv.Value
	}

	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}

	if el, ok := e.(*ast.CompositeLit); ok && len(el.Elts) > 1 {
		return el
	}

	return nil
}

// keyedStruct says list, which is no map, slice or array, is a struct's
// fields by name: its fields differ in kind, and each takes the form that
// suits it.
func keyedStruct(list *ast.CompositeLit) bool {
	for _, e := range list.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			return false
		}

		if _, ok := kv.Key.(*ast.Ident); !ok {
			return false
		}
	}

	return len(list.Elts) > 0
}
