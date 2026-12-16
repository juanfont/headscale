package wrapform

import (
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"go/types"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
	"golang.org/x/tools/go/analysis"
)

const width = 90

// analyze runs the analyzer on one file; type errors are ignored, as the
// snippets use names they never declare.
func analyze(t *testing.T, src []byte) []analysis.Diagnostic {
	t.Helper()

	fset := token.NewFileSet()

	f, err := parser.ParseFile(fset, "p.go", src, parser.ParseComments)
	require.NoError(t, err)

	info := &types.Info{Types: map[ast.Expr]types.TypeAndValue{}}
	conf := types.Config{Error: func(error) {}}
	_, _ = conf.Check("p", fset, []*ast.File{f}, info)

	var diags []analysis.Diagnostic

	pass := &analysis.Pass{
		Fset:      fset,
		Files:     []*ast.File{f},
		TypesInfo: info,
		ReadFile:  func(string) ([]byte, error) { return src, nil },
		Report:    func(d analysis.Diagnostic) { diags = append(diags, d) },
	}
	require.NoError(t, run(pass, width))

	return diags
}

// fix applies the fixes as golangci-lint does: duplicates once, then gofmt,
// until no fix is left.
func fix(t *testing.T, src []byte) []byte {
	t.Helper()

	for range 3 {
		var edits []edit

		for _, d := range analyze(t, src) {
			for _, sf := range d.SuggestedFixes {
				for _, te := range sf.TextEdits {
					// The file's base in a fresh FileSet is 1.
					edits = append(edits, edit{
						off:  int(te.Pos) - 1,
						end:  int(te.End) - 1,
						text: string(te.NewText),
					})
				}
			}
		}

		if len(edits) == 0 {
			return src
		}

		slices.SortFunc(edits, func(a, b edit) int { return b.off - a.off })
		edits = slices.Compact(edits)

		out := slices.Clone(src)
		for _, e := range edits {
			out = slices.Concat(out[:e.off], []byte(e.text), out[e.end:])
		}

		var err error

		src, err = format.Source(out)
		require.NoError(t, err)
	}

	return src
}

func TestRules(t *testing.T) {
	tests := []struct {
		name string
		body string
		want []string
		// fixed is body after the fix; empty means unchanged.
		fixed string
	}{
		{
			name: "even wraps",
			body: `
	xs := []T{
		{
			A: 1,
			B: 1,
		},
		{
			A: 2,
			B: 2,
		},
	}
	f(a, b)
	g(
		a,
		b,
	)
	require.Eventually(t, func() bool {
		return true
	}, time.Second, time.Millisecond)`,
		},
		{
			name: "struct fields are not a list",
			body: `
	x := T{
		A: []int{1},
		B: []int{
			2,
		},
	}`,
		},
		{
			name: "list with one item split",
			body: `
	xs := []U{
		u(1),
		u(
			2,
		),
	}`,
			want: []string{"split this item"},
			fixed: `
	xs := []U{
		u(
			1,
		),
		u(
			2,
		),
	}`,
		},
		{
			name: "element of a split list on one line",
			body: `
	xs := []T{
		{A: 1, B: 1},
		{
			A: 2,
			B: 2,
		},
	}`,
			want: []string{"in a list", "split this item"},
			fixed: `
	xs := []T{
		{
			A: 1,
			B: 1,
		},
		{
			A: 2,
			B: 2,
		},
	}`,
		},
		{
			name: "neighbour in another shape",
			body: `
	f(a, b)
	f(
		a,
		b,
	)`,
			want: []string{"one argument per line: the next call to f is"},
			fixed: `
	f(
		a,
		b,
	)
	f(
		a,
		b,
	)`,
		},
		{
			name: "hand wrap that fits",
			body: `
	f(a,
		b)`,
			want: []string{"join this call"},
			fixed: `
	f(a, b)`,
		},
		{
			name: "dangling nolint",
			body: `
	f(
		a,
	) //nolint:gosec`,
			want: []string{"move this //nolint"},
			fixed: `
	//nolint:gosec
	f(
		a,
	)`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			src := []byte("package p\n\nfunc _() {" + tt.body + "\n}\n")

			var got []string

			for _, d := range analyze(t, src) {
				i := slices.IndexFunc(tt.want, func(w string) bool {
					return strings.HasPrefix(d.Message, w)
				})
				require.NotEqual(t, -1, i, "unexpected: %s", d.Message)

				got = append(got, tt.want[i])
			}

			require.ElementsMatch(t, tt.want, got)

			want := tt.fixed
			if want == "" {
				want = tt.body
			}

			out := fix(t, src)
			require.Equal(
				t,
				"package p\n\nfunc _() {"+want+"\n}\n",
				string(out),
			)
			require.Equal(
				t,
				shape(t, src),
				shape(t, out),
				"a fix changed more than layout",
			)
		})
	}
}

// TestLiteralFormFixtures: the form rule finds a break on each line of
// testdata/literal_form.go marked "// break", and on no other.
func TestLiteralFormFixtures(t *testing.T) {
	src, err := os.ReadFile("testdata/literal_form.go")
	require.NoError(t, err)

	var want []int

	for i, l := range strings.Split(string(src), "\n") {
		if strings.HasSuffix(l, "// break") {
			want = append(want, i+1)
		}
	}

	fset := token.NewFileSet()
	fset.AddFile("p.go", -1, len(src)).SetLinesForContent(src)

	var got []int

	for _, d := range analyze(t, src) {
		if d.Message == formMsg {
			got = append(got, fset.Position(d.Pos).Line)
		}
	}

	require.Equal(t, want, got)
}

// shape is src without its layout: the syntax tree and the comments.
func shape(t *testing.T, src []byte) []string {
	t.Helper()

	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.ParseComments)
	require.NoError(t, err)

	var out []string

	ast.Inspect(f, func(n ast.Node) bool {
		if n == nil {
			return false
		}

		s := reflect.TypeOf(n).String()

		switch v := n.(type) {
		case *ast.CommentGroup:
			return false
		case *ast.Ident:
			s += " " + v.Name
		case *ast.BasicLit:
			s += " " + v.Value
		}

		out = append(out, s)

		return true
	})

	// A fix may move a comment, never change or drop one.
	var comments []string

	for _, cg := range f.Comments {
		for _, c := range cg.List {
			comments = append(comments, c.Text)
		}
	}

	slices.Sort(comments)

	return append(out, comments...)
}
