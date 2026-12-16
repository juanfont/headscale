// Package wrapform holds Go files to the wrap rules golines cannot: golines
// splits long lines and never joins them, so a wrap that reads unevenly
// stays. It runs as the wrapform linter in golangci-lint, built in by
// nix/golangci-lint.nix; `golangci-lint run --fix` applies its fixes.
package wrapform

import (
	"go/ast"
	"go/token"

	"golang.org/x/tools/go/analysis"
)

// golines counts a tab as four columns.
const tabWidth = 4

// NewAnalyzer checks wraps against width, the golines max-len.
func NewAnalyzer(width int) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name: "wrapform",
		Doc:  "lists, neighbour calls and call arguments wrap consistently",
		Run:  func(pass *analysis.Pass) (any, error) { return nil, run(pass, width) },
	}
}

func run(pass *analysis.Pass, width int) error {
	// golangci-lint drops every fix of a linter in a file if two overlap,
	// so a fix that overlaps one already taken waits for the next run.
	var taken []edit

	for _, f := range pass.Files {
		if ast.IsGenerated(f) {
			continue
		}

		tf := pass.Fset.File(f.Pos())

		src, err := pass.ReadFile(tf.Name())
		if err != nil {
			return err
		}

		c := &checker{fset: pass.Fset, f: f, src: src, width: width, info: pass.TypesInfo}
		c.check()

		for _, p := range c.problems {
			d := analysis.Diagnostic{Pos: p.pos, Message: p.msg}

			if len(p.edits) > 0 && !overlaps(taken, p.edits, tf.Base()) {
				var tes []analysis.TextEdit

				for _, e := range p.edits {
					e.off, e.end = e.off+tf.Base(), e.end+tf.Base()
					taken = append(taken, e)
					tes = append(tes, analysis.TextEdit{
						Pos:     token.Pos(e.off),
						End:     token.Pos(e.end),
						NewText: []byte(e.text),
					})
				}

				d.SuggestedFixes = []analysis.SuggestedFix{
					{Message: p.msg, TextEdits: tes},
				}
			}

			pass.Report(d)
		}
	}

	return nil
}

// overlaps reports an edit in edits, offset by base, that clashes with one
// in taken. The same edit twice is no clash: two rules can ask for one break.
func overlaps(taken, edits []edit, base int) bool {
	for _, e := range edits {
		e.off, e.end = e.off+base, e.end+base

		for _, t := range taken {
			if e == t {
				continue
			}

			if e.off < t.end && t.off < e.end || e.off == t.off {
				return true
			}
		}
	}

	return false
}
