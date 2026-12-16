package wrapform

import (
	"bytes"
	"go/ast"
	"go/token"
	"go/types"
	"regexp"
	"strings"
)

// problem is one uneven wrap and the edits that fix it.
type problem struct {
	pos   token.Pos
	msg   string
	edits []edit
}

type checker struct {
	fset     *token.FileSet
	f        *ast.File
	src      []byte
	width    int
	info     *types.Info
	problems []problem
}

func (c *checker) check() {
	ast.Inspect(c.f, func(n ast.Node) bool {
		switch v := n.(type) {
		case *ast.CompositeLit:
			c.form(v)
			c.list(v)
		case *ast.BlockStmt:
			c.neighbours(v)
		case *ast.CallExpr:
			c.call(v)
		}

		return true
	})
	c.danglingNolint()
}

func (c *checker) report(p token.Pos, msg string, fix ...edit) {
	c.problems = append(c.problems, problem{pos: p, msg: msg, edits: fix})
}

func (c *checker) line(p token.Pos) int { return c.fset.Position(p).Line }

func (c *checker) off(p token.Pos) int { return c.fset.Position(p).Offset }

func (c *checker) multi(n ast.Node) bool { return c.line(n.Pos()) != c.line(n.End()) }

func (c *checker) text(n ast.Node) string {
	return string(c.src[c.off(n.Pos()):c.off(n.End())])
}

// hasComment reports a comment inside n: a hand layout around it may be
// deliberate, and a fix could move it.
func (c *checker) hasComment(n ast.Node) bool {
	for _, cg := range c.f.Comments {
		if cg.Pos() > n.Pos() && cg.End() < n.End() {
			return true
		}
	}

	return false
}

// split puts each element of a literal or call on a line of its own, with
// the braces or parentheses on lines of their own.
func (c *checker) split(n ast.Expr) []edit {
	var (
		elems  []ast.Expr
		closer token.Pos
		end    token.Pos
	)

	switch v := n.(type) {
	case *ast.UnaryExpr:
		return c.split(v.X)
	case *ast.CompositeLit:
		elems, closer = v.Elts, v.Rbrace
	case *ast.CallExpr:
		elems, closer = v.Args, v.Rparen
		if v.Ellipsis.IsValid() {
			end = v.Ellipsis + token.Pos(len("..."))
		}
	}

	if len(elems) == 0 {
		return nil
	}

	var edits []edit

	for _, e := range elems {
		if ed, ok := breakBefore(c.src, c.off(e.Pos())); ok {
			edits = append(edits, ed)
		}
	}

	if !end.IsValid() {
		end = elems[len(elems)-1].End()
	}

	if ed, ok := breakAfterLast(c.src, c.off(end), c.off(closer)); ok {
		edits = append(edits, ed)
	}

	return edits
}

// join puts a call on one line.
func (c *checker) join(call *ast.CallExpr) []edit {
	args := call.Args
	last := args[len(args)-1].End()

	if call.Ellipsis.IsValid() {
		last = call.Ellipsis + token.Pos(len("..."))
	}

	gaps := []struct {
		from, to token.Pos
		text     string
	}{{call.Lparen + 1, args[0].Pos(), ""}, {last, call.Rparen, ""}}

	for i := 1; i < len(args); i++ {
		gaps = append(gaps, struct {
			from, to token.Pos
			text     string
		}{args[i-1].End(), args[i].Pos(), ", "})
	}

	edits := make([]edit, 0, len(gaps))

	for _, g := range gaps {
		ed, ok := joinGap(c.src, c.off(g.from), c.off(g.to), g.text)
		if !ok {
			return nil
		}

		edits = append(edits, ed)
	}

	return edits
}

func hasFuncLit(args []ast.Expr) bool {
	for _, a := range args {
		if _, ok := a.(*ast.FuncLit); ok {
			return true
		}
	}

	return false
}

// isList says lit is a map, a slice or an array, named or not.
func (c *checker) isList(lit *ast.CompositeLit) bool {
	t := c.info.TypeOf(lit)
	if t == nil {
		return false
	}

	switch t.Underlying().(type) {
	case *types.Slice, *types.Array, *types.Map:
		return true
	}

	return false
}

// structFields says lit is a struct's fields by name: its fields differ in
// kind, and each takes the form that suits it.
func structFields(lit *ast.CompositeLit) bool {
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			return false
		}

		if _, ok := kv.Key.(*ast.Ident); !ok {
			return false
		}
	}

	return len(lit.Elts) > 0
}

func value(e ast.Expr) ast.Expr {
	if kv, ok := e.(*ast.KeyValueExpr); ok {
		return kv.Value
	}

	return e
}

// element is the literal of two or more fields that e is, if any.
func element(e ast.Expr) *ast.CompositeLit {
	e = value(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = u.X
	}

	if el, ok := e.(*ast.CompositeLit); ok && len(el.Elts) > 1 {
		return el
	}

	return nil
}

const formMsg = "in a list, every element of two or more fields is on one line, " +
	"or every one is expanded with its braces and each field on a line of their own"

// form: in a list, every element of two or more fields is on one line, or
// every one has its braces and each field on lines of their own.
func (c *checker) form(list *ast.CompositeLit) {
	if !c.isList(list) && structFields(list) {
		return
	}

	var one []*ast.CompositeLit

	expanded := false
	// prev ends the element before: no expanded element starts on its
	// line, so two never share a "}, {" line.
	var prev token.Pos

	for _, e := range list.Elts {
		el := element(e)
		if el == nil {
			prev = e.End()

			continue
		}

		if c.line(el.Lbrace) == c.line(el.Rbrace) {
			one = append(one, el)
			prev = e.End()

			continue
		}

		expanded = true

		if prev.IsValid() && c.line(e.Pos()) == c.line(prev) {
			if fix, ok := breakBefore(c.src, c.off(e.Pos())); ok {
				c.report(e.Pos(), formMsg, fix)
			} else {
				c.report(e.Pos(), formMsg)
			}
		}

		// The opening brace, each field and the closing brace are on
		// lines of their own: none starts on the line the one before
		// ends on.
		p := el.Lbrace
		for _, f := range el.Elts {
			if c.line(f.Pos()) == c.line(p) {
				c.report(f.Pos(), formMsg, c.split(el)...)
			}

			p = f.End()
		}

		if c.line(el.Rbrace) == c.line(p) {
			c.report(el.Rbrace, formMsg, c.split(el)...)
		}

		prev = e.End()
	}

	if expanded && len(one) > 0 {
		var fix []edit
		for _, el := range one {
			fix = append(fix, c.split(el)...)
		}

		c.report(list.Lbrace, formMsg, fix...)
	}
}

// splittable reports whether v is a literal or call that can be split.
func splittable(v ast.Expr) bool {
	switch x := v.(type) {
	case *ast.CompositeLit:
		return len(x.Elts) > 0
	case *ast.CallExpr:
		return len(x.Args) > 0 && !hasFuncLit(x.Args)
	case *ast.UnaryExpr:
		return splittable(x.X)
	}

	return false
}

func (c *checker) kind(v ast.Expr) string {
	switch x := v.(type) {
	case *ast.UnaryExpr:
		return "&" + c.kind(x.X)
	case *ast.CompositeLit:
		if x.Type == nil {
			return "{}"
		}

		return c.text(x.Type) + "{}"
	case *ast.CallExpr:
		return c.text(x.Fun) + "()"
	}

	return ""
}

// list: items of one kind, such as calls to one function, are all split or
// all on one line. Struct fields are not a list, and a positional row that
// mixes kinds is not either.
func (c *checker) list(lit *ast.CompositeLit) {
	if !c.isList(lit) && structFields(lit) {
		return
	}

	var (
		kind          string
		split, single []ast.Expr
	)

	for _, e := range lit.Elts {
		v := value(e)
		if !splittable(v) {
			continue
		}

		switch k := c.kind(v); {
		case kind == "":
			kind = k
		case k != kind:
			return
		}

		if c.multi(v) {
			split = append(split, v)
		} else {
			single = append(single, v)
		}
	}

	if len(split) == 0 || len(single) == 0 || c.hasComment(lit) {
		return
	}

	for _, v := range single {
		c.report(
			v.Pos(),
			"split this item: the list's other items are split",
			c.split(v)...)
	}
}

// topCall is the plain call a statement makes, if any; chains and calls
// taking a function literal have shapes of their own.
func topCall(st ast.Stmt) *ast.CallExpr {
	var e ast.Expr

	switch s := st.(type) {
	case *ast.ExprStmt:
		e = s.X
	case *ast.AssignStmt:
		if len(s.Rhs) == 1 {
			e = s.Rhs[0]
		}
	}

	call, ok := e.(*ast.CallExpr)
	if !ok || len(call.Args) == 0 || hasFuncLit(call.Args) {
		return nil
	}

	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		if _, chain := sel.X.(*ast.CallExpr); chain {
			return nil
		}
	}

	return call
}

func (c *checker) perLine(call *ast.CallExpr) bool {
	args := call.Args
	if c.line(args[0].Pos()) <= c.line(call.Lparen) {
		return false
	}

	for i := 1; i < len(args); i++ {
		if c.line(args[i].Pos()) <= c.line(args[i-1].End()) {
			return false
		}
	}

	return true
}

// neighbours: adjacent statements calling one function share one shape.
func (c *checker) neighbours(b *ast.BlockStmt) {
	var (
		run     []*ast.CallExpr
		prevEnd int
	)

	flush := func() {
		var wrapped, single []*ast.CallExpr

		for _, call := range run {
			switch {
			case !c.multi(call):
				single = append(single, call)
			case c.perLine(call):
				wrapped = append(wrapped, call)
			}
		}

		if len(wrapped) > 0 {
			for _, call := range single {
				if !c.hasComment(call) {
					c.report(
						call.Pos(),
						"one argument per line: the next call to "+c.text(call.Fun)+" is",
						c.split(call)...,
					)
				}
			}
		}

		run = nil
	}

	for _, st := range b.List {
		call := topCall(st)
		adjacent := len(run) > 0 && c.line(st.Pos()) == prevEnd+1

		if call == nil || !adjacent || c.text(call.Fun) != c.text(run[0].Fun) {
			flush()
		}

		if call != nil {
			run = append(run, call)
		}

		prevEnd = c.line(st.End())
	}

	flush()
}

// call: one line, one argument per line, or all arguments on the opening
// line with the last one spanning lines. A call taking a function literal,
// such as EventuallyWithT(t, func..., timeout, tick), keeps its own shape.
func (c *checker) call(call *ast.CallExpr) {
	args := call.Args
	if !c.multi(call) || len(args) == 0 || hasFuncLit(args) {
		return
	}

	lp, last := c.line(call.Lparen), args[len(args)-1]

	// A variadic call cannot close on its own line after `...`.
	perLine := c.perLine(call) &&
		(c.line(call.Rparen) > c.line(last.End()) || call.Ellipsis.IsValid())
	hug := c.line(last.Pos()) == lp && c.line(call.Rparen) == c.line(last.End())

	if perLine || hug || c.hasComment(call) {
		return
	}

	if c.fitsOnOneLine(call) {
		c.report(call.Pos(), "join this call: it fits on one line", c.join(call)...)

		return
	}

	c.report(call.Pos(), "one argument per line, or all on one line", c.split(call)...)
}

var (
	reOpen  = regexp.MustCompile(`\(\s*\n\s*`)
	reComma = regexp.MustCompile(`,\s*\n\s*`)
	reClose = regexp.MustCompile(`,?\s*\n\s*\)$`)
)

func (c *checker) fitsOnOneLine(call *ast.CallExpr) bool {
	for _, a := range call.Args {
		if c.multi(a) {
			return false
		}
	}

	text := c.text(call)
	if strings.Contains(text, "`") {
		return false
	}

	joined := reClose.ReplaceAllString(text, ")")
	joined = reOpen.ReplaceAllString(joined, "(")
	joined = reComma.ReplaceAllString(joined, ", ")

	start := bytes.LastIndexByte(c.src[:c.off(call.Pos())], '\n') + 1
	rest := c.src[c.off(call.End()):]

	if end := bytes.IndexByte(rest, '\n'); end >= 0 {
		rest = rest[:end]
	}

	full := string(c.src[start:c.off(call.Pos())]) + joined + string(rest)

	return len(full)+strings.Count(full, "\t")*(tabWidth-1) <= c.width
}

// danglingNolint: a directive after `)`, `}` or `]` covers only that line,
// not the statement golines split to leave it there. The fix lifts it above
// the first line of the statement that closes there.
func (c *checker) danglingNolint() {
	for _, cg := range c.f.Comments {
		for _, cm := range cg.List {
			if !strings.HasPrefix(cm.Text, "//nolint") {
				continue
			}

			off := c.off(cm.Pos())
			start := bytes.LastIndexByte(c.src[:off], '\n') + 1
			code := strings.TrimSpace(string(c.src[start:off]))

			if code == "" || strings.Trim(code, ")}],") != "" {
				continue
			}

			c.report(
				cm.Pos(),
				"move this //nolint above the statement it covers",
				c.liftNolint(cm)...,
			)
		}
	}
}

func (c *checker) liftNolint(cm *ast.Comment) []edit {
	line := c.line(cm.Pos())
	opener := 0

	ast.Inspect(c.f, func(n ast.Node) bool {
		if n == nil {
			return false
		}

		s, e := c.fset.Position(n.Pos()), c.fset.Position(n.End())
		if s.Line > line || e.Line < line {
			return s.Line <= line
		}

		if e.Line == line && s.Line < line && (opener == 0 || s.Line < opener) {
			lineStart := s.Offset - s.Column + 1
			if strings.TrimSpace(string(c.src[lineStart:s.Offset])) == "" {
				opener = s.Line
			}
		}

		return true
	})

	if opener == 0 {
		return nil
	}

	at := c.off(c.fset.File(cm.Pos()).LineStart(opener))

	// Drop the directive and the space before it; gofmt indents the new line.
	from := c.off(cm.Pos())
	for from > 0 && (c.src[from-1] == ' ' || c.src[from-1] == '\t') {
		from--
	}

	return []edit{
		{off: from, end: c.off(cm.End()), text: ""},
		{off: at, end: at, text: cm.Text + "\n"},
	}
}
