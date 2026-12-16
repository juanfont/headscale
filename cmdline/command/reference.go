package command

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/juanfont/headscale/cmdline"
	"github.com/juanfont/headscale/cmdline/table"
)

// Reference is the reference page of the tree that runs, in Markdown: what
// the program's Doc.Reference prints.
func (c *run) Reference() string { return c.tree.reference() }

// Man is the man page of the tree that runs, in roff: what the program's
// Doc.Man prints.
func (c *run) Man() string { return c.tree.man() }

// docPage is what both pages hold, read from the specs as the help reads
// them: the whole tree, the flags of more than one command, and the parts
// of each command's help in the order of the tree.
type docPage struct {
	root     *cmdline.Info
	sections []helpSection
	flags    [][3]string // flag, short, the commands that take it
	shorts   [][3]string // short, long, the commands that take it
	aliases  [][3]string // alias, the command word it stands for, where
	commands []pageCommand
}

type pageCommand struct {
	path, usage string
	// long is the long text as paragraphs, each a run of lines; a run
	// of indented lines is shown as written.
	long     [][]string
	args     []string // the help of each argument that has one
	aliases  []string
	examples []string
	flags    []pageFlag
	columns  []table.ColumnInfo
}

type pageFlag struct {
	long, short, value, def, help string
}

func (t *Tree) docPage() docPage {
	root := t.parser.Root()
	p := docPage{root: root, sections: t.sections(root)}

	cmds := runnable(root)

	takes := func(name string) []*cmdline.Info {
		var out []*cmdline.Info

		for _, c := range cmds {
			if slices.ContainsFunc(
				c.Flags,
				func(f cmdline.Flag) bool { return f.Name == name },
			) {
				out = append(out, c)
			}
		}

		return out
	}

	p.flags = [][3]string{
		{"--output", "-o", t.on(takes("output"), cmds)},
		{"--config", "-c", t.on(takes("config"), cmds)},
		{"--help", "-h", "every command"},
	}

	// A program with no Version has no --version.
	if t.prog.Version != nil {
		p.flags = append(p.flags, [3]string{"--version", "", "`" + t.name + "` alone"})
	}

	global := []string{"output", "config", "help"}
	seen := map[string]bool{}

	for _, c := range cmds {
		for _, f := range c.Flags {
			if f.Short == "" || seen[f.Short] {
				continue
			}

			seen[f.Short] = true

			on := "see [Global flags](#global-flags)"
			if !slices.Contains(global, f.Name) {
				on = paths(takes(f.Name))
			}

			p.shorts = append(p.shorts, [3]string{"-" + f.Short, "--" + f.Name, on})
		}
	}

	slices.SortFunc(
		p.shorts,
		func(a, b [3]string) int { return strings.Compare(a[0], b[0]) },
	)

	for _, alias := range t.prog.Aliases {
		var where []*cmdline.Info

		means := ""

		for _, c := range cmds {
			if slices.Contains(c.Aliases, alias) {
				where = append(where, c)
				means = "`" + c.Name + "`"
			}
		}

		if len(where) > 0 {
			p.aliases = append(
				p.aliases,
				[3]string{"`" + alias + "`", means, paths(where)},
			)
		}
	}

	for _, c := range cmds {
		l := t.leaves[strings.Join(c.Path, " ")]

		pc := pageCommand{
			path:     t.line(c.Path),
			usage:    c.Usage + " [flags]",
			long:     paragraphs(cmp.Or(strings.TrimSpace(l.long), c.Help+".")),
			aliases:  c.Aliases,
			examples: l.example,
		}

		for _, a := range c.Args {
			if a.Help != "" {
				pc.args = append(pc.args, a.Help)
			}
		}

		// --help is on every command, as the global flags say.
		for _, f := range c.Flags {
			if f.Name == "help" {
				continue
			}

			pf := pageFlag{long: "--" + f.Name, def: f.Default, help: flagHelp(f, l)}
			if f.Short != "" {
				pf.short = "-" + f.Short
			}

			if !f.Bool {
				pf.value = typeWord(f.Type)
			}

			pc.flags = append(pc.flags, pf)
		}

		if l.list {
			pc.columns = l.info
		}

		p.commands = append(p.commands, pc)
	}

	return p
}

// paragraphs splits text at its blank lines, and a paragraph where its
// lines change between indented and not.
func paragraphs(text string) [][]string {
	var out [][]string

	for para := range strings.SplitSeq(text, "\n\n") {
		var run []string

		for line := range strings.SplitSeq(para, "\n") {
			if len(run) > 0 && indented(run[0]) != indented(line) {
				out = append(out, run)
				run = nil
			}

			run = append(run, line)
		}

		out = append(out, run)
	}

	return out
}

func indented(line string) bool {
	return strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t")
}

// on says which commands take a flag: every command, or every server
// command but those it names, and the local ones that take it by name.
func (t *Tree) on(have, all []*cmdline.Info) string {
	if len(have) == len(all) {
		return "every command"
	}

	var server, local, without []*cmdline.Info

	for _, c := range all {
		if !t.leaves[strings.Join(c.Path, " ")].local {
			server = append(server, c)

			if !slices.Contains(have, c) {
				without = append(without, c)
			}
		}
	}

	for _, c := range have {
		if t.leaves[strings.Join(c.Path, " ")].local {
			local = append(local, c)
		}
	}

	// Naming the server commands that lack it is shorter than naming
	// those that have it.
	if 2*len(without) >= len(server) {
		return paths(have)
	}

	on := "every server command"
	if len(without) > 0 {
		on += " except " + paths(without)
	}

	if len(local) > 0 {
		on += "; also " + paths(local)
	}

	return on
}

// trees draws the commands of each section as a tree, one word per level,
// as tree(1) does, with the short text of each in a column; ascii draws the
// branches with ASCII.
func (t *Tree) trees(p docPage, ascii bool) [][]string {
	branch, last, bar := "├── ", "└── ", "│   "
	if ascii {
		branch, last, bar = "|-- ", "`-- ", "|   "
	}

	out := make([][]string, len(p.sections))

	for i, s := range p.sections {
		// in is a command of the section, or a group above one.
		in := func(c *cmdline.Info) bool {
			return slices.ContainsFunc(s.cmds, func(r *cmdline.Info) bool {
				return len(r.Path) >= len(c.Path) &&
					slices.Equal(r.Path[:len(c.Path)], c.Path)
			})
		}

		left, help := []string{t.name}, []string{""}

		var walk func(c *cmdline.Info, indent string)

		walk = func(c *cmdline.Info, indent string) {
			kids := slices.DeleteFunc(
				slices.Clone(c.Commands),
				func(k *cmdline.Info) bool { return !in(k) },
			)

			for j, k := range kids {
				b, next := branch, bar
				if j == len(kids)-1 {
					b, next = last, "    "
				}

				h := k.Help
				if len(k.Aliases) > 0 {
					h += " (alias: " + strings.Join(k.Aliases, ", ") + ")"
				}

				left = append(left, indent+b+usage(k, len(k.Path)-1))
				help = append(help, h)

				walk(k, indent+next)
			}
		}
		walk(p.root, "")

		width := 0
		for _, l := range left {
			width = max(width, utf8.RuneCountInString(l))
		}

		for j, l := range left {
			pad := strings.Repeat(" ", width+3-utf8.RuneCountInString(l))
			out[i] = append(out[i], strings.TrimRight(l+pad+help[j], " "))
		}
	}

	return out
}

// paths names commands by their paths, in backquotes.
func paths(cmds []*cmdline.Info) string {
	names := make([]string, len(cmds))
	for i, c := range cmds {
		names[i] = "`" + strings.Join(c.Path, " ") + "`"
	}

	return strings.Join(names, ", ")
}

func (t *Tree) reference() string {
	p := t.docPage()

	var b strings.Builder

	fmt.Fprintf(
		&b,
		"<!-- Generated from the command specs by `%s`; do not edit. -->\n\n",
		t.prog.Doc.Reference,
	)
	b.WriteString("# Command line reference\n\n")
	b.WriteString("!!! note \"Generated page\"\n\n")
	fmt.Fprintf(
		&b,
		"    This page is generated from the command specs in `%s` by `%s`.\n",
		t.prog.Doc.Source,
		t.prog.Doc.Reference,
	)
	fmt.Fprintf(
		&b,
		"    Edit the specs, not this page. `man %s` shows the same.\n\n",
		t.name,
	)
	b.WriteString("## Command tree\n\n")

	for i, lines := range t.trees(p, false) {
		fmt.Fprintf(&b, "### %s\n\n", p.sections[i].heading)

		if n := p.sections[i].note; n != "" {
			fmt.Fprintf(&b, "%s\n\n", n)
		}

		fence(&b, "text", lines)
	}

	b.WriteString("## Global flags\n\n")
	mdTable(&b, []string{"Flag", "Short", "On"}, p.flags, func(r [3]string) []string {
		if r[1] != "" {
			r[1] = "`" + r[1] + "`"
		}

		return []string{"`" + r[0] + "`", r[1], r[2]}
	})

	b.WriteString(
		"## Short flags\n\n",
	)
	b.WriteString(
		"A short flag has one meaning in the whole CLI. Every other flag is long only.\n\n",
	)
	mdTable(
		&b,
		[]string{"Short", "Long", "On"},
		p.shorts,
		func(r [3]string) []string {
			return []string{"`" + r[0] + "`", "`" + r[1] + "`", r[2]}
		},
	)

	b.WriteString("## Aliases\n\n")
	mdTable(
		&b,
		[]string{"Alias", "Means", "On"},
		p.aliases,
		func(r [3]string) []string { return r[:] },
	)

	b.WriteString("## Commands\n\n")

	for _, c := range p.commands {
		mdCommand(&b, c)
	}

	return strings.TrimSuffix(b.String(), "\n")
}

// mdCommand writes the section of one command: its long text, then its
// usage, examples, flags and columns, each under a heading of its own.
func mdCommand(w io.Writer, c pageCommand) {
	fmt.Fprintf(w, "### %s\n\n", c.path)

	// An anchor of its own: a numbered one moves when a command is added.
	part := func(name string) {
		fmt.Fprintf(
			w,
			"#### %s { #%s-%s }\n\n",
			name,
			strings.ReplaceAll(c.path, " ", "-"),
			strings.ToLower(name),
		)
	}

	for _, run := range c.long {
		if indented(run[0]) {
			fence(w, "text", dedent(run))
		} else {
			fmt.Fprintf(w, "%s\n\n", mdText(strings.Join(run, " ")))
		}
	}

	part("Usage")
	fence(w, "text", []string{c.usage})

	for _, a := range c.args {
		fmt.Fprintf(w, "%s\n\n", mdText(a))
	}

	if len(c.aliases) > 0 {
		fmt.Fprintf(w, "Aliases: %s\n\n", code(c.aliases))
	}

	if len(c.examples) > 0 {
		part("Examples")
		fence(w, "shell", c.examples)
	}

	if len(c.flags) > 0 {
		part("Flags")
		mdTable(
			w,
			[]string{"Flag", "Short", "Value", "Default", "Description"},
			c.flags,
			func(f pageFlag) []string {
				return []string{
					code([]string{f.long}), code([]string{f.short}),
					f.value, code([]string{f.def}), mdCell(f.help),
				}
			},
		)
	}

	if len(c.columns) > 0 {
		part("Columns")
		mdTable(
			w,
			[]string{"Column", "Field", "Kind", "Default", "Description"},
			c.columns,
			func(ci table.ColumnInfo) []string {
				return []string{
					code([]string{ci.Name}),
					code([]string{ci.Field}),
					string(
						ci.Kind,
					),
					map[bool]string{true: "yes", false: "no"}[ci.Default],
					mdCell(ci.Help),
				}
			},
		)
	}
}

// fence writes lines as a fenced block of lang.
func fence(w io.Writer, lang string, lines []string) {
	fmt.Fprintf(w, "```%s\n%s\n```\n\n", lang, strings.Join(lines, "\n"))
}

// dedent drops the indentation that lines share.
func dedent(lines []string) []string {
	cut := -1

	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}

		n := len(l) - len(strings.TrimLeft(l, " \t"))
		if cut < 0 || n < cut {
			cut = n
		}
	}

	out := make([]string, len(lines))
	for i, l := range lines {
		out[i] = l[min(max(cut, 0), len(l)):]
	}

	return out
}

// code writes each word as code, joined by commas; "" for none.
func code(words []string) string {
	var quoted []string

	for _, w := range words {
		if w != "" {
			quoted = append(quoted, "`"+w+"`")
		}
	}

	return strings.Join(quoted, ", ")
}

// mdText is text as Markdown that shows it as written. A word that
// Markdown would read, or that names a flag, a key, a variable or an
// argument, is code: one with a character of emphasis, a tag, a link or an
// escape, or that starts with - or +. The quotes and punctuation around it
// stay text. An escaped backquote and a start that would be a heading are
// the rest; mdformat leaves all of these as they are.
func mdText(text string) string {
	words := strings.Split(text, " ")

	for i, w := range words {
		if strings.Contains(w, "`") {
			words[i] = strings.ReplaceAll(w, "`", "\\`")

			continue
		}

		core := strings.TrimLeft(w, `("`)
		lead := w[:len(w)-len(core)]
		core = strings.TrimRight(core, `"),.;:`)
		trail := w[len(lead)+len(core):]

		if strings.ContainsAny(core, `<>[*_\`) ||
			strings.HasPrefix(core, "-") || strings.HasPrefix(core, "+") {
			words[i] = lead + "`" + core + "`" + trail
		}
	}

	text = strings.Join(words, " ")
	if strings.HasPrefix(text, "#") {
		text = `\` + text
	}

	return text
}

// mdCell is text escaped for a cell of a table.
func mdCell(text string) string {
	return strings.ReplaceAll(mdText(text), "|", `\|`)
}

// mdTable writes rows as a table, with each column as wide as its widest
// cell, as mdformat writes one.
func mdTable[R any](w io.Writer, head []string, rows []R, cells func(R) []string) {
	all := make([][]string, 0, 1+len(rows))

	all = append(all, head)
	for _, r := range rows {
		all = append(all, cells(r))
	}

	width := make([]int, len(head))

	for _, r := range all {
		for i, c := range r {
			width[i] = max(width[i], utf8.RuneCountInString(c), 3)
		}
	}

	line := func(r []string) {
		for i, c := range r {
			fmt.Fprintf(
				w,
				"| %s%s ",
				c,
				strings.Repeat(" ", width[i]-utf8.RuneCountInString(c)),
			)
		}

		fmt.Fprintln(w, "|")
	}

	line(all[0])

	for i := range width {
		fmt.Fprintf(w, "| %s ", strings.Repeat("-", width[i]))
	}

	fmt.Fprintln(w, "|")

	for _, r := range all[1:] {
		line(r)
	}

	fmt.Fprintln(w)
}

func (t *Tree) man() string {
	p := t.docPage()

	var b strings.Builder

	// No date: the page changes only with the specs, which a date would
	// not follow.
	fmt.Fprintf(
		&b,
		".\\\" Generated from the command specs by `%s`; do not edit.\n",
		t.prog.Doc.Man,
	)
	fmt.Fprintf(
		&b,
		".TH %s 1 \"\" \"%s\" \"User Commands\"\n",
		strings.ToUpper(t.name),
		t.name,
	)
	fmt.Fprintf(
		&b,
		".SH NAME\n%s\n",
		fill(t.name+" \\- "+roff(strings.TrimPrefix(t.short, t.name+" is "))),
	)
	fmt.Fprintf(
		&b,
		".SH SYNOPSIS\n.B %s\n.I command\n.RI [ flags ]\n",
		t.name,
	)
	b.WriteString(
		".SH DESCRIPTION\n",
	)
	b.WriteString(
		fill(
			"This page holds every command of "+t.name+": the tree, the flags that more than one command takes, and the help of each command.",
		) + "\n",
	)
	b.WriteString(
		".SH COMMANDS\n",
	)

	// ASCII branches: not every man runs preconv.
	for i, lines := range t.trees(p, true) {
		fmt.Fprintf(&b, ".SS \"%s\"\n", roff(p.sections[i].heading))

		if n := p.sections[i].note; n != "" {
			fmt.Fprintf(&b, "%s\n", fill(roff(n)))
		}

		noFill(&b, strings.Join(lines, "\n"))
	}

	b.WriteString(".SH GLOBAL FLAGS\n")

	for _, f := range p.flags {
		name := "\\-\\-" + strings.TrimPrefix(f[0], "--")
		if f[1] != "" {
			name = "\\-" + strings.TrimPrefix(f[1], "-") + ", " + name
		}

		fmt.Fprintf(&b, ".TP\n.B %s\n%s\n", name, fill("On "+roff(unquote(f[2]))+"."))
	}

	b.WriteString(
		".SH SHORT FLAGS\n" + fill(
			"A short flag has one meaning in the whole CLI. Every other flag is long only.",
		) + "\n",
	)

	for _, s := range p.shorts {
		on := s[2]
		if strings.HasPrefix(on, "see ") {
			on = "see GLOBAL FLAGS"
		}

		fmt.Fprintf(
			&b,
			".TP\n.B \\-%s\n%s\n",
			strings.TrimPrefix(s[0], "-"),
			fill(roff(s[1])+", on "+roff(unquote(on))+"."),
		)
	}

	b.WriteString(".SH ALIASES\n")

	for _, a := range p.aliases {
		fmt.Fprintf(
			&b,
			".TP\n.B %s\n%s\n",
			roff(unquote(a[0])),
			fill(roff(unquote(a[1]))+", on "+roff(unquote(a[2]))+"."),
		)
	}

	b.WriteString(".SH COMMAND HELP\n")

	for _, c := range p.commands {
		manCommand(&b, c)
	}

	b.WriteString(".SH SEE ALSO\n" + t.prog.Doc.SeeAlso + "\n")

	return b.String()
}

// manCommand writes the section of one command, in the order of the
// reference page.
func manCommand(w io.Writer, c pageCommand) {
	fmt.Fprintf(w, ".SS \"%s\"\n", roff(c.path))

	for i, run := range c.long {
		// .SS starts a paragraph of its own.
		if i > 0 {
			fmt.Fprintf(w, ".PP\n")
		}

		if indented(run[0]) {
			manBlock(w, dedent(run))
		} else {
			fmt.Fprintf(w, "%s\n", fill(roff(strings.Join(run, " "))))
		}
	}

	fmt.Fprintf(w, ".PP\n.B Usage\n")
	manBlock(w, []string{c.usage})

	for _, a := range c.args {
		fmt.Fprintf(w, ".PP\n%s\n", fill(roff(a)))
	}

	if len(c.aliases) > 0 {
		fmt.Fprintf(
			w,
			".PP\n%s\n",
			fill(roff("Aliases: "+strings.Join(c.aliases, ", "))),
		)
	}

	if len(c.examples) > 0 {
		fmt.Fprintf(w, ".PP\n.B Examples\n")
		manBlock(w, c.examples)
	}

	if len(c.flags) > 0 {
		fmt.Fprintf(w, ".PP\n.B Flags\n")
	}

	for _, f := range c.flags {
		name := `\fB` + roff(f.long) + `\fR`
		if f.short != "" {
			name = `\fB` + roff(f.short) + `\fR, ` + name
		}

		if f.value != "" {
			name += ` \fI` + f.value + `\fR`
		}

		help := f.help
		if f.def != "" {
			help += " (default " + f.def + ")"
		}

		fmt.Fprintf(w, ".TP\n%s\n%s\n", name, fill(roff(help)))
	}

	if len(c.columns) > 0 {
		fmt.Fprintf(w, ".PP\n.B Columns\n")
	}

	for _, ci := range c.columns {
		shown := "hidden"
		if ci.Default {
			shown = "shown"
		}

		fmt.Fprintf(
			w,
			".TP\n.B %s\n%s\n",
			roff(ci.Name),
			fill(
				roff(
					fmt.Sprintf(
						"%s. Field %s, kind %s, %s by default.",
						ci.Help,
						ci.Field,
						ci.Kind,
						shown,
					),
				),
			),
		)
	}
}

// manBlock writes lines indented, as written.
func manBlock(w io.Writer, lines []string) {
	fmt.Fprintf(w, ".RS 4\n")
	noFill(w, strings.Join(lines, "\n"))
	fmt.Fprintf(w, ".RE\n")
}

// noFill writes text as roff that keeps its lines and spaces.
func noFill(w io.Writer, text string) {
	fmt.Fprintf(w, ".nf\n%s\n.fi\n", roff(strings.TrimRight(text, "\n")))
}

// fill breaks text, which roff fills again, into lines of at most 80
// bytes, so a reader of the source sees whole lines. A line it starts
// with a word of roff's requests is kept text.
func fill(text string) string {
	var (
		lines []string
		line  string
	)

	for w := range strings.FieldsSeq(text) {
		if line != "" && len(line)+1+len(w) > 80 {
			lines = append(lines, line)
			line = ""
		}

		if line == "" && (strings.HasPrefix(w, ".") || strings.HasPrefix(w, "'")) {
			w = `\&` + w
		}

		line = strings.TrimPrefix(line+" "+w, " ")
	}

	return strings.Join(append(lines, line), "\n")
}

// roff escapes text for roff: a backslash, a dash, a quote and a backquote
// (groff prints both curly, which breaks a pasted example), and a line that
// would read as a request.
func roff(text string) string {
	text = strings.NewReplacer(`\`, `\e`, "-", `\-`, "'", `\(aq`, "`", `\(ga`).
		Replace(text)

	lines := strings.Split(text, "\n")
	for i, l := range lines {
		if strings.HasPrefix(l, ".") || strings.HasPrefix(l, "'") {
			lines[i] = `\&` + l
		}
	}

	return strings.Join(lines, "\n")
}

// unquote drops the backquotes and links of Markdown.
func unquote(s string) string {
	return strings.ReplaceAll(s, "`", "")
}
