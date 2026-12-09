package command

import (
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/juanfont/headscale/cmdline"
	"github.com/juanfont/headscale/cmdline/script"
	"github.com/juanfont/headscale/cmdline/table"
)

// Words is a fixed set of words, for [OneOf].
type Words interface{ Words() []string }

// OneOf is a word of W: Tab offers W's words, and any other word is a
// mistake of the line.
type OneOf[W Words] string

func (o *OneOf[W]) UnmarshalText(b []byte) error {
	var w W

	words := w.Words()
	if !slices.Contains(words, string(b)) {
		//nolint:err113 // the words are W's
		return errors.New("it is one of " + strings.Join(words, ", "))
	}

	*o = OneOf[W](b)

	return nil
}

func (OneOf[W]) Complete(_ *cmdline.Line, prefix string) ([]string, cmdline.Directive) {
	var w W

	return cmdline.Words(prefix, w.Words()...), cmdline.NoFiles
}

// Shells are the shells that [Script] writes for.
type Shells struct{}

func (Shells) Words() []string { return []string{"bash", "zsh", "fish", "powershell"} }

// Script writes the completion script of shell for the program: cobra's
// scripts, which call the hidden entry point that [Run] answers.
func Script(w io.Writer, shell OneOf[Shells], program string) error {
	return script.Write(w, string(shell), program)
}

// NowNever are the words of a node's expiry: now, which expires the node
// at the server's clock, and never.
type NowNever struct{}

func (NowNever) Words() []string { return []string{"now", "never"} }

// NoWords are the words of an expiry that takes a time alone, a key's:
// never and now are words it refuses, with the rule that it breaks.
type NoWords struct{}

func (NoWords) Words() []string { return nil }

// Noun is what must expire. shortcut: every expiry with no words is a
// key's; another thing that must expire gets a W of its own with its noun.
func (NoWords) Noun() string { return "key" }

// mustExpireError is now or never given to an expiry that takes neither: the
// sentence names the rule and what to give, so it is the whole error.
type mustExpireError struct{ noun string }

func (e *mustExpireError) Error() string {
	return "a " + e.noun + " must have an expiry: a time, a date or a duration such as 90d."
}

// Expiry is the value of an expiry flag, read by the one time parser of
// the CLI: a time, a date at midnight where the reader is, a duration from now, or one of
// the words of W. The command declares with W what it takes: a node takes
// now and never; a type W with no words takes a time alone, and a word is
// a mistake of the line. A default is the flag's default tag, such as
// default:"1h".
type Expiry[W Words] struct {
	word string
	in   time.Duration
	at   time.Time
	day  bool
}

var errZero = errors.New("a duration from now is longer than 0")

func (e *Expiry[W]) UnmarshalText(b []byte) error {
	var w W

	s := string(b)
	if slices.Contains(w.Words(), s) {
		*e = Expiry[W]{word: s}

		return nil
	}

	if n, ok := any(w).(interface{ Noun() string }); ok &&
		slices.Contains(NowNever{}.Words(), s) {
		return &mustExpireError{n.Noun()}
	}

	d, t, ahead, err := table.ReadTime(s)

	switch {
	case errors.Is(err, table.ErrTooLong):
		return err
	case err != nil:
		//nolint:err113 // the words are W's
		return errors.New(
			"it is " + oneOf(
				append(
					[]string{"a time", "a date", "a duration such as 90d"},
					w.Words()...),
			),
		)
	case ahead && d == 0:
		return errZero
	case ahead:
		*e = Expiry[W]{in: d}
	default:
		*e = Expiry[W]{at: t, day: table.Day(s)}
	}

	return nil
}

// oneOf is "a, b or c".
func oneOf(words []string) string {
	if len(words) == 1 {
		return words[0]
	}

	return strings.Join(words[:len(words)-1], ", ") + " or " + words[len(words)-1]
}

// Word is the word that was given, such as now; "" for a time.
func (e Expiry[W]) Word() string { return e.word }

// At is the time of the expiry for a command that runs at now: a duration
// counts from now, and a date is midnight in the zone of now. The zero
// time for a word.
func (e Expiry[W]) At(now time.Time) time.Time {
	switch {
	case e.word != "":
		return time.Time{}
	case e.in > 0:
		return now.Add(e.in)
	case e.day:
		return table.Midnight(e.at, now)
	}

	return e.at
}
