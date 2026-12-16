package wrapform

import (
	"strings"
)

// edit replaces src[off:end] with text. Fixes only add or drop line breaks,
// spaces and trailing commas; golangci-lint's formatters then indent.
type edit struct {
	off, end int
	text     string
}

// isSpace reports a byte between tokens that carries no meaning.
func isSpace(b byte) bool { return b == ' ' || b == '\t' || b == '\n' || b == '\r' }

// breakBefore puts the token at off on a line of its own.
func breakBefore(src []byte, off int) (edit, bool) {
	start := off
	for start > 0 && isSpace(src[start-1]) {
		start--
	}

	if strings.Contains(string(src[start:off]), "\n") {
		return edit{}, false
	}

	return edit{off: start, end: off, text: "\n"}, true
}

// breakAfterLast ends the last element at end with a comma and a line break
// before the closing token at closeOff, as gofmt wants for split lists.
func breakAfterLast(src []byte, end, closeOff int) (edit, bool) {
	gap := string(src[end:closeOff])
	if strings.Trim(gap, " \t\r\n,") != "" {
		return edit{}, false
	}

	if strings.Contains(gap, "\n") {
		return edit{}, false
	}

	return edit{off: end, end: closeOff, text: ",\n"}, true
}

// joinGap is the text between two elements of a joined list: only space
// and the separating comma may be there.
func joinGap(src []byte, off, end int, text string) (edit, bool) {
	if strings.Trim(string(src[off:end]), " \t\r\n,") != "" {
		return edit{}, false
	}

	return edit{off: off, end: end, text: text}, true
}
