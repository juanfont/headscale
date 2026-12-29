package integrationutil

import "strings"

// crashMarks are what a crash prints: the Go runtime ("panic: ", "fatal
// error: "), the race detector, chi's Recoverer without a logger (" panic: "),
// net/http's recover and Headscale's request logger for a recovered handler.
// The bare word "panic" also matches a random key or token in a log.
var crashMarks = []string{
	"panic: ",
	"fatal error: ",
	"WARNING: DATA RACE",
	"http: panic serving",
	"http handler panic",
}

// CrashIn returns the first crash mark found in log, or "".
func CrashIn(log string) string {
	for _, m := range crashMarks {
		if strings.Contains(log, m) {
			return m
		}
	}

	return ""
}
