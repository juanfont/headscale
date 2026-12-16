// Package fixture holds the forms TestLiteralFormFixtures reads.
package fixture

type pair struct{ a, b int }

type byName map[string]pair

const (
	x = "x"
	y = "y"
)

// A struct's fields by name take each their own form.
var _ = struct{ p, q pair }{
	p: pair{1, 2},
	q: pair{
		a: 3,
		b: 4,
	},
}

// A named map with identifier keys is a list, not a struct.
var _ = byName{ // break
	x: {1, 2},
	y: {
		a: 3,
		b: 4,
	},
}

// The same, its type left out as an element of a list.
var _ = []byName{
	{ // break
		x: {1, 2},
		y: {
			a: 3,
			b: 4,
		},
	},
}

// Two expanded rows that share a "}, {" line.
var _ = []pair{
	{
		a: 1,
		b: 2,
	}, { // break
		a: 3,
		b: 4,
	},
}

// Every row expanded, each on lines of its own.
var _ = []pair{
	{
		a: 1,
		b: 2,
	},
	{
		a: 3,
		b: 4,
	},
}

// Every row on one line.
var _ = []pair{{1, 2}, {3, 4}}
