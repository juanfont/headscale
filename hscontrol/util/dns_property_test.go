package util

import (
	"errors"
	"strconv"
	"testing"
	"unicode"

	"pgregory.net/rapid"
)

// letter draws a letter of any script; the seeds cover each UTF-8 width.
func letter() *rapid.Generator[rune] {
	return rapid.RuneFrom([]rune("aÅש李𐐀"), unicode.Letter) //nolint:gosmopolitan
}

// TestRapidUsernameLetters: letters of any script make a name from two of
// them on; one is too short, however many bytes it takes.
func TestRapidUsernameLetters(t *testing.T) {
	for _, size := range []int{1, 2, 4} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			rapid.Check(t, func(rt *rapid.T) {
				name := string(rapid.SliceOfN(letter(), size, size).Draw(rt, "letters"))

				err := ValidateUsername(name)
				rt.Logf("name %q: %v", name, err)

				if size == 1 && !errors.Is(err, ErrUsernameTooShort) {
					rt.Fatal("one letter is not too short")
				}

				if size > 1 && err != nil {
					rt.Fatal("letters are refused")
				}
			})
		})
	}
}

// TestRapidUsernameDigits: a decimal digit of any script may stand before or
// after a letter, first included.
func TestRapidUsernameDigits(t *testing.T) {
	digit := rapid.RuneFrom(nil, unicode.Nd)

	rapid.Check(t, func(rt *rapid.T) {
		someLetter := string(letter().Draw(rt, "letter"))
		digits := string(rapid.SliceOfN(digit, 1, 8).Draw(rt, "decimal digits"))

		for _, name := range []string{digits + someLetter, someLetter + digits} {
			err := ValidateUsername(name)
			rt.Logf("name %q: %v", name, err)

			if err != nil {
				rt.Fatal("a name of digits and a letter is refused")
			}
		}
	})
}

// TestRapidUsernameSymbolInitial: '-', '.', '_' and '@' may follow the
// initial, never be it.
func TestRapidUsernameSymbolInitial(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		symbol := string(rapid.SampledFrom([]rune("-._@")).Draw(rt, "symbol"))
		initial := string(letter().Draw(rt, "letter"))

		err := ValidateUsername(symbol + initial)
		rt.Logf("symbol first %q: %v", symbol+initial, err)

		if !errors.Is(err, ErrUsernameMustStartLetterOrDigit) {
			rt.Fatal("a symbol first is not refused as an initial")
		}

		err = ValidateUsername(initial + symbol + initial)
		rt.Logf("symbol inside %q: %v", initial+symbol+initial, err)

		if err != nil {
			rt.Fatal("a symbol after the initial is refused")
		}
	})
}
