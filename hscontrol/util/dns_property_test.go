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

// TestRapidUsernameDigits: a decimal digit of any script may follow the
// initial letter, never be it.
func TestRapidUsernameDigits(t *testing.T) {
	digit := rapid.RuneFrom(nil, unicode.Nd)

	rapid.Check(t, func(rt *rapid.T) {
		initial := string(letter().Draw(rt, "letter"))
		digits := string(rapid.SliceOfN(digit, 1, 8).Draw(rt, "decimal digits"))

		err := ValidateUsername(digits + initial)
		rt.Logf("digit first %q: %v", digits+initial, err)

		if !errors.Is(err, ErrUsernameMustStartLetter) {
			rt.Fatal("a digit first is not refused as an initial")
		}

		err = ValidateUsername(initial + digits)
		rt.Logf("letter first %q: %v", initial+digits, err)

		if err != nil {
			rt.Fatal("digits after a letter are refused")
		}
	})
}
