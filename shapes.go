package portcullis

// The keywordless PII rules (credit card, IBAN, SSN) can't hide
// behind the Aho–Corasick keyword pre-filter, so without a cheap gate
// their expensive regexes would run over every clean input. Each
// shape below is a necessary condition for its rule to find a
// secret — it may show up in inputs the rule ultimately rejects, but
// it is never missing from an input the rule would accept — so clean
// prose (which has no long digit runs) skips the regex entirely.
type shapes uint8

const (
	// shapeCard gates the card rule: a card number has at least 13
	// digits (a 4-digit issuer group plus 9+ more) in a run where
	// consecutive digits are split by at most one of the separators
	// [cardExtent] allows: a byte of [-\s], or a CRLF.
	shapeCard shapes = 1 << iota
	// shapeSSN gates the SSN rule: its regex is 9 digits split by at
	// most single '-'/' ' separators.
	shapeSSN
	// shapeIBAN gates the IBAN rule on its mandatory country-code +
	// check-digit anchor: two ASCII letters immediately followed by
	// two ASCII digits.
	shapeIBAN

	allShapes = shapeCard | shapeSSN | shapeIBAN
)

// scanShapes reports every shape text contains, in a single pass.
// They all need a digit, so prose is skipped byte by byte without
// keeping any state and only the digit runs get a closer look.
func scanShapes(text string) (found shapes) {
	for i := 0; i < len(text); {
		for i < len(text) && !isASCIIDigit(text[i]) {
			i++
		}
		// text[i], if any, opens a digit run: the one place where
		// letters can sit right before digits.
		if i >= 2 && i+1 < len(text) && isASCIIDigit(text[i+1]) &&
			isASCIILetter(text[i-1]) && isASCIILetter(text[i-2]) {
			found |= shapeIBAN
		}
		// Count the digits that at most one separator splits from
		// the previous one. '-' and ' ' separate for both rules; the
		// rest of ASCII whitespace, and a CRLF as a whole, only does
		// for cards, so it starts the SSN count over.
		card, ssn := 0, 0
		for i < len(text) && isASCIIDigit(text[i]) {
			card++
			ssn++
			if card >= 13 {
				found |= shapeCard
			}
			if ssn >= 9 {
				found |= shapeSSN
			}
			i++
			if i < len(text) {
				switch text[i] {
				case '-', ' ':
					i++
				case '\t', '\n', '\r', '\v', '\f':
					ssn = 0
					if text[i] == '\r' && i+1 < len(text) && text[i+1] == '\n' {
						i++
					}
					i++
				}
			}
		}
		if found == allShapes {
			break
		}
	}
	return found
}

// lazyShapes runs [scanShapes] over an input at most once, and only
// if a keywordless rule is reached at all: [Contains] often returns
// on a keyworded rule before that.
type lazyShapes struct {
	scanned bool
	found   shapes
}

func (l *lazyShapes) has(text string, shape shapes) bool {
	if !l.scanned {
		l.found, l.scanned = scanShapes(text), true
	}
	return l.found&shape != 0
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isASCIILetter(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

func isASCIIAlnum(c byte) bool {
	return isASCIIDigit(c) || isASCIILetter(c)
}

// isWordByte reports whether c is a word character, as `\b` has it.
func isWordByte(c byte) bool {
	return isASCIIAlnum(c) || c == '_'
}
