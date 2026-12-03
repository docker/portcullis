package portcullis

import (
	"regexp"
	"strings"
	"sync"
)

// compiledMatch is what [compiledRule.compile] yields: the rule's
// regex, the index of its `secret` subgroup (-1 without one) and its
// optional extent and validator.
type compiledMatch struct {
	re        *regexp.Regexp
	secretIdx int
	extent    func(string) int
	validator func(string) bool
}

// span returns the [start, end) byte offsets of the secret that m, a
// match of the rule's regex in text, stands for: those [redactSpan]
// gives, unless the rule has an extent to tell where the secret ends.
// The span is empty when there is no secret.
func (c *compiledMatch) span(text string, m []int) (start, end int) {
	start, end = redactSpan(m, c.secretIdx)
	if c.extent != nil {
		end = start + c.extent(text[start:])
	}
	return start, end
}

// accepts reports whether value, a span matched by the rule's regex,
// is a secret: it has to pass the rule's validator, and it must not
// be the [Marker] itself, which broad classes such as a
// connection-string password match in already-redacted text.
func (c *compiledMatch) accepts(value string) bool {
	return value != Marker && (c.validator == nil || c.validator(value))
}

// isSecret reports whether m, a match of the rule's regex in text,
// stands for a secret.
func (c *compiledMatch) isSecret(text string, m []int) bool {
	start, end := c.span(text, m)
	return end > start && c.accepts(text[start:end])
}

// compiledRule is the runtime form of a [rule]: its keywords are
// folded into a [kwMask] over the catalogue's shared keyword index,
// and its regex is compiled lazily, the first time an input gets
// past the rule's gate. An input with no keyword and no PII shape —
// the overwhelmingly common case — runs no expression at all: the
// keyworded secret rules stay behind the AC pre-filter and the
// keywordless PII ones behind their [rule.shape].
//
// caseSensitive, when true, requires the post-filter step (see
// [compiledRule.passes]) to find at least one of [csKW] verbatim
// in the original-case input — not the case-folded form the AC
// already matched. This avoids running the regex on every file
// that happens to contain a folded form of a CS keyword (e.g. the
// English bigrams `mt`/`nd`/`od` for Discord, `sk` for Twilio).
type compiledRule struct {
	kwBits        kwMask
	caseSensitive bool
	csKW          []string
	shape         shapes
	compile       func() compiledMatch // memoised
}

// passes returns true when the rule should run its regex against
// text: keywordless rules run whenever the input has their cheap
// [rule.shape] (a necessary condition for the regex to match, so
// clean prose skips the expensive expression); otherwise
// the AC pre-filter must have matched, and — for case-sensitive
// rules — at least one keyword must appear in the original input
// without the case-fold. The post-filter cost is one
// [strings.Contains] per CS keyword, two orders of magnitude
// cheaper than running the rule's regex over the whole file.
func (r *compiledRule) passes(found kwMask, seen *lazyShapes, text string) bool {
	if r.kwBits.empty() {
		return r.shape == 0 || seen.has(text, r.shape)
	}
	if !found.overlaps(r.kwBits) {
		return false
	}
	if !r.caseSensitive {
		return true
	}
	for _, k := range r.csKW {
		if strings.Contains(text, k) {
			return true
		}
	}
	return false
}

// ruleSet bundles the runtime catalogue with the Aho–Corasick
// pre-filter built from its (de-duplicated) keyword set and records
// whether any rules intentionally bypass that pre-filter. They live
// behind a single [sync.OnceValue] so neither piece of state is
// constructed until the first scan that actually needs it; per-rule
// regex compilation is further deferred via
// [compiledRule.compile].
type ruleSet struct {
	rules        []compiledRule
	ac           *acAutomaton
	hasAlwaysRun bool
}

var compiledRuleSet = sync.OnceValue(func() *ruleSet {
	src := rules()

	// Assign an index to every distinct (lower-cased) keyword. Rules
	// share keywords like "discord" or "bitbucket" — deduplication
	// means the AC scans for them once and each rule's bitset refers
	// to the shared slot.
	kwIdx := make(map[string]int)
	var uniq []string
	for _, r := range src {
		for _, k := range r.keywords {
			lk := strings.ToLower(k)
			if _, ok := kwIdx[lk]; !ok {
				kwIdx[lk] = len(uniq)
				uniq = append(uniq, lk)
			}
		}
	}

	rules := make([]compiledRule, len(src))
	hasAlwaysRun := false
	for i, r := range src {
		var bits kwMask
		if len(r.keywords) == 0 {
			hasAlwaysRun = true
		}
		for _, k := range r.keywords {
			bits.set(kwIdx[strings.ToLower(k)])
		}
		expr := r.expression // bind for the closure below
		extent, validator := r.extent, r.validator
		rules[i] = compiledRule{
			kwBits:        bits,
			caseSensitive: r.caseSensitive,
			csKW:          r.keywords,
			shape:         r.shape,
			compile: sync.OnceValue(func() compiledMatch {
				re := regexp.MustCompile(expr)
				return compiledMatch{re: re, secretIdx: re.SubexpIndex("secret"), extent: extent, validator: validator}
			}),
		}
	}
	return &ruleSet{rules: rules, ac: buildAhoCorasick(uniq), hasAlwaysRun: hasAlwaysRun}
})
