package fsident

import (
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount // 588
	hangulSCount = hangulLCount * hangulNCount // 11172
)

// ToNFD converts s into Unicode Normalization Form D (canonical decomposition
// followed by the Unicode Canonical Ordering Algorithm). Pure ASCII strings are
// returned as-is with zero allocations.
func ToNFD(s string) string {
	if isASCII(s) || !utf8.ValidString(s) {
		return s
	}
	var runes []rune
	for _, r := range s {
		if r < 0x80 {
			runes = append(runes, r)
			continue
		}
		if r >= hangulSBase && r < hangulSBase+hangulSCount {
			sIdx := r - hangulSBase
			l := hangulLBase + sIdx/hangulNCount
			v := hangulVBase + (sIdx%hangulNCount)/hangulTCount
			t := hangulTBase + sIdx%hangulTCount
			runes = append(runes, l, v)
			if t != hangulTBase {
				runes = append(runes, t)
			}
			continue
		}
		if decomp, ok := lookupNFD(r); ok {
			for _, dr := range decomp {
				runes = append(runes, dr)
			}
			continue
		}
		runes = append(runes, r)
	}
	canonicalOrderRunes(runes)
	var b strings.Builder
	b.Grow(len(runes) * 2)
	for _, r := range runes {
		b.WriteRune(r)
	}
	out := b.String()
	if out == s {
		return s
	}
	return out
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func lookupNFD(r rune) (string, bool) {
	idx := sort.Search(len(unicodeNFD), func(i int) bool {
		return unicodeNFD[i].r >= r
	})
	if idx < len(unicodeNFD) && unicodeNFD[idx].r == r {
		return unicodeNFD[idx].val, true
	}
	return "", false
}

func lookupCCC(r rune) uint8 {
	if r < 0x0300 {
		return 0
	}
	idx := sort.Search(len(unicodeCCC), func(i int) bool {
		return unicodeCCC[i].r >= r
	})
	if idx < len(unicodeCCC) && unicodeCCC[idx].r == r {
		return unicodeCCC[idx].ccc
	}
	return 0
}

// canonicalOrderRunes applies the Unicode Canonical Ordering Algorithm in-place:
// adjacent characters with non-zero Canonical Combining Class (CCC) are stably
// ordered by ascending CCC value without reordering across starter boundaries (CCC == 0).
func canonicalOrderRunes(runes []rune) {
	n := len(runes)
	i := 0
	for i < n {
		c := lookupCCC(runes[i])
		if c == 0 {
			i++
			continue
		}
		j := i + 1
		for j < n && lookupCCC(runes[j]) != 0 {
			j++
		}
		if j-i > 1 {
			// Insertion sort preserves relative order of equal CCC marks.
			for p := i + 1; p < j; p++ {
				curR := runes[p]
				curC := lookupCCC(curR)
				q := p - 1
				for q >= i && lookupCCC(runes[q]) > curC {
					runes[q+1] = runes[q]
					q--
				}
				runes[q+1] = curR
			}
		}
		i = j
	}
}
