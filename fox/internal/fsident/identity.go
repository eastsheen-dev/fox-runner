// Package fsident provides unified, filesystem-aware canonical path and
// physical file identity resolution shared across FileSink, schema_drift
// transactional baselines, and foxgen har2ir CLI output checks.
package fsident

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"
)

// Traits describes how an existing filesystem directory equates entry names.
type Traits struct {
	CaseInsensitive bool
	NormInsensitive bool
}

type cachedDirTraits struct {
	traits     Traits
	caseProbed bool
	normProbed bool
}

var dirTraitsCache sync.Map // cleanRealDir string -> cachedDirTraits

func toggleFirstCasedLetter(s string) (string, bool) {
	for i, r := range s {
		var alt rune
		switch {
		case r >= 'a' && r <= 'z':
			alt = r - 'a' + 'A'
		case r >= 'A' && r <= 'Z':
			alt = r - 'A' + 'a'
		default:
			if up := unicode.ToUpper(r); up != r {
				alt = up
			} else if lo := unicode.ToLower(r); lo != r {
				alt = lo
			} else if sf := unicode.SimpleFold(r); sf != r {
				alt = sf
			} else {
				continue
			}
		}
		return s[:i] + string(alt) + s[i+len(string(r)):], true
	}
	return "", false
}

// DirTraits probes whether realDir resides on a case-insensitive and/or Unicode
// normalization-insensitive filesystem using read-only Lstat + os.SameFile checks
// (creating zero temporary files and never crossing mount/device boundaries).
func DirTraits(realDir string) Traits {
	cleaned := filepath.Clean(realDir)
	tr := Traits{
		CaseInsensitive: runtime.GOOS == "windows",
		// macOS APFS and HFS+ (both case-insensitive and case-sensitive variants)
		// equate canonically equivalent Unicode NFC/NFD directory entries.
		NormInsensitive: runtime.GOOS == "darwin",
	}
	caseProbed := false
	normProbed := false
	if cached, ok := dirTraitsCache.Load(cleaned); ok {
		ct := cached.(cachedDirTraits)
		tr = ct.traits
		caseProbed = ct.caseProbed
		normProbed = ct.normProbed
		if caseProbed && normProbed {
			return tr
		}
	}
	baseInfo, baseErr := os.Lstat(cleaned)
	if baseErr != nil {
		return tr
	}

	// 1. Prefer probing entries directly inside cleaned on its own mount.
	if entries, rErr := os.ReadDir(cleaned); rErr == nil {
		for _, ent := range entries {
			name := ent.Name()
			if !caseProbed {
				if toggled, ok := toggleFirstCasedLetter(name); ok {
					p1 := filepath.Join(cleaned, name)
					p2 := filepath.Join(cleaned, toggled)
					i1, e1 := os.Lstat(p1)
					i2, e2 := os.Lstat(p2)
					if e1 == nil {
						tr.CaseInsensitive = e2 == nil && os.SameFile(i1, i2)
						caseProbed = true
					}
				}
			}
			if !normProbed {
				if nfd := ToNFD(name); nfd != name {
					p1 := filepath.Join(cleaned, name)
					p2 := filepath.Join(cleaned, nfd)
					i1, e1 := os.Lstat(p1)
					i2, e2 := os.Lstat(p2)
					if e1 == nil {
						tr.NormInsensitive = e2 == nil && os.SameFile(i1, i2)
						normProbed = true
					}
				}
			}
			if caseProbed && normProbed {
				break
			}
		}
	}

	// 2. Walk same-device ancestors if cleaned had no suitable entry to probe.
	if !caseProbed || !normProbed {
		for cur := cleaned; cur != "/" && cur != "." && filepath.Dir(cur) != cur; cur = filepath.Dir(cur) {
			parent := filepath.Dir(cur)
			parentInfo, pErr := os.Lstat(parent)
			if pErr != nil || !sameDevice(baseInfo, parentInfo) {
				break
			}
			name := filepath.Base(cur)
			infoOrig, e1 := os.Lstat(cur)
			if e1 != nil {
				break
			}
			if !caseProbed {
				if toggled, ok := toggleFirstCasedLetter(name); ok {
					altPath := filepath.Join(parent, toggled)
					infoAlt, e2 := os.Lstat(altPath)
					tr.CaseInsensitive = e2 == nil && os.SameFile(infoOrig, infoAlt)
					caseProbed = true
				}
			}
			if !normProbed {
				if nfd := ToNFD(name); nfd != name {
					altPath := filepath.Join(parent, nfd)
					infoAlt, e2 := os.Lstat(altPath)
					tr.NormInsensitive = e2 == nil && os.SameFile(infoOrig, infoAlt)
					normProbed = true
				}
			}
			if caseProbed && normProbed {
				break
			}
		}
	}

	if caseProbed || normProbed {
		dirTraitsCache.Store(cleaned, cachedDirTraits{
			traits:     tr,
			caseProbed: caseProbed,
			normProbed: normProbed,
		})
	}
	return tr
}

// caseFoldRune maps r to the deterministic canonical representative of its
// Unicode SimpleFold equivalence cycle (the smallest lowercase rune in the
// cycle, or the smallest rune if none is categorized as lowercase). Unlike
// strings.ToLower, this unifies multi-way case-insensitive filesystem aliases
// such as Greek {'Σ', 'σ', 'ς'}, Latin {'S', 's', 'ſ'}, and Kelvin {'K', 'k', 'K'}.
func caseFoldRune(r rune) rune {
	if r < utf8.RuneSelf {
		if r >= 'A' && r <= 'Z' {
			return r + ('a' - 'A')
		}
		return r
	}
	next := unicode.SimpleFold(r)
	if next == r {
		return r
	}
	bestLower := rune(-1)
	minAny := r
	for cur := r; ; {
		if unicode.IsLower(cur) && (bestLower < 0 || cur < bestLower) {
			bestLower = cur
		}
		if cur < minAny {
			minAny = cur
		}
		cur = unicode.SimpleFold(cur)
		if cur == r {
			break
		}
	}
	if bestLower >= 0 {
		return bestLower
	}
	return minAny
}

func caseFoldString(s string) string {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= utf8.RuneSelf || (c >= 'A' && c <= 'Z') {
			var b strings.Builder
			b.Grow(len(s))
			b.WriteString(s[:i])
			for _, r := range s[i:] {
				b.WriteRune(caseFoldRune(r))
			}
			return b.String()
		}
	}
	return s
}

// FoldSegment canonicalizes a single directory or filename component according
// to its parent directory's filesystem equivalence traits.
func FoldSegment(seg string, tr Traits) string {
	if seg == "" || seg == "." || seg == ".." {
		return seg
	}
	out := seg
	if tr.NormInsensitive {
		out = ToNFD(out)
	}
	if tr.CaseInsensitive {
		out = caseFoldString(out)
		if tr.NormInsensitive {
			out = ToNFD(out)
		}
	}
	return out
}

// CanonicalPath returns a stable, filesystem-equivalence-folded canonical path
// for rawPath. Every existing directory segment AND every not-yet-created child
// segment is folded with the exact same per-directory rules (symlink resolution
// including dangling symlinks, case-folding on case-insensitive mounts, and
// Unicode NFD canonical decomposition on normalization-insensitive mounts),
// guaranteeing identical identity keys before and after directory/file creation.
func CanonicalPath(rawPath string) string {
	if rawPath == "" || rawPath == "-" {
		return ""
	}
	abs, err := filepath.Abs(rawPath)
	if err != nil {
		abs = filepath.Clean(rawPath)
	}
	realExist, tail := resolveExistingPrefix(abs)
	if realExist == "" {
		return filepath.Clean(abs)
	}

	vol := filepath.VolumeName(realExist)
	rest := realExist[len(vol):]
	sep := string(filepath.Separator)
	trimmedRest := strings.TrimPrefix(rest, sep)

	rootPhys := vol + sep
	rootCanon := vol + sep
	if vol != "" {
		rootCanon = strings.ToUpper(vol) + sep
	}

	var existSegs []string
	if trimmedRest != "" && trimmedRest != "." {
		existSegs = strings.Split(trimmedRest, sep)
	}

	physCur := rootPhys
	canonCur := rootCanon
	for _, seg := range existSegs {
		if seg == "" || seg == "." {
			continue
		}
		tr := DirTraits(physCur)
		if !tr.NormInsensitive {
			if nfd := ToNFD(seg); nfd != seg {
				p1 := filepath.Join(physCur, seg)
				p2 := filepath.Join(physCur, nfd)
				i1, e1 := os.Lstat(p1)
				i2, e2 := os.Lstat(p2)
				if e1 == nil && e2 == nil && os.SameFile(i1, i2) {
					tr.NormInsensitive = true
					dirTraitsCache.Store(filepath.Clean(physCur), cachedDirTraits{
						traits:     tr,
						caseProbed: true,
						normProbed: true,
					})
				}
			}
		}
		canonCur = filepath.Join(canonCur, FoldSegment(seg, tr))
		physCur = filepath.Join(physCur, seg)
	}

	if len(tail) > 0 {
		anchorDir := physCur
		if info, sErr := os.Stat(physCur); sErr == nil && !info.IsDir() {
			anchorDir = filepath.Dir(physCur)
		}
		tailTraits := DirTraits(anchorDir)
		for _, seg := range tail {
			if seg == "" || seg == "." {
				continue
			}
			canonCur = filepath.Join(canonCur, FoldSegment(seg, tailTraits))
		}
	}
	return filepath.Clean(canonCur)
}

// resolveExistingPrefix resolves symlinks (including dangling leaf or
// intermediate symlinks, bounded to 32 hops) and splits absPath into the
// deepest existing symlink-free directory/file prefix and any non-existent
// trailing segments in top-down order.
func resolveExistingPrefix(absPath string) (realExist string, tail []string) {
	target := filepath.Clean(absPath)
	for hop := 0; hop < 32; hop++ {
		cur := target
		var revTail []string
		advancedViaDangling := false

		for {
			info, lErr := os.Lstat(cur)
			if lErr == nil {
				if realCur, eErr := filepath.EvalSymlinks(cur); eErr == nil && realCur != "" {
					outTail := make([]string, len(revTail))
					for i := range revTail {
						outTail[i] = revTail[len(revTail)-1-i]
					}
					return filepath.Clean(realCur), outTail
				}
				if info.Mode()&os.ModeSymlink != 0 {
					linkDest, rErr := os.Readlink(cur)
					if rErr == nil && linkDest != "" {
						if !filepath.IsAbs(linkDest) {
							parentDir := filepath.Dir(cur)
							if realParent, pErr := filepath.EvalSymlinks(parentDir); pErr == nil && realParent != "" {
								parentDir = realParent
							}
							linkDest = filepath.Join(parentDir, linkDest)
						}
						rebuilt := filepath.Clean(linkDest)
						for i := len(revTail) - 1; i >= 0; i-- {
							rebuilt = filepath.Join(rebuilt, revTail[i])
						}
						target = filepath.Clean(rebuilt)
						advancedViaDangling = true
						break
					}
				}
			}
			parent := filepath.Dir(cur)
			if parent == cur || cur == "." || cur == "/" {
				outTail := make([]string, len(revTail))
				for i := range revTail {
					outTail[i] = revTail[len(revTail)-1-i]
				}
				return cur, outTail
			}
			revTail = append(revTail, filepath.Base(cur))
			cur = parent
		}

		if !advancedViaDangling {
			break
		}
	}
	return filepath.Clean(absPath), nil
}

// SameExistingFile reports whether a and b currently resolve to the exact same
// physical filesystem entry via Lstat or Stat.
func SameExistingFile(a, b string) bool {
	if a == "" || b == "" || a == "-" || b == "-" {
		return false
	}
	if xa, e1 := filepath.Abs(a); e1 == nil {
		if xb, e2 := filepath.Abs(b); e2 == nil && xa == xb {
			return true
		}
	}
	af, e1 := os.Lstat(a)
	bf, e2 := os.Lstat(b)
	if e1 == nil && e2 == nil && os.SameFile(af, bf) {
		return true
	}
	af2, e3 := os.Stat(a)
	bf2, e4 := os.Stat(b)
	return e3 == nil && e4 == nil && os.SameFile(af2, bf2)
}

// SamePathOrAlias reports whether a and b refer to the same existing physical
// file or will resolve to the same filesystem entry once created (covering
// symlinks, dangling symlinks, case-insensitive directories/filenames, and
// Unicode NFC/NFD canonically equivalent paths).
func SamePathOrAlias(a, b string) bool {
	if a == "" || b == "" || a == "-" || b == "-" {
		return false
	}
	if SameExistingFile(a, b) {
		return true
	}
	ca := CanonicalPath(a)
	cb := CanonicalPath(b)
	return ca != "" && ca == cb
}

// PathOverlapsOrContains reports whether a and b alias each other OR one is a
// parent directory of the other under canonical filesystem equivalence.
func PathOverlapsOrContains(a, b string) bool {
	if a == "" || b == "" || a == "-" || b == "-" {
		return false
	}
	if SamePathOrAlias(a, b) {
		return true
	}
	ca := CanonicalPath(a)
	cb := CanonicalPath(b)
	if ca == "" || cb == "" {
		return false
	}
	sep := string(filepath.Separator)
	return strings.HasPrefix(ca, cb+sep) || strings.HasPrefix(cb, ca+sep)
}
