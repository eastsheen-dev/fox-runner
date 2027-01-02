package fsident

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestToNFDCanonicalDecompositionAndOrdering(t *testing.T) {
	// Pure ASCII fast path
	if got := ToNFD("MySchemas/a.schema.json"); got != "MySchemas/a.schema.json" {
		t.Fatalf("unexpected ASCII NFD mutation: %q", got)
	}
	// Precomposed Latin NFC -> NFD
	if got, want := ToNFD("caf\u00e9"), "cafe\u0301"; got != want {
		t.Fatalf("ToNFD(café) = %q, want %q", got, want)
	}
	// Canonical ordering of multiple combining marks (underdot CCC=220 vs acute CCC=230)
	// U+1EC7 (ệ) -> e + U+0323 (220) + U+0302 (230)
	a := ToNFD("\u1ec7")
	b := ToNFD("e\u0302\u0323")
	if a != b {
		t.Fatalf("canonical combining mark order mismatch: %x vs %x", []rune(a), []rune(b))
	}
	// Hangul syllable algorithmic decomposition: 가 (U+AC00) -> ᄀ (U+1100) + ᅡ (U+1161)
	if got, want := ToNFD("\uac00"), "\u1100\u1161"; got != want {
		t.Fatalf("Hangul NFD = %x, want %x", []rune(got), []rune(want))
	}
}

func TestCanonicalPathStableAcrossDirectoryCreationAndUnicode(t *testing.T) {
	dir := t.TempDir()
	tr := DirTraits(dir)

	mixed := filepath.Join(dir, "MySchemas", "SubDir", "Item.schema.json")
	beforeKey := CanonicalPath(mixed)
	if err := os.MkdirAll(filepath.Dir(mixed), 0700); err != nil {
		t.Fatal(err)
	}
	afterDirKey := CanonicalPath(mixed)
	if err := os.WriteFile(mixed, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	afterFileKey := CanonicalPath(mixed)

	if beforeKey != afterDirKey || afterDirKey != afterFileKey {
		t.Fatalf("CanonicalPath drifted across creation:\n before:   %s\n afterDir: %s\n afterFile:%s", beforeKey, afterDirKey, afterFileKey)
	}

	if tr.CaseInsensitive {
		lowerAlias := filepath.Join(dir, "myschemas", "subdir", "item.schema.json")
		if got := CanonicalPath(lowerAlias); got != beforeKey {
			t.Fatalf("case-insensitive alias key mismatch: %s vs %s", got, beforeKey)
		}
		if !SamePathOrAlias(mixed, lowerAlias) {
			t.Fatalf("expected SamePathOrAlias(%q, %q) == true", mixed, lowerAlias)
		}
	}

	if runtime.GOOS == "darwin" || tr.NormInsensitive {
		nfcPath := filepath.Join(dir, "Dir\u00e9", "caf\u00e9.schema.json")
		nfdPath := filepath.Join(dir, "Dire\u0301", "cafe\u0301.schema.json")
		k1Before := CanonicalPath(nfcPath)
		k2Before := CanonicalPath(nfdPath)
		if k1Before != k2Before {
			t.Fatalf("NFC/NFD CanonicalPath mismatch before creation: %q vs %q", k1Before, k2Before)
		}
		if err := os.MkdirAll(filepath.Dir(nfcPath), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(nfcPath, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		if k1After, k2After := CanonicalPath(nfcPath), CanonicalPath(nfdPath); k1After != k1Before || k2After != k1Before {
			t.Fatalf("NFC/NFD CanonicalPath drifted after creation: before=%q nfcAfter=%q nfdAfter=%q", k1Before, k1After, k2After)
		}
	}
}

func TestRelativeDanglingSymlinkUnderSymlinkedParent(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix or elevated windows privileges")
	}
	dir := t.TempDir()
	nestedReal := filepath.Join(dir, "sub", "nested")
	siblingReal := filepath.Join(dir, "sub", "sibling")
	if err := os.MkdirAll(nestedReal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(siblingReal, 0700); err != nil {
		t.Fatal(err)
	}
	// linkdir -> sub/nested
	linkDir := filepath.Join(dir, "linkdir")
	if err := os.Symlink(filepath.Join("sub", "nested"), linkDir); err != nil {
		t.Fatal(err)
	}
	// Create a dangling relative symlink inside sub/nested: out.json -> ../sibling/target.json.
	// When accessed through linkdir/out.json, the kernel resolves "../sibling/target.json"
	// relative to real parent "sub/nested" (producing "sub/sibling/target.json"), NOT "dir/../sibling".
	danglingInNested := filepath.Join(nestedReal, "out.json")
	if err := os.Symlink(filepath.Join("..", "sibling", "target.json"), danglingInNested); err != nil {
		t.Fatal(err)
	}

	viaLinkDir := filepath.Join(linkDir, "out.json")
	directTarget := filepath.Join(siblingReal, "target.json")

	beforeViaLink := CanonicalPath(viaLinkDir)
	beforeDirect := CanonicalPath(directTarget)
	if beforeViaLink != beforeDirect {
		t.Fatalf("dangling symlink under symlinked parent resolved wrong target:\n viaLink=%s\n direct =%s", beforeViaLink, beforeDirect)
	}
	if !SamePathOrAlias(viaLinkDir, directTarget) {
		t.Fatalf("expected SamePathOrAlias(%q, %q) == true before target creation", viaLinkDir, directTarget)
	}

	if err := os.WriteFile(directTarget, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	afterViaLink := CanonicalPath(viaLinkDir)
	if afterViaLink != beforeDirect {
		t.Fatalf("CanonicalPath drifted after target creation: before=%s after=%s", beforeDirect, afterViaLink)
	}
}

func TestDirTraitsEmptyThenPopulatedAndUnicodeCased(t *testing.T) {
	dir := t.TempDir()
	emptySub := filepath.Join(dir, "123_456")
	if err := os.MkdirAll(emptySub, 0700); err != nil {
		t.Fatal(err)
	}
	// First probe when directory has only digit-named folder and zero entries.
	trBefore := DirTraits(emptySub)

	uniFile := filepath.Join(emptySub, "\u00dcser_\u00e9.json")
	if err := os.WriteFile(uniFile, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	trAfter := DirTraits(emptySub)
	if trBefore != trAfter {
		t.Fatalf("DirTraits drifted between empty and populated directory: before=%+v after=%+v", trBefore, trAfter)
	}
	if toggled, ok := toggleFirstCasedLetter("123_\u00dcser"); !ok || toggled != "123_\u00fcser" {
		t.Fatalf("toggleFirstCasedLetter failed on Unicode cased rune: got (%q, %v)", toggled, ok)
	}
}

func TestUnicodeSimpleFoldMultiWayEquivalence(t *testing.T) {
	ciTraits := Traits{CaseInsensitive: true, NormInsensitive: true}
	groups := [][]string{
		{"\u03a3.schema.json", "\u03c3.schema.json", "\u03c2.schema.json"}, // Greek Sigma: Σ, σ, ς
		{"S.schema.json", "s.schema.json", "\u017f.schema.json"},           // Latin S + long s: S, s, ſ
		{"K.schema.json", "k.schema.json", "\u212a.schema.json"},           // Latin K + Kelvin sign: K, k, K
	}
	for _, grp := range groups {
		want := FoldSegment(grp[0], ciTraits)
		for _, cand := range grp[1:] {
			if got := FoldSegment(cand, ciTraits); got != want {
				t.Fatalf("FoldSegment(%q) = %q, want %q (matching %q)", cand, got, want, grp[0])
			}
		}
	}

	// Case-sensitive filesystems (e.g. Linux ext4) must keep Σ and ς distinct.
	csTraits := Traits{CaseInsensitive: false, NormInsensitive: false}
	if FoldSegment("\u03a3.schema.json", csTraits) == FoldSegment("\u03c2.schema.json", csTraits) {
		t.Fatal("case-sensitive FoldSegment unexpectedly folded Σ and ς")
	}

	dir := t.TempDir()
	tr := DirTraits(dir)
	if tr.CaseInsensitive {
		p1 := filepath.Join(dir, "\u03a3", "Item.schema.json")
		p2 := filepath.Join(dir, "\u03c2", "item.schema.json")
		if !SamePathOrAlias(p1, p2) {
			t.Fatalf("expected SamePathOrAlias(%q, %q) == true on case-insensitive mount (canon1=%q canon2=%q)", p1, p2, CanonicalPath(p1), CanonicalPath(p2))
		}
		p3 := filepath.Join(dir, "\u017f.schema.json")
		p4 := filepath.Join(dir, "s.schema.json")
		if !SamePathOrAlias(p3, p4) {
			t.Fatalf("expected SamePathOrAlias(%q, %q) == true on case-insensitive mount", p3, p4)
		}
	}
}
