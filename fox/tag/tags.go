// Package tag defines cross-domain, zero-dependency standard engineering tag
// constants for the fox API automation framework.
//
// Business repositories can import this package directly (e.g.
// `import "github.com/<org>/fox-runner/fox/tag"`) for stage, priority,
// polarity, side-effect safety, and technical capability tags, while keeping
// product-line-specific tags (such as `shop`, `orders`, `payment`) in their own
// business `tag` package.
package tag

const (
	// 1. Execution Stage / CI Cadence
	Smoke      = "smoke"
	Regression = "regression"

	// 2. Business Priority
	P0 = "p0"
	P1 = "p1"
	P2 = "p2"

	// 3. Case Polarity & Security
	Positive = "positive"
	Negative = "negative"
	Auth     = "auth"

	// 4. Side-Effect & Production Inspection Safety
	Readonly    = "readonly"
	Write       = "write"
	Destructive = "destructive"

	// 5. Generic Technical & Governance Capabilities
	Collection = "collection"
	Upload     = "upload"
	Validation = "validation"
	ThirdParty = "third_party"
	Slow       = "slow"
	Flaky      = "flaky"
)

// BuiltinConsts returns the identifier-to-value map of all exported string
// constants in fox/tag so foxcatalog can fold `tag.Smoke` -> `"smoke"`
// statically even when fox-runner is imported as an external third-party module.
func BuiltinConsts() map[string]string {
	return map[string]string{
		"Smoke":       Smoke,
		"Regression":  Regression,
		"P0":          P0,
		"P1":          P1,
		"P2":          P2,
		"Positive":    Positive,
		"Negative":    Negative,
		"Auth":        Auth,
		"Readonly":    Readonly,
		"Write":       Write,
		"Destructive": Destructive,
		"Collection":  Collection,
		"Upload":      Upload,
		"Validation":  Validation,
		"ThirdParty":  ThirdParty,
		"Slow":        Slow,
		"Flaky":       Flaky,
	}
}
