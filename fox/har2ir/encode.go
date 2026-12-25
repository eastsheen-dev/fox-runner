package har2ir

import (
	"encoding/json"

	"gopkg.in/yaml.v3"
)

// Encode keeps short captures self-contained. In long flows step_ref points
// to an earlier step in the same flow. Explicit fields replace
// the referenced fields. The position supplies the local zero-based index.
func (ir *IR) Encode(asJSON bool) ([]byte, error) {
	flows := make([]map[string]any, 0, len(ir.Flows))
	for _, flow := range ir.Flows {
		steps, err := compactSteps(flow)
		if err != nil {
			return nil, err
		}
		flows = append(flows, steps)
	}
	out := map[string]any{"ir_version": ir.IRVersion, "total_requests": ir.TotalRequests, "flows": flows, "coverage_summary": ir.CoverageSummary, "uncovered_endpoints": ir.UncoveredEndpoints}
	if len(ir.CommonHeaders) > 0 {
		out["common_headers"] = ir.CommonHeaders
	}
	if asJSON {
		return json.Marshal(out)
	}
	return yaml.Marshal(out)
}
