package har2ir

import (
	"encoding/json"
	"strconv"
	"strings"
)

// Deltas use JSON Pointer keys. Whenever keys or array lengths change,
// replace that complete subtree, so null is never confused with deletion.
func differences(dst map[string]any, ptr string, old, now any) {
	switch a := old.(type) {
	case map[string]any:
		if b, ok := now.(map[string]any); ok && len(a) == len(b) {
			same := true
			for k := range a {
				if _, exists := b[k]; !exists {
					same = false
					break
				}
			}
			if same {
				for k, v := range a {
					key := strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
					differences(dst, ptr+"/"+key, v, b[k])
				}
				return
			}
		}
	case []any:
		if b, ok := now.([]any); ok && len(a) == len(b) {
			for i, v := range a {
				differences(dst, ptr+"/"+strconv.Itoa(i), v, b[i])
			}
			return
		}
	default:
		if old == now {
			return
		}
	}
	dst[ptr] = now
}

func compactSteps(flow Flow) (map[string]any, error) {
	var hints []FieldHint
	ids := map[string]int{}
	steps := make([]any, 0, len(flow.Steps))
	history := map[string][]int{}
	full := make([]map[string]any, len(flow.Steps))
	for index, s := range flow.Steps {
		s.Index = index
		if len(flow.Steps) <= 64 {
			steps = append(steps, s)
			continue
		}
		indices := make([]int, 0, len(s.FieldHints))
		for _, hint := range s.FieldHints {
			if hint.Origin == "constant" {
				continue
			}
			b, _ := json.Marshal(hint)
			id, found := ids[string(b)]
			if !found {
				id = len(hints)
				hints = append(hints, hint)
				ids[string(b)] = id
			}
			indices = append(indices, id)
		}
		s.FieldHints = nil
		type indexedStep struct {
			Step  `yaml:",inline"`
			Hints []int `json:"hint_ids" yaml:"hint_ids"`
		}
		indexed := indexedStep{s, indices}
		raw, err := json.Marshal(indexed)
		if err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &full[s.Index]); err != nil {
			return nil, err
		}
		// Keep optional attributes present in the comparison, even when omitted
		// from the wire. Clearing them then becomes an explicit null override.
		m := full[s.Index]
		delete(m, "index")
		delete(m, "duration_ms")
		for _, k := range []string{"headers", "query", "json", "form", "uploads", "repeated", "suggestion", "matched_subcase", "covered_by"} {
			if _, ok := m[k]; !ok {
				m[k] = nil
			}
		}
		k := endpoint(s.Method, s.Path)

		refs := history[k]
		best := len(raw)
		var item any = indexed
		for _, ref := range refs {
			set := map[string]any{}
			differences(set, "", full[ref], m)
			delta := map[string]any{"duration_ms": s.DurationMS, "step_ref": ref}
			if len(set) > 0 {
				delta["set"] = set
			}
			b, err := json.Marshal(delta)
			if err != nil {
				return nil, err
			}
			if len(b) < best {
				item = delta
				best = len(b)
			}
		}
		// Only store a few recent candidates per route to bound encoding work.
		if len(refs) > 7 {
			refs = refs[1:]
		}
		history[k] = append(refs, s.Index)
		steps = append(steps, item)
	}
	out := map[string]any{"steps": steps}
	if len(flow.Steps) > 64 {
		out["default_origin"] = "constant"
	}
	if len(hints) > 0 {
		out["hint_defs"] = hints
	}
	return out, nil
}
