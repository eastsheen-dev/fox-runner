package har2ir

import (
	"bytes"
	"errors"
	"fmt"
	"path"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Draft returns a loadable skeleton. The base URL is deliberately inert:
// a reviewer must choose the intended environment before running the case.
func (ir *IR) Draft() ([]byte, error) {
	raw, _, err := ir.draftInternal("", false)
	return raw, err
}

// DraftWithSchemas returns a loadable fox YAML skeleton wired with schema_drift
// assertions alongside a map of baseline filename -> canonical JSON bytes
// (containing only structural field names and JSON types, zero response values).
// Requires Convert to have been run with Options.InferSchemas = true.
// schemaRefDir is the directory prefix used inside the YAML case to reference
// each emitted baseline file (e.g. "schemas").
func (ir *IR) DraftWithSchemas(schemaRefDir string) ([]byte, map[string][]byte, error) {
	if !ir.schemasInferred {
		return nil, nil, errors.New("set Options.InferSchemas = true in Convert before calling DraftWithSchemas")
	}
	return ir.draftInternal(schemaRefDir, true)
}

func (ir *IR) draftInternal(schemaRefDir string, emitSchemas bool) ([]byte, map[string][]byte, error) {
	schemas := map[string][]byte{}
	cfg := map[string]any{"name": "Reviewed capture", "base_url": "https://example.invalid"}
	if len(ir.CommonHeaders) > 0 {
		cfg["headers"] = ir.CommonHeaders
	}
	var steps []map[string]any
	var comments []string
	for n, f := range ir.Flows {
		extracts := make([]map[string]string, len(f.Steps))
		for _, s := range f.Steps {
			for _, h := range s.FieldHints {
				if h.FromStep == nil || h.ManagedBy == "cookie_jar" || h.Confidence != "high" || h.VarName == "" {
					continue
				}
				src := *h.FromStep
				if src < 0 || src >= s.Index || f.Steps[src].MatchedSubcase != nil {
					continue
				}
				if extracts[src] == nil {
					extracts[src] = map[string]string{}
				}
				extracts[src][h.VarName] = h.FromExpr
			}
		}
		for j, s := range f.Steps {
			step := map[string]any{"name": fmt.Sprintf("flow %d step %d %s", n+1, j+1, s.Method)}
			var notes []string
			if s.Repeated > 1 {
				notes = append(notes, fmt.Sprintf("TODO(foxgen): configure loop for %d polls", s.Repeated))
			}
			for _, h := range s.FieldHints {
				switch h.Origin {
				case "unknown":
					notes = append(notes, "TODO(foxgen): confirm field origin "+h.Field)
				case "env_data":
					notes = append(notes, "TODO(foxgen): bind "+h.Field+" from "+h.Suggestion)
				}
			}
			var emittedRefPath string
			if emitSchemas {
				if s.responseSchemaErr != nil {
					return nil, nil, errors.New("cannot infer response schema within safety limits")
				}
				if s.responseSchema != nil {
					safeMethod := strings.Trim(unsafeName.ReplaceAllString(strings.ToLower(s.Method), "_"), "_")
					if safeMethod == "" {
						safeMethod = "http"
					}
					fileName := fmt.Sprintf("flow_%d_step_%d_%s.schema.json", n+1, j+1, safeMethod)
					rawSchema, sErr := s.responseSchema.MarshalCanonical()
					if sErr != nil {
						return nil, nil, errors.New("cannot encode response schema")
					}
					schemas[fileName] = rawSchema
					emittedRefPath = fileName
					cleanDir := strings.TrimSpace(filepath.ToSlash(schemaRefDir))
					if cleanDir != "" && cleanDir != "." {
						emittedRefPath = path.Join(cleanDir, fileName)
					}
				}
			}
			if sub := s.MatchedSubcase; sub != nil {
				step["testcase"] = sub.ID
				if len(sub.Exports) > 0 {
					step["export"] = sub.Exports
				}
				if len(sub.RequireVars) > 0 {
					notes = append(notes, "TODO(foxgen): bind required inputs "+strings.Join(sub.RequireVars, ", "))
				}
				if emittedRefPath != "" {
					notes = append(notes, "TODO(foxgen): attach schema_drift baseline "+emittedRefPath+" inside subcase "+sub.ID)
				}
			} else {
				req := map[string]any{"method": s.Method, "url": s.Path}
				if len(s.Headers) > 0 {
					req["headers"] = s.Headers
				}
				if len(s.Query) > 0 {
					req["params"] = s.Query
				}
				if s.JSON != nil {
					req["json"] = s.JSON
				}
				if len(s.Form) > 0 {
					req["form"] = s.Form
				}
				if len(s.Uploads) > 0 {
					files := map[string][]string{}
					for _, u := range s.Uploads {
						if u.Field != "" {
							files[u.Field] = append(files[u.Field], "fixtures/replace-upload.bin")
						}
					}
					if len(files) > 0 {
						req["upload"] = files
					}
				}
				step["request"] = req
				if len(extracts[j]) > 0 {
					step["extract"] = extracts[j]
				}
				if emittedRefPath != "" {
					step["validate"] = []map[string]any{
						{"schema_drift": []any{"$", emittedRefPath}},
					}
				}
			}
			steps = append(steps, step)
			comments = append(comments, strings.Join(notes, "\n"))
		}
	}
	if len(steps) == 0 {
		return nil, nil, errors.New("no business steps to draft")
	}
	var doc yaml.Node
	if err := doc.Encode(map[string]any{"config": cfg, "teststeps": steps}); err != nil {
		return nil, nil, errors.New("cannot build draft")
	}
	for i := 0; i < len(doc.Content); i += 2 {
		if doc.Content[i].Value == "teststeps" {
			for j, node := range doc.Content[i+1].Content {
				node.HeadComment = comments[j]
			}
		}
	}
	var out bytes.Buffer
	enc := yaml.NewEncoder(&out)
	enc.SetIndent(2)
	if enc.Encode(&doc) != nil || enc.Close() != nil {
		return nil, nil, errors.New("cannot encode draft")
	}
	return out.Bytes(), schemas, nil
}
