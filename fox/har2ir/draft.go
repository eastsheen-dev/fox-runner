package har2ir

import (
	"bytes"
	"errors"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Draft returns a loadable skeleton. The base URL is deliberately inert:
// a reviewer must choose the intended environment before running the case.
func (ir *IR) Draft() ([]byte, error) {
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
			if sub := s.MatchedSubcase; sub != nil {
				step["testcase"] = sub.ID
				if len(sub.Exports) > 0 {
					step["export"] = sub.Exports
				}
				if len(sub.RequireVars) > 0 {
					notes = append(notes, "TODO(foxgen): bind required inputs "+strings.Join(sub.RequireVars, ", "))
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
			}
			steps = append(steps, step)
			comments = append(comments, strings.Join(notes, "\n"))
		}
	}
	if len(steps) == 0 {
		return nil, errors.New("no business steps to draft")
	}
	var doc yaml.Node
	if err := doc.Encode(map[string]any{"config": cfg, "teststeps": steps}); err != nil {
		return nil, errors.New("cannot build draft")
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
		return nil, errors.New("cannot encode draft")
	}
	return out.Bytes(), nil
}
