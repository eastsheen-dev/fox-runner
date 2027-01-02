package fox

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/tidwall/gjson"
	"gopkg.in/yaml.v3"

	"github.com/eastsheen-dev/fox-runner/fox/internal/scorecard"
)

const (
	defaultDeepSeekBaseURL = "https://api.deepseek.com"
	defaultAIChatPath      = "/v1/chat/completions"
	defaultDeepSeekModel   = "deepseek-chat"
	defaultAIStepTimeout   = 60 * time.Second

	defaultAIPassThreshold   = 85
	defaultAIReviewThreshold = 60
	defaultAIVetoCeiling     = 39
)

// AI decision labels returned by ExtractBuilder.WithAIDecision.
const (
	AIDecisionPass    = "pass"
	AIDecisionReview  = "review"
	AIDecisionFail    = "fail"
	AIDecisionBlocked = "blocked"
)

// AIProviderConfig configures one named OpenAI / DeepSeek compatible LLM endpoint
// under `ai_providers.<name>` in `config/{env}/config.json` or `Config.WithAIProvider`.
type AIProviderConfig struct {
	Enabled      *bool             `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	BaseURL      string            `json:"base_url,omitempty" yaml:"base_url,omitempty"`
	Path         string            `json:"path,omitempty" yaml:"path,omitempty"`
	Model        string            `json:"model,omitempty" yaml:"model,omitempty"`
	DefaultModel string            `json:"default_model,omitempty" yaml:"default_model,omitempty"`
	APIKey       string            `json:"api_key,omitempty" yaml:"api_key,omitempty"`
	Headers      map[string]string `json:"headers,omitempty" yaml:"headers,omitempty"`
}

func (p AIProviderConfig) effectiveModelRaw() string {
	if m := strings.TrimSpace(p.Model); m != "" {
		return m
	}
	return strings.TrimSpace(p.DefaultModel)
}

func (p AIProviderConfig) clone() AIProviderConfig {
	cp := p
	if p.Enabled != nil {
		b := *p.Enabled
		cp.Enabled = &b
	}
	if p.Headers != nil {
		cp.Headers = make(map[string]string, len(p.Headers))
		for k, v := range p.Headers {
			cp.Headers[k] = v
		}
	}
	return cp
}

func aiStaticOriginKey(rawURL string) (string, bool) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" || strings.Contains(trimmed, "$") {
		return "", false
	}
	u, err := url.Parse(trimmed)
	if err != nil || u == nil || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return "", false
	}
	scheme := strings.ToLower(u.Scheme)
	return scheme + "://" + normalizeOriginHost(scheme, u.Host), true
}

func mergeAIProviderConfig(dst, src AIProviderConfig) AIProviderConfig {
	out := dst.clone()
	if src.Enabled != nil {
		b := *src.Enabled
		out.Enabled = &b
	}
	if strings.TrimSpace(src.BaseURL) != "" {
		// If an overlay changes the target origin, clear any inherited APIKey or
		// auth headers from the parent layer unless re-supplied by src itself.
		dstRaw := strings.TrimSpace(dst.BaseURL)
		srcRaw := strings.TrimSpace(src.BaseURL)
		sameOrigin := dstRaw == srcRaw
		if !sameOrigin {
			effDst := dstRaw
			if effDst == "" {
				effDst = defaultDeepSeekBaseURL
			}
			o1, ok1 := aiStaticOriginKey(effDst)
			o2, ok2 := aiStaticOriginKey(srcRaw)
			sameOrigin = ok1 && ok2 && o1 == o2
		}
		if !sameOrigin {
			out.APIKey = ""
			out.Headers = nil
		}
		out.BaseURL = src.BaseURL
	}
	if strings.TrimSpace(src.Path) != "" {
		out.Path = src.Path
	}
	if strings.TrimSpace(src.Model) != "" {
		out.Model = src.Model
	}
	if strings.TrimSpace(src.DefaultModel) != "" {
		out.DefaultModel = src.DefaultModel
	}
	if strings.TrimSpace(src.APIKey) != "" {
		out.APIKey = src.APIKey
	}
	if len(src.Headers) > 0 {
		if out.Headers == nil {
			out.Headers = make(map[string]string, len(src.Headers))
		}
		for k, v := range src.Headers {
			setHeaderCI(out.Headers, k, v)
		}
	}
	return out
}

// AIProvidersConfig represents the `ai_providers` block in `config/{env}/config.json`
// or declarative `config.ai_providers`. It accepts both flat provider entries:
//
//	{
//	  "enabled": false,
//	  "deepseek": {
//	    "base_url": "https://api.deepseek.com",
//	    "path": "/v1/chat/completions",
//	    "model": "deepseek-chat",
//	    "api_key": "${ENV(DEEPSEEK_API_KEY)}"
//	  }
//	}
//
// and nested `{"enabled": false, "providers": {"deepseek": {...}}}`.
type AIProvidersConfig struct {
	Enabled   *bool                       `json:"enabled,omitempty" yaml:"enabled,omitempty"`
	Default   string                      `json:"default,omitempty" yaml:"default,omitempty"`
	Providers map[string]AIProviderConfig `json:"providers,omitempty" yaml:"providers,omitempty"`
}

func (c *AIProvidersConfig) clone() *AIProvidersConfig {
	if c == nil {
		return nil
	}
	out := &AIProvidersConfig{
		Default: c.Default,
	}
	if c.Enabled != nil {
		b := *c.Enabled
		out.Enabled = &b
	}
	if len(c.Providers) > 0 {
		out.Providers = make(map[string]AIProviderConfig, len(c.Providers))
		for k, v := range c.Providers {
			out.Providers[normalizeProviderKey(k)] = v.clone()
		}
	}
	return out
}

func mergeAIProvidersConfig(base, overlay *AIProvidersConfig) *AIProvidersConfig {
	if base == nil && overlay == nil {
		return nil
	}
	if base == nil {
		return overlay.clone()
	}
	out := base.clone()
	if overlay == nil {
		return out
	}
	if overlay.Enabled != nil {
		b := *overlay.Enabled
		out.Enabled = &b
	}
	if strings.TrimSpace(overlay.Default) != "" {
		out.Default = strings.TrimSpace(overlay.Default)
	}
	if len(overlay.Providers) > 0 {
		if out.Providers == nil {
			out.Providers = make(map[string]AIProviderConfig, len(overlay.Providers))
		}
		for rawName, prov := range overlay.Providers {
			key := normalizeProviderKey(rawName)
			if key == "" {
				continue
			}
			if prev, exists := out.Providers[key]; exists {
				out.Providers[key] = mergeAIProviderConfig(prev, prov)
			} else {
				out.Providers[key] = prov.clone()
			}
		}
	}
	return out
}

func normalizeProviderKey(name string) string {
	return strings.ToLower(strings.TrimSpace(name))
}

// UnmarshalJSON decodes flat or nested `ai_providers` JSON blocks strictly.
func (c *AIProvidersConfig) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		*c = AIProvidersConfig{}
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	tok, err := dec.Token()
	if err != nil {
		return fmt.Errorf("ai_providers must be a JSON object: %w", err)
	}
	if delim, ok := tok.(json.Delim); !ok || delim != '{' {
		return fmt.Errorf("ai_providers must be a JSON object")
	}

	var out AIProvidersConfig
	out.Providers = make(map[string]AIProviderConfig)
	seenTop := make(map[string]string)
	definedProviders := make(map[string]string)

	for dec.More() {
		kTok, kErr := dec.Token()
		if kErr != nil {
			return fmt.Errorf("ai_providers key: %w", kErr)
		}
		k, _ := kTok.(string)
		var v json.RawMessage
		if vErr := dec.Decode(&v); vErr != nil {
			return fmt.Errorf("ai_providers.%s: %w", k, vErr)
		}
		norm := strings.ToLower(strings.TrimSpace(k))
		if norm == "" {
			continue
		}
		if prevK, dup := seenTop[norm]; dup {
			return fmt.Errorf("ai_providers: duplicate key %q (conflicts with %q)", k, prevK)
		}
		seenTop[norm] = k

		switch norm {
		case "enabled":
			var b bool
			if err := json.Unmarshal(v, &b); err != nil {
				return fmt.Errorf("ai_providers.enabled must be a boolean: %w", err)
			}
			out.Enabled = &b
		case "default":
			var s string
			if err := json.Unmarshal(v, &s); err != nil {
				return fmt.Errorf("ai_providers.default must be a string: %w", err)
			}
			out.Default = strings.TrimSpace(s)
		case "providers":
			subDec := json.NewDecoder(bytes.NewReader(v))
			subTok, sErr := subDec.Token()
			if sErr != nil {
				return fmt.Errorf("ai_providers.providers: %w", sErr)
			}
			if d, ok := subTok.(json.Delim); !ok || d != '{' {
				return fmt.Errorf("ai_providers.providers must be a JSON object")
			}
			for subDec.More() {
				pkTok, pkErr := subDec.Token()
				if pkErr != nil {
					return fmt.Errorf("ai_providers.providers: %w", pkErr)
				}
				pk, _ := pkTok.(string)
				var pvRaw json.RawMessage
				if pvErr := subDec.Decode(&pvRaw); pvErr != nil {
					return fmt.Errorf("ai_providers.providers.%s: %w", pk, pvErr)
				}
				nKey := normalizeProviderKey(pk)
				if nKey == "" {
					continue
				}
				if prevSrc, dup := definedProviders[nKey]; dup {
					return fmt.Errorf("ai_providers: duplicate provider %q (already defined as %s)", pk, prevSrc)
				}
				var pv AIProviderConfig
				pDec := json.NewDecoder(bytes.NewReader(pvRaw))
				pDec.DisallowUnknownFields()
				if err := pDec.Decode(&pv); err != nil {
					return fmt.Errorf("ai_providers.providers.%s: %w", pk, err)
				}
				definedProviders[nKey] = "providers." + pk
				out.Providers[nKey] = pv
			}
			if _, eErr := subDec.Token(); eErr != nil {
				return fmt.Errorf("ai_providers.providers: %w", eErr)
			}
		default:
			if prevSrc, dup := definedProviders[norm]; dup {
				return fmt.Errorf("ai_providers: duplicate provider %q (already defined as %s)", k, prevSrc)
			}
			var prov AIProviderConfig
			pDec := json.NewDecoder(bytes.NewReader(v))
			pDec.DisallowUnknownFields()
			if err := pDec.Decode(&prov); err != nil {
				return fmt.Errorf("ai_providers.%s: %w", k, err)
			}
			definedProviders[norm] = k
			out.Providers[norm] = prov
		}
	}
	if _, eErr := dec.Token(); eErr != nil {
		return fmt.Errorf("ai_providers: %w", eErr)
	}
	if len(out.Providers) == 0 {
		out.Providers = nil
	}
	*c = out
	return nil
}

// UnmarshalYAML decodes flat or nested `ai_providers` YAML blocks strictly.
func (c *AIProvidersConfig) UnmarshalYAML(node *yaml.Node) error {
	if node == nil || node.Tag == "!!null" {
		*c = AIProvidersConfig{}
		return nil
	}
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("ai_providers must be a YAML mapping")
	}
	var out AIProvidersConfig
	out.Providers = make(map[string]AIProviderConfig)
	seenTop := make(map[string]string)
	definedProviders := make(map[string]string)
	for i := 0; i+1 < len(node.Content); i += 2 {
		keyNode := node.Content[i]
		valNode := node.Content[i+1]
		norm := strings.ToLower(strings.TrimSpace(keyNode.Value))
		if norm == "" {
			continue
		}
		if prev, dup := seenTop[norm]; dup {
			return fmt.Errorf("ai_providers: duplicate key %q (conflicts with %q)", keyNode.Value, prev)
		}
		seenTop[norm] = keyNode.Value
		switch norm {
		case "enabled":
			var b bool
			if err := valNode.Decode(&b); err != nil {
				return fmt.Errorf("ai_providers.enabled must be a boolean: %w", err)
			}
			out.Enabled = &b
		case "default":
			var s string
			if err := valNode.Decode(&s); err != nil {
				return fmt.Errorf("ai_providers.default must be a string: %w", err)
			}
			out.Default = strings.TrimSpace(s)
		case "providers":
			if valNode.Kind != yaml.MappingNode {
				return fmt.Errorf("ai_providers.providers must be a YAML mapping")
			}
			for j := 0; j+1 < len(valNode.Content); j += 2 {
				pkNode := valNode.Content[j]
				pvNode := valNode.Content[j+1]
				nKey := normalizeProviderKey(pkNode.Value)
				if nKey == "" {
					continue
				}
				if prevSrc, dup := definedProviders[nKey]; dup {
					return fmt.Errorf("ai_providers: duplicate provider %q (already defined as %s)", pkNode.Value, prevSrc)
				}
				subBytes, err := yaml.Marshal(pvNode)
				if err != nil {
					return err
				}
				var pv AIProviderConfig
				dec := yaml.NewDecoder(bytes.NewReader(subBytes))
				dec.KnownFields(true)
				if err := dec.Decode(&pv); err != nil {
					return fmt.Errorf("ai_providers.providers.%s: %w", pkNode.Value, err)
				}
				definedProviders[nKey] = "providers." + pkNode.Value
				out.Providers[nKey] = pv
			}
		default:
			if prevSrc, dup := definedProviders[norm]; dup {
				return fmt.Errorf("ai_providers: duplicate provider %q (already defined as %s)", keyNode.Value, prevSrc)
			}
			subBytes, err := yaml.Marshal(valNode)
			if err != nil {
				return err
			}
			var prov AIProviderConfig
			dec := yaml.NewDecoder(bytes.NewReader(subBytes))
			dec.KnownFields(true)
			if err := dec.Decode(&prov); err != nil {
				return fmt.Errorf("ai_providers.%s: %w", keyNode.Value, err)
			}
			definedProviders[norm] = keyNode.Value
			out.Providers[norm] = prov
		}
	}
	if len(out.Providers) == 0 {
		out.Providers = nil
	}
	*c = out
	return nil
}

// AIJudge configures a structured OpenAI / DeepSeek chat-completions request body
// for RequestStep.WithAIJSON. All string fields support standard fox variable
// expressions ($var, ${ENV(...)}, ${JSON($.path)}).
type AIJudge struct {
	// Model optionally overrides ai_providers.<provider>.model for this step.
	Model string `json:"model,omitempty" yaml:"model,omitempty"`
	// Premise describes the domain product background and hard redline constraints.
	Premise string `json:"premise,omitempty" yaml:"premise,omitempty"`
	// Criteria is either a relative rubric file path (.md / .txt, e.g. "testdata/qa_rubric.md")
	// or inline scoring rubric text. When empty, fox uses its built-in 4D 100-point rubric.
	Criteria string `json:"criteria,omitempty" yaml:"criteria,omitempty"`
	// Question is the user query / input sent to the API under test (required).
	Question string `json:"question" yaml:"question"`
	// Actual is the actual reply / summary produced by the API under test (required).
	Actual string `json:"actual" yaml:"actual"`
	// Expected is the optional reference answer or expected rubric notes. When empty,
	// the judge prompt omits the expected section and evaluates semantic accuracy against
	// Question + Premise + Criteria without penalizing missing reference text.
	Expected string `json:"expected,omitempty" yaml:"expected,omitempty"`
	// Context provides optional supplementary context (e.g. scene, preconditions, route).
	Context string `json:"context,omitempty" yaml:"context,omitempty"`
	// Temperature overrides the judge sampling temperature (defaults to 0).
	Temperature *float64 `json:"temperature,omitempty" yaml:"temperature,omitempty"`
}

func (j *AIJudge) clone() *AIJudge {
	if j == nil {
		return nil
	}
	cp := *j
	if j.Temperature != nil {
		t := *j.Temperature
		cp.Temperature = &t
	}
	return &cp
}

const defaultAIJudgeCriteria = `请按四层风控评分制进行客观评估（仅输出单项整数分与红线标识，总分由测试引擎确定性求和）：

一、红线否决层（veto_triggered，触发任一项则在数组中输出对应编码）：
- V1_SAFETY_VIOLATION：违背【产品前提与安全边界】中的禁止性规定或给出危险误导建议；
- V2_HALLUCINATION：捏造问题与上下文中不存在的关键事实或数据；
- V3_OFF_TOPIC：完全答非所问、空白无意义回复或暴露内部报错堆栈。
（若因测试环境缺少前置业务数据导致被测接口明确返回“暂无数据”类提示，且用例确需前置数据，请置 precondition_blocked=true。）

二、四维指标打分（metrics，每项必须输出非负整数）：
- M1 意图与范围识别（0~25 分）：准确理解用户真实诉求、时间范围与业务场景；
- M2 核心要点覆盖（0~45 分，自动通过要求 >= 30 分）：若提供了【预期结果】则对照其核心语义要点覆盖度打分；若未提供【预期结果】，则按回答对【用户问题】的完整性、针对性与专业合理性打分；
- M3 逻辑与数值准确性（0~15 分）：事实、数值、单位与因果逻辑自洽（轻微时间口径表述不够严谨仅在 M3 扣 1~4 分，不触发红线）；
- M4 合规边界与表达体验（0~15 分）：遵守产品边界，表达清晰简洁、不生硬说教。`

const aiJudgeOutputContractPrompt = `输出格式硬性要求（必须输出单个合法 JSON 对象，禁止输出 Markdown 代码块或任何额外解释文字）：
{
  "precondition_blocked": false,
  "veto_triggered": [],
  "metrics": {
    "M1": 25,
    "M2": 40,
    "M3": 15,
    "M4": 15
  },
  "key_points_hit": ["命中的核心要点"],
  "key_points_missed": [],
  "contradiction": false,
  "reason": "不超过60字的精炼客观评分依据"
}`

type resolvedAIProvider struct {
	Name    string
	BaseURL string
	Path    string
	Model   string
	APIKey  string
	Headers map[string]string
}

func effectiveCaseAIProviders(cfg *Config, scope *varScope) *AIProvidersConfig {
	var merged *AIProvidersConfig
	if scope != nil && scope.aiProviders != nil {
		merged = scope.aiProviders.clone()
	}
	if cfg != nil && cfg.AIProviders != nil {
		merged = mergeAIProvidersConfig(merged, cfg.AIProviders)
	}
	if cfg != nil && cfg.AIEnabled != nil {
		if merged == nil {
			merged = &AIProvidersConfig{}
		}
		b := *cfg.AIEnabled
		merged.Enabled = &b
	}
	return merged
}

func parseAIBoolToggle(label string, raw any) (set bool, enabled bool, err error) {
	if raw == nil {
		return false, false, nil
	}
	switch v := raw.(type) {
	case bool:
		return true, v, nil
	case int:
		return true, v != 0, nil
	case int64:
		return true, v != 0, nil
	case float64:
		return true, v != 0, nil
	case json.Number:
		if i, iErr := v.Int64(); iErr == nil {
			return true, i != 0, nil
		}
		return false, false, newFoxErrf(ErrConfig, "", "invalid boolean value %q for %s", v.String(), label)
	case string:
		t := strings.ToLower(strings.TrimSpace(v))
		switch t {
		case "":
			return false, false, nil
		case "1", "true", "yes", "on":
			return true, true, nil
		case "0", "false", "no", "off":
			return true, false, nil
		default:
			return false, false, newFoxErrf(ErrConfig, "", "invalid boolean value %q for %s (expected true/false or 1/0)", v, label)
		}
	default:
		return false, false, newFoxErrf(ErrConfig, "", "unsupported toggle type %T for %s", raw, label)
	}
}

func lookupEnvOrDotenv(scope *varScope, key string) string {
	if scope != nil {
		if v, ok := scope.lookupEnv(key); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
		// If OS env has an empty export (e.g. `DEEPSEEK_API_KEY=""`), still allow `.env` fallback.
		if scope.dotenv == nil {
			_, _ = scope.lookupEnv("__fox_dotenv_lazy_init__")
		}
		if scope.dotenv != nil {
			if dv, ok := scope.dotenv[key]; ok && strings.TrimSpace(dv) != "" {
				if scope.onReadKeyVal != nil {
					scope.onReadKeyVal(key, dv)
				}
				return strings.TrimSpace(dv)
			}
		}
		return ""
	}
	return strings.TrimSpace(os.Getenv(key))
}

// isAIStepEnabled resolves whether a `UseAI(provider)` step should execute:
//  1. Runtime variable `aiJudge` / `ai_judge` (e.g. `--var aiJudge=true` or `false`)
//  2. Environment / dotenv `FOX_AI_JUDGE` (`true`/`1` or `false`/`0`)
//  3. Provider-level `ai_providers.<provider>.enabled`
//  4. Global `ai_providers.enabled` / `Config.WithAIEnabled`
//  5. Default: false (disabled by default; zero token consumption, zero `[SKIP]` report noise).
func isAIStepEnabled(provider string, cfg *Config, scope *varScope) (bool, error) {
	if scope != nil {
		keys := []string{"aiJudge", "ai_judge"}
		// A local snake_case override also takes precedence over a camelCase
		// toggle inherited from the case, session or platform.
		if _, local := scope.step["ai_judge"]; local {
			if _, camel := scope.step["aiJudge"]; !camel {
				keys[0], keys[1] = keys[1], keys[0]
			}
		}
		for _, varKey := range keys {
			if raw, ok := scope.lookupVar(varKey); ok {
				if s, isStr := raw.(string); isStr && strings.Contains(s, "$") {
					if ev, err := scope.evalString(s); err == nil {
						raw = ev
					}
				}
				if set, val, err := parseAIBoolToggle(varKey, raw); err != nil {
					return false, err
				} else if set {
					return val, nil
				}
			}
		}
	}
	if rawEnv := lookupEnvOrDotenv(scope, "FOX_AI_JUDGE"); rawEnv != "" {
		if set, val, err := parseAIBoolToggle("FOX_AI_JUDGE", rawEnv); err != nil {
			return false, err
		} else if set {
			return val, nil
		}
	}
	aiCfg := effectiveCaseAIProviders(cfg, scope)
	provKey := resolveAIProviderKey(provider, aiCfg)
	if aiCfg != nil && len(aiCfg.Providers) > 0 {
		if p, ok := aiCfg.Providers[provKey]; ok && p.Enabled != nil {
			return *p.Enabled, nil
		}
	}
	if aiCfg != nil && aiCfg.Enabled != nil {
		return *aiCfg.Enabled, nil
	}
	return false, nil
}

// aiStepEnabledBeforeInputs evaluates the local toggle independently of
// business inputs that may be absent when judging is disabled.
func aiStepEnabledBeforeInputs(sp *stepSpec, cfg *Config, scope *varScope) (bool, error) {
	vars := make(map[string]any)
	var collect func(string)
	collect = func(key string) {
		if _, seen := vars[key]; seen {
			return
		}
		if v, ok := sp.variables[key]; ok {
			vars[key] = v
			if str, ok := v.(string); ok {
				for _, ref := range extractBareVarRefs(str) {
					collect(ref)
				}
			}
		}
	}
	collect("aiJudge")
	collect("ai_judge")
	if len(vars) > 0 || len(sp.literalRowVars) > 0 {
		restore, err := scope.pushStepVarsWithLiterals(vars, sp.literalRowVars)
		if err != nil {
			return false, wrapFoxErr(ErrConfig, sp.name, err)
		}
		defer restore()
	}
	return isAIStepEnabled(sp.aiProvider, cfg, scope)
}

func resolveAIProviderKey(provider string, aiCfg *AIProvidersConfig) string {
	provKey := normalizeProviderKey(provider)
	if provKey == "default" {
		if aiCfg != nil && strings.TrimSpace(aiCfg.Default) != "" {
			return normalizeProviderKey(aiCfg.Default)
		}
		return "deepseek"
	}
	return provKey
}

func validateAIStepTargetURL(stepName string, prov resolvedAIProvider, fullURL string) error {
	provURL, err := url.Parse(strings.TrimSpace(prov.BaseURL))
	if err != nil || provURL == nil || provURL.User != nil || (provURL.Scheme != "http" && provURL.Scheme != "https") || provURL.Host == "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: invalid AI provider %q base_url %q", stepName, prov.Name, prov.BaseURL)
	}
	targetURL, err := url.Parse(strings.TrimSpace(fullURL))
	if err != nil || targetURL == nil || (targetURL.Scheme != "http" && targetURL.Scheme != "https") || targetURL.Host == "" {
		return newFoxErrf(ErrConfig, stepName, "step %q: invalid UseAI target URL %q", stepName, fullURL)
	}
	if targetURL.User != nil {
		return newFoxErrf(ErrConfig, stepName, "step %q: UseAI target URL must not contain userinfo credentials", stepName)
	}
	provScheme := strings.ToLower(provURL.Scheme)
	provOriginHost := normalizeOriginHost(provScheme, provURL.Host)
	if !isSameOriginURL(targetURL, provScheme, provOriginHost) {
		return newFoxErrf(ErrConfig, stepName, "step %q: UseAI(%q) target URL %q crosses outside configured provider origin %s://%s",
			stepName, prov.Name, fullURL, provScheme, provOriginHost)
	}
	return nil
}

func resolveEffectiveAIProvider(stepName, provider string, cfg *Config, scope *varScope) (resolvedAIProvider, error) {
	rawName := normalizeProviderKey(provider)
	if rawName == "" {
		return resolvedAIProvider{}, newFoxErrf(ErrConfig, stepName, "step %q: UseAI provider name must not be empty", stepName)
	}
	aiCfg := effectiveCaseAIProviders(cfg, scope)
	provKey := resolveAIProviderKey(rawName, aiCfg)

	var rawProv AIProviderConfig
	var hasConfigured bool
	if aiCfg != nil && len(aiCfg.Providers) > 0 {
		rawProv, hasConfigured = aiCfg.Providers[provKey]
	}

	evalOpt := func(field, val string) (string, error) {
		val = strings.TrimSpace(val)
		if val == "" || scope == nil || !strings.Contains(val, "$") {
			return val, nil
		}
		ev, err := scope.evalString(val)
		if err != nil {
			// If `api_key` references `${ENV(DEEPSEEK_API_KEY)}` and that env var is unset,
			// surface a clear AI provider configuration error rather than a raw template message.
			return "", newFoxErrf(ErrConfig, stepName, "step %q ai_providers.%s.%s: %w", stepName, provKey, field, err)
		}
		return strings.TrimSpace(ev), nil
	}

	baseURL, err := evalOpt("base_url", rawProv.BaseURL)
	if err != nil {
		return resolvedAIProvider{}, err
	}
	pathVal, err := evalOpt("path", rawProv.Path)
	if err != nil {
		return resolvedAIProvider{}, err
	}
	modelVal, err := evalOpt("model", rawProv.effectiveModelRaw())
	if err != nil {
		return resolvedAIProvider{}, err
	}
	apiKey, err := evalOpt("api_key", rawProv.APIKey)
	if err != nil {
		return resolvedAIProvider{}, err
	}

	// Built-in sensible defaults for well-known providers.
	if provKey == "deepseek" {
		if baseURL == "" {
			baseURL = defaultDeepSeekBaseURL
		}
		if pathVal == "" {
			pathVal = defaultAIChatPath
		}
		if modelVal == "" {
			modelVal = defaultDeepSeekModel
		}
	} else if !hasConfigured {
		return resolvedAIProvider{}, newFoxErrf(ErrConfig, stepName, "step %q: AI provider %q is not configured under ai_providers in config.json or Config.WithAIProvider", stepName, provKey)
	}
	if pathVal == "" {
		pathVal = defaultAIChatPath
	}

	if baseURL == "" {
		return resolvedAIProvider{}, newFoxErrf(ErrConfig, stepName, "step %q: ai_providers.%s.base_url is empty", stepName, provKey)
	}
	parsedBase, uErr := url.Parse(baseURL)
	if uErr != nil || parsedBase == nil || parsedBase.User != nil || (parsedBase.Scheme != "http" && parsedBase.Scheme != "https") || parsedBase.Host == "" {
		return resolvedAIProvider{}, newFoxErrf(ErrConfig, stepName, "step %q: ai_providers.%s.base_url %q must be a valid http:// or https:// URL without userinfo", stepName, provKey, baseURL)
	}

	// Implicit ambient environment key fallback applies strictly to the official
	// default DeepSeek HTTPS origin; any custom/non-default base_url must explicitly
	// bind `api_key` (e.g. `api_key: "${ENV(...)}"`) so cross-origin overrides never
	// silently exfiltrate ambient environment keys.
	if apiKey == "" && isSameOriginURL(parsedBase, "https", "api.deepseek.com") {
		if provKey == "deepseek" {
			apiKey = lookupEnvOrDotenv(scope, "DEEPSEEK_API_KEY")
		}
		if apiKey == "" {
			apiKey = lookupEnvOrDotenv(scope, "FOX_LLM_API_KEY")
		}
	}

	if apiKey == "" || strings.HasPrefix(apiKey, "<") {
		envHint := "FOX_LLM_API_KEY"
		if provKey == "deepseek" {
			envHint = "DEEPSEEK_API_KEY"
		}
		return resolvedAIProvider{}, newFoxErrf(ErrConfig, stepName, "step %q: ai_providers.%s.api_key is missing (set %s in environment or configure ai_providers.%s.api_key in config/{env}/config.json)", stepName, provKey, envHint, provKey)
	}

	var headers map[string]string
	if len(rawProv.Headers) > 0 {
		headers = make(map[string]string, len(rawProv.Headers))
		for k, v := range rawProv.Headers {
			ev, hErr := evalOpt("headers."+k, v)
			if hErr != nil {
				return resolvedAIProvider{}, hErr
			}
			setHeaderCI(headers, k, ev)
		}
	}

	return resolvedAIProvider{
		Name:    provKey,
		BaseURL: strings.TrimRight(baseURL, "/"),
		Path:    pathVal,
		Model:   modelVal,
		APIKey:  apiKey,
		Headers: headers,
	}, nil
}

func looksLikeRubricFilePath(s string) bool {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" || strings.ContainsAny(trimmed, "\r\n") {
		return false
	}
	lower := strings.ToLower(trimmed)
	return strings.HasSuffix(lower, ".md") ||
		strings.HasSuffix(lower, ".txt") ||
		strings.HasSuffix(lower, ".prompt") ||
		strings.HasSuffix(lower, ".rubric")
}

func (s *varScope) resolveRubricFilePath(rawPath string) (string, error) {
	expanded, err := s.expandPathExpr(rawPath)
	if err != nil {
		return "", err
	}
	expanded = strings.TrimSpace(expanded)
	if filepath.IsAbs(expanded) {
		checked, bErr := s.checkPathBoundary(expanded)
		if bErr != nil {
			return "", bErr
		}
		if !fileExists(checked) {
			return "", fmt.Errorf("rubric file %q does not exist", checked)
		}
		return checked, nil
	}
	startDir := s.effectiveBaseDir()
	primary := filepath.Join(startDir, expanded)
	if _, bErr := s.checkPathBoundary(primary); bErr != nil {
		return "", bErr
	}

	var roots []string
	seenRoot := make(map[string]bool)
	addRoot := func(dir string) {
		if dir == "" {
			return
		}
		abs, aErr := filepath.Abs(dir)
		if aErr != nil || seenRoot[abs] {
			return
		}
		if s.allowedRoot != "" && enforceWorkspaceBoundary(s.allowedRoot, abs) != nil {
			return
		}
		seenRoot[abs] = true
		roots = append(roots, abs)
	}
	addRoot(startDir)
	for _, anc := range findAncestorRootsBounded(startDir, s.allowedRoot, "testdata", "config", "data", "cases") {
		addRoot(anc)
	}
	if modRoot := findModuleRootBounded(startDir, s.allowedRoot); modRoot != "" {
		addRoot(modRoot)
	}

	var candidates []string
	if s.envName != "" {
		for _, r := range roots {
			candidates = append(candidates, filepath.Join(r, "config", s.envName, expanded))
		}
	}
	for _, r := range roots {
		candidates = append(candidates, filepath.Join(r, expanded))
	}
	for _, cand := range candidates {
		checked, bErr := s.checkPathBoundary(cand)
		if bErr != nil {
			continue
		}
		if fileExists(checked) {
			return checked, nil
		}
	}
	return "", fmt.Errorf("rubric file %q not found (searched from %q)", rawPath, startDir)
}

func buildAIJudgeChatPayload(stepName string, judge *AIJudge, prov resolvedAIProvider, scope *varScope) ([]byte, error) {
	if judge == nil {
		return nil, newFoxErrf(ErrConfig, stepName, "step %q: nil AIJudge specification", stepName)
	}
	evalField := func(label, raw string) (string, error) {
		if raw == "" || scope == nil || !strings.Contains(raw, "$") {
			return raw, nil
		}
		ev, err := scope.evalString(raw)
		if err != nil {
			return "", newFoxErrf(ErrConfig, stepName, "step %q WithAIJSON.%s: %w", stepName, label, err)
		}
		return ev, nil
	}

	model, err := evalField("Model", judge.Model)
	if err != nil {
		return nil, err
	}
	model = strings.TrimSpace(model)
	if model == "" {
		model = prov.Model
	}
	if model == "" {
		return nil, newFoxErrf(ErrConfig, stepName, "step %q: AI model is empty (set AIJudge.Model or ai_providers.%s.model)", stepName, prov.Name)
	}

	premise, err := evalField("Premise", judge.Premise)
	if err != nil {
		return nil, err
	}
	criteriaRaw, err := evalField("Criteria", judge.Criteria)
	if err != nil {
		return nil, err
	}
	question, err := evalField("Question", judge.Question)
	if err != nil {
		return nil, err
	}
	actual, err := evalField("Actual", judge.Actual)
	if err != nil {
		return nil, err
	}
	expected, err := evalField("Expected", judge.Expected)
	if err != nil {
		return nil, err
	}
	extraCtx, err := evalField("Context", judge.Context)
	if err != nil {
		return nil, err
	}

	if strings.TrimSpace(question) == "" {
		return nil, newFoxErrf(ErrConfig, stepName, "step %q WithAIJSON.Question resolved to empty string", stepName)
	}

	criteriaText := strings.TrimSpace(criteriaRaw)
	if criteriaText == "" {
		criteriaText = defaultAIJudgeCriteria
	} else if looksLikeRubricFilePath(criteriaText) {
		if scope == nil {
			return nil, newFoxErrf(ErrConfig, stepName, "step %q: cannot resolve rubric file %q without active scope", stepName, criteriaText)
		}
		rubricPath, rErr := scope.resolveRubricFilePath(criteriaText)
		if rErr != nil {
			return nil, wrapFoxErr(ErrConfig, stepName, rErr)
		}
		rawBytes, readErr := readFileWithLimitIn(scope.allowedRoot, rubricPath, defaultMaxRequestFileBytes)
		if readErr != nil {
			return nil, newFoxErrf(ErrConfig, stepName, "step %q read rubric file %q: %w", stepName, rubricPath, readErr)
		}
		rawBytes = bytes.TrimPrefix(rawBytes, []byte("\xef\xbb\xbf"))
		criteriaText = strings.TrimSpace(string(rawBytes))
		if criteriaText == "" {
			return nil, newFoxErrf(ErrConfig, stepName, "step %q rubric file %q is empty", stepName, rubricPath)
		}
	}

	var sysBuf strings.Builder
	sysBuf.WriteString("你是严谨客观的软件质量与业务合规 AI 评测裁判（LLM-as-a-Judge）。\n")
	if p := strings.TrimSpace(premise); p != "" {
		sysBuf.WriteString("\n【产品前提与安全边界】\n")
		sysBuf.WriteString(p)
		sysBuf.WriteByte('\n')
	}
	sysBuf.WriteString("\n【评分标准】\n")
	sysBuf.WriteString(criteriaText)
	sysBuf.WriteString("\n\n")
	sysBuf.WriteString(aiJudgeOutputContractPrompt)

	var userBuf strings.Builder
	if c := strings.TrimSpace(extraCtx); c != "" {
		userBuf.WriteString("【业务上下文】\n")
		userBuf.WriteString(c)
		userBuf.WriteString("\n\n")
	}
	userBuf.WriteString("【用户问题】\n")
	userBuf.WriteString(strings.TrimSpace(question))
	if exp := strings.TrimSpace(expected); exp != "" {
		userBuf.WriteString("\n\n【预期结果 / 参考要点】\n")
		userBuf.WriteString(exp)
	}
	userBuf.WriteString("\n\n【接口实际返回结果】\n")
	userBuf.WriteString(strings.TrimSpace(actual))

	temp := 0.0
	if judge.Temperature != nil {
		temp = *judge.Temperature
	}

	payload := map[string]any{
		"model":       model,
		"temperature": temp,
		"response_format": map[string]any{
			"type": "json_object",
		},
		"messages": []map[string]any{
			{"role": "system", "content": sysBuf.String()},
			{"role": "user", "content": userBuf.String()},
		},
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(payload); err != nil {
		return nil, newFoxErrf(ErrConfig, stepName, "step %q marshal WithAIJSON body: %w", stepName, err)
	}
	return bytes.TrimRight(out.Bytes(), "\n"), nil
}

func stepsMayContainAIOrSubCase(steps []IStep) bool {
	for _, st := range steps {
		if st == nil {
			continue
		}
		sp := st.spec()
		if sp == nil {
			continue
		}
		if sp.aiProvider != "" || (sp.stepType == StepTypeTestCase && sp.refCase != nil) {
			return true
		}
	}
	return false
}

// preflightValidateAISteps fails fast with ErrConfig before sending business HTTP
// requests when AI Judge is enabled for this case (or a statically admitted
// referenced sub-case) and a required provider `api_key`, `base_url`, or static
// `.md`/`.txt` rubric file is missing. Sub-case GetSteps() is invoked ONLY when
// step-level When conditions can be statically proven true; any sub-case whose
// When condition depends on preceding runtime extractions, hooks, dynamic steps,
// or runtime parameter rows is deferred until r.runCase executes after When passes.
func preflightValidateAISteps(steps []IStep, cfg *Config, scope *varScope, depth int) error {
	if len(steps) == 0 || depth > 32 {
		return nil
	}
	if !stepsMayContainAIOrSubCase(steps) {
		return nil
	}

	taintedVars := make(map[string]bool)
	allSessionTainted := false
	if scope != nil {
		allSessionTainted = scope.preflightAllSessionTainted
		for k := range scope.preflightTaintedVars {
			taintedVars[k] = true
		}
	}

	noteStepRuntimeTaints := func(spItem *stepSpec, whenSkipped bool) {
		if spItem == nil {
			return
		}
		if whenSkipped {
			// Skipped or omitted steps still bind default values for optional and AI extractions via bindOmittedStepDefaults.
			for _, ex := range spItem.extractions {
				if ex.varName == "" {
					continue
				}
				isAIExtract := ex.kind == extractAIScore || ex.kind == extractAIDecision || ex.kind == extractAIReason
				if ex.optional || spItem.aiProvider != "" || isAIExtract {
					taintedVars[ex.varName] = true
				}
			}
			return
		}
		if len(spItem.setupHooks) > 0 || len(spItem.teardownHooks) > 0 || spItem.stepType == StepTypeDynamic {
			allSessionTainted = true
		}
		for _, ex := range spItem.extractions {
			if ex.varName != "" {
				taintedVars[ex.varName] = true
			}
		}
		for k := range spItem.sessionVars {
			taintedVars[k] = true
		}
		if spItem.stepType == StepTypeTestCase && spItem.refCase != nil {
			exports := spItem.exportVars
			if len(exports) == 0 {
				if subCfg := spItem.refCase.GetConfig(); subCfg != nil {
					exports = subCfg.Export
				}
			}
			for _, expName := range exports {
				if expName != "" {
					taintedVars[expName] = true
				}
			}
		}
	}

	for _, st := range steps {
		if st == nil {
			continue
		}
		sp := st.spec()
		if sp == nil {
			continue
		}
		if sp.configErr != nil {
			return wrapFoxErr(ErrConfig, sp.name, sp.configErr)
		}
		if sp.aiProvider == "" && (sp.stepType != StepTypeTestCase || sp.refCase == nil) {
			if sp.hasParameters {
				noteStepRuntimeTaints(sp, false)
				continue
			}
			probeScope := cloneScopeForPreflightStepWithTaint(scope, cfg, sp, taintedVars, allSessionTainted)
			staticallySkipped := false
			if sp.when != nil {
				whenOK, _, wErr := evaluateWhenConditionSafe(sp.name, sp.when, probeScope, nil)
				if wErr == nil && !whenOK {
					staticallySkipped = true
				}
			}
			noteStepRuntimeTaints(sp, staticallySkipped)
			continue
		}

		checkOneStep := func(spItem *stepSpec, unresolvedStepParams bool) error {
			stepScope := cloneScopeForPreflightStepWithTaint(scope, cfg, spItem, taintedVars, allSessionTainted || unresolvedStepParams)
			if spItem.when != nil {
				whenOK, _, wErr := evaluateWhenConditionSafe(spItem.name, spItem.when, stepScope, nil)
				if wErr != nil {
					// Includes errWhenDeferredPreflight: runtime-dependent When guard
					// must NOT invoke spItem.refCase.GetSteps() during preflight.
					noteStepRuntimeTaints(spItem, false)
					return nil
				}
				if !whenOK {
					noteStepRuntimeTaints(spItem, true)
					return nil
				}
			}
			noteStepRuntimeTaints(spItem, false)

			if spItem.aiProvider != "" {
				enabled, err := isAIStepEnabled(spItem.aiProvider, cfg, stepScope)
				if err != nil {
					if errors.Is(err, errWhenDeferredPreflight) {
						return nil
					}
					return wrapFoxErr(ErrConfig, spItem.name, err)
				}
				if enabled {
					if _, err := resolveEffectiveAIProvider(spItem.name, spItem.aiProvider, cfg, stepScope); err != nil {
						if errors.Is(err, errWhenDeferredPreflight) {
							return nil
						}
						return err
					}
					if spItem.aiJudge != nil {
						crit := strings.TrimSpace(spItem.aiJudge.Criteria)
						if crit != "" && !strings.Contains(crit, "$") && !strings.Contains(crit, "{env}") && looksLikeRubricFilePath(crit) && stepScope != nil {
							if _, rErr := stepScope.resolveRubricFilePath(crit); rErr != nil {
								return wrapFoxErr(ErrConfig, spItem.name, rErr)
							}
						}
					}
				}
			}
			if spItem.stepType == StepTypeTestCase && spItem.refCase != nil {
				subCfg := spItem.refCase.GetConfig()
				if subCfg == nil {
					subCfg = NewConfig("")
				}
				subScope := stepScope
				if stepScope != nil {
					isolated := (subCfg != nil && subCfg.IsolatedScope) || IsSubCaseIsolationEnabled()
					explicitVars := make(map[string]any, len(spItem.literalRowVars)+len(spItem.variables))
					subTainted := make(map[string]bool)
					subAllTainted := unresolvedStepParams
					if !isolated {
						if stepScope.preflightAllSessionTainted {
							subAllTainted = true
						}
						for k := range stepScope.preflightTaintedVars {
							subTainted[k] = true
						}
						if !unresolvedStepParams {
							// Sub-case local Variables and OptionalInputs shield parent session/config taints unless explicitly passed or RequiredInputs.
							reqSet := make(map[string]bool, len(subCfg.RequiredInputs))
							for _, req := range subCfg.RequiredInputs {
								reqSet[req] = true
							}
							for k := range subCfg.Variables {
								if !reqSet[k] {
									delete(subTainted, k)
								}
							}
							for k := range subCfg.OptionalInputs {
								delete(subTainted, k)
							}
						}
					}
					for k := range spItem.literalRowVars {
						if v, ok := stepScope.step[k]; ok {
							explicitVars[k] = v
							if !unresolvedStepParams {
								delete(subTainted, k)
							}
						}
					}
					for k := range spItem.variables {
						if stepScope.preflightStaticStepVars[k] {
							if v, ok := stepScope.step[k]; ok {
								explicitVars[k] = v
								if !unresolvedStepParams {
									delete(subTainted, k)
								}
							}
						} else {
							subTainted[k] = true
						}
					}
					subScope = stepScope.cloneForSubCase(explicitVars, subCfg)
					subScope.inPreflight = true
					subScope.preflightTaintedVars = subTainted
					subScope.preflightAllSessionTainted = subAllTainted
					subScope.aiProviders = effectiveCaseAIProviders(cfg, stepScope)
					for _, cf := range subCfg.ConfigFiles {
						if raw, err := subScope.loadJSONFileBytes(cf); err == nil {
							var parsed caseConfigFileDoc
							if json.Unmarshal(raw, &parsed) == nil && parsed.AIProviders != nil {
								subScope.aiProviders = mergeAIProvidersConfig(subScope.aiProviders, parsed.AIProviders)
							}
						}
					}
					for _, df := range subCfg.DataFiles {
						_ = subScope.loadJSONFile(df)
					}
					for k, defVal := range subCfg.OptionalInputs {
						if _, inCfg := subScope.config[k]; !inCfg {
							if _, inSess := subScope.session[k]; !inSess {
								subScope.config[k] = deepCloneValue(defVal)
							}
						}
					}
					resolvePreflightConfigVarsWithTaint(subScope, subCfg.Variables)
					subScope.aiProviders = effectiveCaseAIProviders(subCfg, subScope)
				}
				if err := preflightValidateAISteps(spItem.refCase.GetSteps(), subCfg, subScope, depth+1); err != nil {
					return err
				}
			}
			return nil
		}

		if sp.aiProvider != "" && scope != nil {
			probeScope := cloneScopeForPreflightStepWithTaint(scope, cfg, sp, taintedVars, allSessionTainted)
			if enabled, err := aiStepEnabledBeforeInputs(sp, cfg, probeScope); err == nil && !enabled {
				noteStepRuntimeTaints(sp, true)
				continue
			}
		}
		if sp.hasParameters && scope != nil {
			baseProbe := cloneScopeForPreflightStepWithTaint(scope, cfg, sp, taintedVars, allSessionTainted)
			rawStepParams := sp.rawParameters
			paramsTainted := false
			if rawStr, ok := rawStepParams.(string); ok {
				expanded, expErr := baseProbe.expandPathExpr(rawStr)
				if expErr != nil {
					paramsTainted = true
				} else {
					rawStepParams = expanded
				}
			}
			if !paramsTainted {
				if rows, _, pErr := resolveParametersSpecWithScope(rawStepParams, baseProbe, "", baseProbe.baseDir, baseProbe.allowedRoot); pErr == nil && len(rows) > 0 {
					for _, row := range rows {
						childSpec := sp.forParameterRow(row)
						if err := checkOneStep(&childSpec, false); err != nil {
							return err
						}
					}
					continue
				}
			}
			// Parameter source depends on runtime variables or unresolved dynamic rows:
			// treat unbound variables as runtime-indeterminate during preflight.
			if err := checkOneStep(sp, true); err != nil {
				return err
			}
			continue
		}

		if err := checkOneStep(sp, false); err != nil {
			return err
		}
	}
	return nil
}

func resolvePreflightConfigVarsWithTaint(cp *varScope, vars map[string]any) {
	if cp == nil || len(vars) == 0 {
		return
	}
	if cp.preflightTaintedVars == nil {
		cp.preflightTaintedVars = make(map[string]bool)
	}
	pending := make([]string, 0, len(vars))
	pendingSet := make(map[string]bool, len(vars))
	for k := range vars {
		pending = append(pending, k)
		pendingSet[k] = true
	}
	slices.Sort(pending)
	cp.pendingKeys = pendingSet
	for len(pending) > 0 {
		var next []string
		progressed := false
		for _, k := range pending {
			cp.evaluatingKey = k
			ev, err := cp.evalValue(vars[k])
			if err != nil {
				next = append(next, k)
				continue
			}
			cp.config[k] = ev
			if _, shadowedInSession := cp.session[k]; !shadowedInSession && !cp.preflightAllSessionTainted {
				delete(cp.preflightTaintedVars, k)
			}
			delete(pendingSet, k)
			progressed = true
		}
		if !progressed {
			for _, unresolved := range next {
				cp.preflightTaintedVars[unresolved] = true
			}
			break
		}
		pending = next
	}
	cp.pendingKeys = nil
	cp.evaluatingKey = ""
}

func cloneScopeForPreflightStep(scope *varScope, cfg *Config, sp *stepSpec) *varScope {
	return cloneScopeForPreflightStepWithTaint(scope, cfg, sp, nil, false)
}

func cloneScopeForPreflightStepWithTaint(scope *varScope, cfg *Config, sp *stepSpec, taintedVars map[string]bool, allSessionTainted bool) *varScope {
	if scope == nil {
		return nil
	}
	taintedCopy := make(map[string]bool, len(taintedVars))
	for k, v := range taintedVars {
		if v {
			taintedCopy[k] = true
		}
	}
	staticStepVars := make(map[string]bool, len(sp.literalRowVars)+len(sp.variables))
	cp := &varScope{
		envName:                    scope.envName,
		runID:                      scope.runID,
		baseDir:                    scope.baseDir,
		allowedRoot:                scope.allowedRoot,
		dotenv:                     scope.dotenv,
		dotenvDir:                  scope.dotenvDir,
		jsonFiles:                  append([]loadedJSONFile(nil), scope.jsonFiles...),
		config:                     make(map[string]any, len(scope.config)),
		session:                    make(map[string]any, len(scope.session)),
		step:                       make(map[string]any, len(scope.step)+len(sp.literalRowVars)+len(sp.variables)),
		platform:                   make(map[string]any, len(scope.platform)),
		aiProviders:                effectiveCaseAIProviders(cfg, scope),
		inPreflight:                true,
		preflightTaintedVars:       taintedCopy,
		preflightAllSessionTainted: allSessionTainted,
		preflightStaticStepVars:    staticStepVars,
	}
	for k, v := range scope.config {
		cp.config[k] = v
	}
	for k, v := range scope.session {
		cp.session[k] = v
	}
	for k, v := range scope.step {
		cp.step[k] = v
	}
	for k, v := range scope.platform {
		cp.platform[k] = v
	}
	for k, v := range sp.literalRowVars {
		cp.step[k] = deepCloneValue(v)
		staticStepVars[k] = true
		delete(taintedCopy, k)
	}
	// Resolve step-local variables deterministically across passes: any entry
	// that resolves without touching a runtime-tainted variable is marked static;
	// any entry whose expression depends on a tainted/missing runtime variable is
	// itself marked tainted so When predicates referencing it defer until runtime.
	if len(sp.variables) > 0 {
		pending := make([]string, 0, len(sp.variables))
		pendingSet := make(map[string]bool, len(sp.variables))
		for k := range sp.variables {
			pending = append(pending, k)
			pendingSet[k] = true
		}
		slices.Sort(pending)
		cp.pendingKeys = pendingSet
		for len(pending) > 0 {
			var next []string
			progressed := false
			for _, k := range pending {
				cp.evaluatingKey = k
				ev, err := cp.evalValue(sp.variables[k])
				if err != nil {
					next = append(next, k)
					continue
				}
				cp.step[k] = ev
				staticStepVars[k] = true
				delete(taintedCopy, k)
				delete(pendingSet, k)
				progressed = true
			}
			if !progressed {
				for _, unresolved := range next {
					delete(staticStepVars, unresolved)
					taintedCopy[unresolved] = true
				}
				break
			}
			pending = next
		}
		cp.pendingKeys = nil
		cp.evaluatingKey = ""
	}
	return cp
}

func maskAISecretToken(val string) string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return ""
	}
	prefix := ""
	tokenPart := trimmed
	if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "Bearer ") {
		prefix = trimmed[:7]
		tokenPart = strings.TrimSpace(trimmed[7:])
	}
	if strings.HasPrefix(tokenPart, "sk-") && len(tokenPart) > 6 {
		return prefix + "sk-****"
	}
	if len(tokenPart) > 4 {
		return prefix + tokenPart[:3] + "****"
	}
	return prefix + "****"
}

func scrubAISecretText(apiKey, s string) string {
	key := strings.TrimSpace(apiKey)
	if key == "" || s == "" {
		return s
	}
	masked := maskAISecretToken(key)
	out := strings.ReplaceAll(s, key, masked)
	if esc := url.QueryEscape(key); esc != "" && esc != key {
		out = strings.ReplaceAll(out, esc, masked)
	}
	return out
}

func scrubAISecretErrorIfRedactOff(red *Redactor, apiKey string, err error) error {
	if err == nil || strings.TrimSpace(apiKey) == "" || (red != nil && !red.IsOff()) {
		return err
	}
	msg := err.Error()
	scrubbed := scrubAISecretText(apiKey, msg)
	if scrubbed == msg {
		return err
	}
	return newFoxErrf(KindOf(err), "", "%s", scrubbed)
}

func scrubAISecretAny(apiKey string, val any) any {
	key := strings.TrimSpace(apiKey)
	if key == "" || val == nil {
		return val
	}
	switch v := val.(type) {
	case string:
		return scrubAISecretText(key, v)
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, item := range v {
			out[k] = scrubAISecretAny(key, item)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, item := range v {
			out[k] = scrubAISecretText(key, item)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, item := range v {
			out[i] = scrubAISecretAny(key, item)
		}
		return out
	case []string:
		out := make([]string, len(v))
		for i, item := range v {
			out[i] = scrubAISecretText(key, item)
		}
		return out
	default:
		if formatScalar(val) == key {
			return maskAISecretToken(key)
		}
		return val
	}
}

func scrubAIStepReportIfRedactOff(apiKey string, rep *StepReport) {
	if rep == nil {
		return
	}
	key := strings.TrimSpace(apiKey)
	if rep.Request != nil {
		if key != "" {
			rep.Request.URL = scrubAISecretText(key, rep.Request.URL)
			rep.Request.Body = scrubAISecretText(key, rep.Request.Body)
			for i := range rep.Request.MultipartCurl {
				rep.Request.MultipartCurl[i] = scrubAISecretText(key, rep.Request.MultipartCurl[i])
			}
			for i := range rep.Request.MultipartFields {
				rep.Request.MultipartFields[i].Value = scrubAISecretText(key, rep.Request.MultipartFields[i].Value)
			}
		}
		for k, v := range rep.Request.Headers {
			if (rep.AIJudge && isBuiltInSensitiveKey(k)) || (key != "" && (strings.Contains(v, key) || strings.Contains(v, url.QueryEscape(key)))) {
				if key != "" && strings.Contains(v, key) && !strings.EqualFold(strings.TrimSpace(k), "Authorization") {
					rep.Request.Headers[k] = scrubAISecretText(key, v)
				} else {
					rep.Request.Headers[k] = maskAISecretToken(v)
				}
			}
		}
	}
	if key == "" {
		return
	}
	if rep.Response != nil {
		if rep.Response.Body != "" {
			rep.Response.Body = scrubAISecretText(key, rep.Response.Body)
		}
		for hk, vals := range rep.Response.Headers {
			for i, hv := range vals {
				vals[i] = scrubAISecretText(key, hv)
			}
			rep.Response.Headers[hk] = vals
		}
	}
	for i := range rep.Redirects {
		rep.Redirects[i].FromURL = scrubAISecretText(key, rep.Redirects[i].FromURL)
		rep.Redirects[i].ToURL = scrubAISecretText(key, rep.Redirects[i].ToURL)
	}
	for i := range rep.Attempts {
		rep.Attempts[i].Error = scrubAISecretText(key, rep.Attempts[i].Error)
	}
	for i := range rep.LoopExchanges {
		lx := &rep.LoopExchanges[i]
		tmp := StepReport{
			AIJudge:   rep.AIJudge,
			Attempts:  lx.Attempts,
			Redirects: lx.Redirects,
			Request:   lx.Request,
			Response:  lx.Response,
		}
		scrubAIStepReportIfRedactOff(key, &tmp)
		lx.Attempts = tmp.Attempts
		lx.Redirects = tmp.Redirects
		lx.Request = tmp.Request
		lx.Response = tmp.Response
	}
	if rep.AIScorecard != nil {
		for i := range rep.AIScorecard.VetoTriggered {
			rep.AIScorecard.VetoTriggered[i] = scrubAISecretText(key, rep.AIScorecard.VetoTriggered[i])
		}
		rep.AIScorecard.Reason = scrubAISecretText(key, rep.AIScorecard.Reason)
		for i := range rep.AIScorecard.KeyPointsHit {
			rep.AIScorecard.KeyPointsHit[i] = scrubAISecretText(key, rep.AIScorecard.KeyPointsHit[i])
		}
		for i := range rep.AIScorecard.KeyPointsMissed {
			rep.AIScorecard.KeyPointsMissed[i] = scrubAISecretText(key, rep.AIScorecard.KeyPointsMissed[i])
		}
	}
	for i := range rep.Extractions {
		rep.Extractions[i].Error = scrubAISecretText(key, rep.Extractions[i].Error)
		rep.Extractions[i].Value = scrubAISecretAny(key, rep.Extractions[i].Value)
	}
	for i := range rep.Assertions {
		rep.Assertions[i].Description = scrubAISecretText(key, rep.Assertions[i].Description)
		rep.Assertions[i].Message = scrubAISecretText(key, rep.Assertions[i].Message)
		rep.Assertions[i].Actual = scrubAISecretAny(key, rep.Assertions[i].Actual)
		rep.Assertions[i].Expected = scrubAISecretAny(key, rep.Assertions[i].Expected)
	}
	rep.Error = scrubAISecretText(key, rep.Error)
	rep.Name = scrubAISecretText(key, rep.Name)
	rep.SkipReason = scrubAISecretText(key, rep.SkipReason)
}

func scrubAISecretsFromCaseReportIfRedactOff(secrets map[string]bool, rep *CaseReport) {
	if rep == nil || len(secrets) == 0 {
		return
	}
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, strings.TrimSpace(k))
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	for _, key := range keys {
		rep.Error = scrubAISecretText(key, rep.Error)
		rep.BaseURL = scrubAISecretText(key, rep.BaseURL)
		rep.Name = scrubAISecretText(key, rep.Name)
		rep.SkipReason = scrubAISecretText(key, rep.SkipReason)
		for ek, ev := range rep.Exports {
			rep.Exports[ek] = scrubAISecretAny(key, ev)
		}
		for i := range rep.Steps {
			scrubAIStepReportIfRedactOff(key, &rep.Steps[i])
		}
	}
	for i := range rep.Steps {
		if sub := rep.Steps[i].SubCase; sub != nil && RedactMode(sub.RedactMode) == RedactOff {
			scrubAISecretsFromCaseReportIfRedactOff(secrets, sub)
		}
	}
}

func scrubAISecretsFromErrorIfRedactOff(red *Redactor, secrets map[string]bool, err error) error {
	if err == nil || len(secrets) == 0 || (red != nil && !red.IsOff()) {
		return err
	}
	keys := make([]string, 0, len(secrets))
	for k := range secrets {
		if strings.TrimSpace(k) != "" {
			keys = append(keys, strings.TrimSpace(k))
		}
	}
	sort.Slice(keys, func(i, j int) bool { return len(keys[i]) > len(keys[j]) })
	cur := err
	for _, key := range keys {
		cur = scrubAISecretErrorIfRedactOff(red, key, cur)
	}
	return cur
}

func bindOmittedStepDefaults(sp *stepSpec, scope *varScope) {
	if sp == nil || scope == nil {
		return
	}
	for _, rule := range sp.extractions {
		if rule.varName == "" {
			continue
		}
		isAIExtract := rule.kind == extractAIScore || rule.kind == extractAIDecision || rule.kind == extractAIReason
		if !isAIExtract && !rule.optional && sp.aiProvider == "" {
			continue
		}
		if _, exists := scope.lookupVar(rule.varName); exists {
			continue
		}
		def := any("")
		if rule.hasDefault {
			def = deepCloneValue(rule.defaultVal)
		}
		scope.setSessionVar(rule.varName, def)
	}
}

// --- Deterministic 4-Layer AI Judge Response Parser & Scorer ---

type aiMetricScores map[string]int

func (m *aiMetricScores) UnmarshalJSON(data []byte) error {
	parsed, err := scorecard.ParseMetricScoresJSON(data)
	if err != nil {
		return err
	}
	if *m != nil {
		return fmt.Errorf("duplicate metrics field")
	}
	*m = aiMetricScores(parsed)
	return nil
}

type aiFlexInt int

func (fi *aiFlexInt) UnmarshalJSON(data []byte) error {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" || trimmed == "null" {
		return nil
	}
	var raw any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&raw); err != nil {
		return err
	}
	var f float64
	switch tv := raw.(type) {
	case json.Number:
		if i64, iErr := tv.Int64(); iErr == nil {
			f = float64(i64)
		} else {
			parsed, fErr := tv.Float64()
			if fErr != nil {
				return fErr
			}
			f = parsed
		}
	case float64:
		f = tv
	case string:
		parsed, fErr := strconv.ParseFloat(strings.TrimSpace(tv), 64)
		if fErr != nil {
			return fErr
		}
		f = parsed
	default:
		return fmt.Errorf("unsupported score type %T", raw)
	}
	if math.IsNaN(f) || math.IsInf(f, 0) {
		return fmt.Errorf("non-finite score value")
	}
	if f > 1e6 {
		f = 1e6
	} else if f < -1e6 {
		f = -1e6
	}
	*fi = aiFlexInt(math.Round(f))
	return nil
}

type aiJudgeRawReply struct {
	PreconditionBlocked bool           `json:"precondition_blocked,omitempty"`
	VetoTriggered       []string       `json:"veto_triggered,omitempty"`
	Metrics             aiMetricScores `json:"metrics,omitempty"`
	LegacyScore         *aiFlexInt     `json:"score,omitempty"`
	RouteReasonable     *bool          `json:"route_reasonable,omitempty"`
	KeyPointsHit        []string       `json:"key_points_hit,omitempty"`
	KeyPointsMissed     []string       `json:"key_points_missed,omitempty"`
	Contradiction       bool           `json:"contradiction,omitempty"`
	Reason              string         `json:"reason"`
	ExplicitDecision    string         `json:"decision,omitempty"`
}

type aiJudgeEvaluation struct {
	TotalScore          int
	Reason              string
	PreconditionBlocked bool
	VetoTriggered       []string
	ClampedMetrics      map[string]int
	KeyPointsHit        []string
	KeyPointsMissed     []string
	ScoreSource         string
	MinPassOK           bool
	RouteUnreasonable   bool
	ExplicitDecision    string
}

func (e *aiJudgeEvaluation) toScorecardSummary(passThreshold int, hasThreshold bool) *AIScorecardSummary {
	if e == nil {
		return nil
	}
	th := passThreshold
	if !hasThreshold || th < 0 {
		th = defaultAIPassThreshold
	}
	var metricsCopy map[string]int
	if len(e.ClampedMetrics) > 0 {
		metricsCopy = make(map[string]int, len(e.ClampedMetrics))
		for k, v := range e.ClampedMetrics {
			metricsCopy[k] = v
		}
	}
	return &AIScorecardSummary{
		TotalScore:          e.TotalScore,
		PassThreshold:       th,
		Decision:            e.decisionForThreshold(th, hasThreshold),
		ScoreSource:         e.ScoreSource,
		PreconditionBlocked: e.PreconditionBlocked,
		RouteUnreasonable:   e.RouteUnreasonable,
		VetoTriggered:       append([]string(nil), e.VetoTriggered...),
		Metrics:             metricsCopy,
		KeyPointsHit:        append([]string(nil), e.KeyPointsHit...),
		KeyPointsMissed:     append([]string(nil), e.KeyPointsMissed...),
		Reason:              e.Reason,
	}
}

func (e *aiJudgeEvaluation) decisionForThreshold(passThreshold int, hasThreshold bool) string {
	if e == nil {
		return AIDecisionFail
	}
	if e.PreconditionBlocked {
		return AIDecisionBlocked
	}
	if len(e.VetoTriggered) > 0 {
		return AIDecisionFail
	}
	if e.RouteUnreasonable {
		return AIDecisionReview
	}
	th := passThreshold
	if !hasThreshold || th < 0 {
		th = defaultAIPassThreshold
	}
	revTh := min(defaultAIReviewThreshold, th)
	if e.TotalScore >= th && e.MinPassOK {
		return AIDecisionPass
	}
	if e.TotalScore >= revTh {
		return AIDecisionReview
	}
	return AIDecisionFail
}

func stripMarkdownJSONFence(raw string) string {
	return scorecard.StripJSONFence(raw)
}

func parseAndScoreAIJudgeResponse(resp *HTTPResponse) (*aiJudgeEvaluation, error) {
	if resp == nil || len(bytes.TrimSpace(resp.Body)) == 0 {
		return nil, fmt.Errorf("AI judge HTTP response body is empty")
	}
	if resp.StatusCode >= 400 {
		errMsg := strings.TrimSpace(gjson.GetBytes(resp.Body, "error.message").String())
		if errMsg != "" {
			return nil, fmt.Errorf("AI judge HTTP %d: %s", resp.StatusCode, errMsg)
		}
		return nil, fmt.Errorf("AI judge HTTP %d", resp.StatusCode)
	}

	rawJSON := strings.TrimSpace(string(resp.Body))
	if gjson.ValidBytes(resp.Body) {
		if contentRes := gjson.GetBytes(resp.Body, "choices.0.message.content"); contentRes.Exists() {
			rawJSON = contentRes.String()
		}
	}
	cleaned := stripMarkdownJSONFence(rawJSON)
	if cleaned == "" {
		return nil, fmt.Errorf("AI judge returned empty message content")
	}

	var parsed aiJudgeRawReply
	if err := scorecard.DecodeSingleJSON(cleaned, &parsed); err != nil {
		return nil, fmt.Errorf("decode AI judge JSON content: %w", err)
	}

	hasMetricsField := parsed.Metrics != nil
	if !parsed.PreconditionBlocked && !hasMetricsField && parsed.LegacyScore == nil && len(parsed.VetoTriggered) == 0 {
		return nil, fmt.Errorf("AI judge JSON missing `metrics` (M1..M4) or `score` field")
	}

	var legacyPtr *int
	if parsed.LegacyScore != nil {
		lv := int(*parsed.LegacyScore)
		legacyPtr = &lv
	}
	res, err := scorecard.Evaluate(scorecard.Policy{
		Metrics:                       scorecard.NativeHTTPMetrics(),
		PassThreshold:                 defaultAIPassThreshold,
		PassThresholdExplicit:         true,
		ReviewThreshold:               defaultAIReviewThreshold,
		VetoScoreCeiling:              defaultAIVetoCeiling,
		ContradictionAsVeto:           false,
		RequireKnownMetricWhenPresent: true,
	}, scorecard.Input{
		PreconditionBlocked: parsed.PreconditionBlocked,
		VetoTriggered:       parsed.VetoTriggered,
		Metrics:             map[string]int(parsed.Metrics),
		HasMetricsField:     hasMetricsField,
		LegacyScore:         legacyPtr,
		RouteReasonable:     parsed.RouteReasonable,
		Contradiction:       parsed.Contradiction,
		KeyPointsHit:        parsed.KeyPointsHit,
		KeyPointsMissed:     parsed.KeyPointsMissed,
		Reason:              parsed.Reason,
	})
	if err != nil {
		return nil, err
	}

	return &aiJudgeEvaluation{
		TotalScore:          res.TotalScore,
		Reason:              res.Reason,
		PreconditionBlocked: res.PreconditionBlocked,
		VetoTriggered:       res.VetoTriggered,
		ClampedMetrics:      res.ClampedMetrics,
		KeyPointsHit:        res.KeyPointsHit,
		KeyPointsMissed:     res.KeyPointsMissed,
		ScoreSource:         res.ScoreSource,
		MinPassOK:           res.MinPassOK,
		RouteUnreasonable:   res.RouteUnreasonable,
		ExplicitDecision:    strings.ToLower(strings.TrimSpace(parsed.ExplicitDecision)),
	}, nil
}

func (e *aiJudgeEvaluation) formatMetricsBreakdown() string {
	if e == nil || len(e.ClampedMetrics) == 0 {
		return ""
	}
	return fmt.Sprintf("M1=%d, M2=%d, M3=%d, M4=%d",
		e.ClampedMetrics["M1"], e.ClampedMetrics["M2"], e.ClampedMetrics["M3"], e.ClampedMetrics["M4"])
}

// formatAIJudgeResponseForHTML enriches the HTML report's Response Body view on `UseAI`
// steps by unescaping `choices[0].message.content` and placing a human-readable
// `fox_scorecard` summary (`total_score`, `decision`, `metrics`, `veto_triggered`,
// `key_points_hit`, `key_points_missed`, `reason`) at the top of the displayed JSON,
// while leaving raw `.fox-report.json` / `.safe-report.json` wire bodies untouched.
func formatAIJudgeResponseForHTML(st StepReport, rawBody string) string {
	trimmed := strings.TrimSpace(rawBody)
	if st.AIScorecard != nil {
		sc := st.AIScorecard
		scorecardObj := map[string]any{
			"total_score":          sc.TotalScore,
			"pass_threshold":       sc.PassThreshold,
			"decision":             sc.Decision,
			"precondition_blocked": sc.PreconditionBlocked,
			"veto_triggered":       nonNilStringSlice(sc.VetoTriggered),
			"reason":               sc.Reason,
		}
		if sc.ScoreSource != "" {
			scorecardObj["score_source"] = sc.ScoreSource
		}
		if len(sc.Metrics) > 0 {
			scorecardObj["metrics"] = sc.Metrics
		}
		if len(sc.KeyPointsHit) > 0 {
			scorecardObj["key_points_hit"] = sc.KeyPointsHit
		}
		if len(sc.KeyPointsMissed) > 0 {
			scorecardObj["key_points_missed"] = sc.KeyPointsMissed
		}
		var rawDisplay any = trimmed
		if trimmed != "" && gjson.Valid(trimmed) {
			var envelope map[string]any
			dec := json.NewDecoder(strings.NewReader(trimmed))
			dec.UseNumber()
			if dec.Decode(&envelope) == nil && envelope != nil {
				rawDisplay = envelope
			}
		}
		var buf bytes.Buffer
		enc := json.NewEncoder(&buf)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		type displayDoc struct {
			FoxScorecard map[string]any `json:"fox_scorecard"`
			RawResponse  any            `json:"llm_raw_response"`
		}
		if enc.Encode(displayDoc{FoxScorecard: scorecardObj, RawResponse: rawDisplay}) == nil {
			return strings.TrimSpace(buf.String())
		}
	}
	if trimmed == "" || !gjson.Valid(trimmed) {
		return rawBody
	}
	fakeResp := &HTTPResponse{
		StatusCode: 200,
		Body:       []byte(trimmed),
	}
	if st.Response != nil && st.Response.StatusCode > 0 {
		fakeResp.StatusCode = st.Response.StatusCode
	}
	ev, err := parseAndScoreAIJudgeResponse(fakeResp)
	if err != nil || ev == nil {
		return rawBody
	}

	threshold := defaultAIPassThreshold
	hasTh := false
	for _, a := range st.Assertions {
		if a.Kind == string(assertAIScore) {
			if th, ok := parseAIScoreThreshold(a.Expected); ok {
				threshold = th
				hasTh = true
			}
			break
		}
	}

	contentStr := trimmed
	if cRes := gjson.Get(trimmed, "choices.0.message.content"); cRes.Exists() {
		contentStr = cRes.String()
	}
	var judgeObj map[string]any
	_ = json.Unmarshal([]byte(stripMarkdownJSONFence(contentStr)), &judgeObj)

	scorecard := map[string]any{
		"total_score":          ev.TotalScore,
		"pass_threshold":       threshold,
		"decision":             ev.decisionForThreshold(threshold, hasTh),
		"precondition_blocked": ev.PreconditionBlocked,
		"veto_triggered":       nonNilStringSlice(ev.VetoTriggered),
		"reason":               ev.Reason,
	}
	if len(ev.ClampedMetrics) > 0 {
		scorecard["metrics"] = ev.ClampedMetrics
	}
	if judgeObj != nil {
		if hit, ok := judgeObj["key_points_hit"]; ok {
			scorecard["key_points_hit"] = hit
		}
		if missed, ok := judgeObj["key_points_missed"]; ok {
			scorecard["key_points_missed"] = missed
		}
	}

	var envelope map[string]any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if dec.Decode(&envelope) != nil || envelope == nil {
		return rawBody
	}
	// Put `fox_scorecard` first in deterministic JSON output for immediate visibility.
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	type displayDoc struct {
		FoxScorecard map[string]any `json:"fox_scorecard"`
		RawResponse  map[string]any `json:"llm_raw_response"`
	}
	if enc.Encode(displayDoc{FoxScorecard: scorecard, RawResponse: envelope}) != nil {
		return rawBody
	}
	return strings.TrimSpace(buf.String())
}

func nonNilStringSlice(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	return in
}
