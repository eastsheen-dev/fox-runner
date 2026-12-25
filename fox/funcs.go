package fox

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/url"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxFileBase64Bytes = 10 << 20 // 10 MiB safety limit for inline ${file_base64(...)}

// FuncContext exposes controlled read-only access to the active variable scope,
// environment name, and Scheme A asset path resolution for TemplateFuncV2 handlers.
type FuncContext struct {
	scope *varScope
}

// Get looks up a variable by name in the active case scope.
func (fc *FuncContext) Get(name string) (any, bool) {
	if fc == nil || fc.scope == nil {
		return nil, false
	}
	v, ok := fc.scope.lookupVar(name)
	if !ok {
		return nil, false
	}
	return deepCloneValue(v), true
}

// ResolveAsset resolves a relative file path against the case WorkDir / Scheme A layout.
func (fc *FuncContext) ResolveAsset(path string) (string, error) {
	if fc == nil || fc.scope == nil {
		return strings.TrimSpace(path), nil
	}
	return fc.scope.resolveAssetPath(strings.TrimSpace(path))
}

// Env returns the active target environment name (e.g. "sit").
func (fc *FuncContext) Env() string {
	if fc == nil || fc.scope == nil {
		return ""
	}
	return fc.scope.envName
}

// TemplateFunc is a dynamic function callable from ${name(arg1, arg2)}
// expressions with stringified arguments.
type TemplateFunc func(args ...string) (any, error)

// TemplateFuncV2 is a typed dynamic function receiving *FuncContext and native
// Go/JSON argument values (preserving maps, slices, numbers, and booleans).
type TemplateFuncV2 func(ctx *FuncContext, args ...any) (any, error)

var (
	templateFuncsMu sync.RWMutex
	templateFuncsV2 = map[string]TemplateFuncV2{}
	templateFuncs   = map[string]TemplateFunc{
		"timestamp":        fnTimestamp,
		"get_timestamp":    fnTimestamp,
		"timestamp_ms":     fnTimestampMs,
		"get_timestamp_ms": fnTimestampMs,
		"now":              fnNow,
		"today":            fnToday,
		"date_offset":      fnDateOffset,
		"day_start_ms":     fnDayStartMs,
		"day_start_ms_str": fnDayStartMsStr,
		"day_end_ms":       fnDayEndMs,
		"day_end_ms_str":   fnDayEndMsStr,
		"uuid":             fnUUID,
		"rand_int":         fnRandInt,
		"rand_int_str":     fnRandIntStr,
		"rand_float":       fnRandFloat,
		"rand_float_str":   fnRandFloatStr,
		"rand_date":        fnRandDate,
		"rand_choice":      fnRandChoice,
		"rand_str":         fnRandStr,
		"md5":              fnMD5,
		"sha1":             fnSHA1,
		"sha256":           fnSHA256,
		"hmac_sha256":      fnHMACSHA256,
		"base64_encode":    fnBase64Encode,
		"base64_decode":    fnBase64Decode,
		"url_encode":       fnURLEncode,
		"url_decode":       fnURLDecode,
		"path_encode":      fnPathEncode,
		"upper":            fnUpper,
		"lower":            fnLower,
	}
)

func init() {
	templateFuncsV2["file_base64"] = fnFileBase64V2
}

// RegisterFunc registers a string-argument custom template function callable via ${name(...)}.
// Thread-safe; registering an existing name replaces any previous V1 or V2 handler.
func RegisterFunc(name string, fn TemplateFunc) {
	name = strings.TrimSpace(name)
	if name == "" || fn == nil {
		return
	}
	templateFuncsMu.Lock()
	delete(templateFuncsV2, name)
	templateFuncs[name] = fn
	templateFuncsMu.Unlock()
}

// RegisterFuncV2 registers a typed custom template function callable via ${name(...)}.
// Whole-value variable arguments (e.g. $obj, $num) preserve their native Go/JSON types.
func RegisterFuncV2(name string, fn TemplateFuncV2) {
	name = strings.TrimSpace(name)
	if name == "" || fn == nil {
		return
	}
	templateFuncsMu.Lock()
	delete(templateFuncs, name)
	templateFuncsV2[name] = fn
	templateFuncsMu.Unlock()
}

func lookupTemplateFuncAny(name string) (TemplateFunc, TemplateFuncV2, bool) {
	templateFuncsMu.RLock()
	fn2, ok2 := templateFuncsV2[name]
	if ok2 {
		templateFuncsMu.RUnlock()
		return nil, fn2, true
	}
	fn1, ok1 := templateFuncs[name]
	templateFuncsMu.RUnlock()
	return fn1, nil, ok1
}

// evalTemplateFunc parses and evaluates `${funcName(arg1, arg2)}` without a variable scope.
func evalTemplateFunc(expr string) (any, bool, error) {
	return evalTemplateFuncWithScope(expr, nil)
}

// evalTemplateFuncWithScope parses `${funcName(arg1, arg2)}`, resolves any `$var`
// or nested `${...}` references inside each argument against scope (preserving
// native types for V2 functions), and invokes the registered function.
func evalTemplateFuncWithScope(expr string, scope *varScope) (any, bool, error) {
	openIdx := strings.IndexByte(expr, '(')
	if openIdx <= 0 || !strings.HasSuffix(expr, ")") {
		return nil, false, nil
	}
	name := strings.TrimSpace(expr[:openIdx])
	if !isFuncIdent(name) {
		return nil, false, nil
	}
	fn1, fn2, ok := lookupTemplateFuncAny(name)
	if !ok {
		return nil, true, fmt.Errorf("unknown template function %q", name)
	}
	rawArgs := strings.TrimSpace(expr[openIdx+1 : len(expr)-1])
	parsedArgs := splitFuncArgs(rawArgs)

	typedArgs := make([]any, len(parsedArgs))
	for i, a := range parsedArgs {
		if scope != nil && strings.Contains(a, "$") {
			ev, err := scope.evalValue(a)
			if err != nil {
				return nil, true, fmt.Errorf("function %s arg %d (%q): %w", name, i+1, a, err)
			}
			typedArgs[i] = ev
		} else if strings.Contains(a, "$$") {
			typedArgs[i] = strings.ReplaceAll(a, "$$", "$")
		} else {
			typedArgs[i] = a
		}
	}

	if fn2 != nil {
		val, err := invokeTemplateFuncV2Safe(name, fn2, &FuncContext{scope: scope}, typedArgs...)
		if err != nil {
			return nil, true, fmt.Errorf("function %s(%s): %w", name, rawArgs, err)
		}
		return val, true, nil
	}

	strArgs := make([]string, len(typedArgs))
	for i, v := range typedArgs {
		strArgs[i] = formatScalar(v)
	}
	val, err := invokeTemplateFuncSafe(name, fn1, strArgs...)
	if err != nil {
		return nil, true, fmt.Errorf("function %s(%s): %w", name, rawArgs, err)
	}
	return val, true, nil
}

func invokeTemplateFuncSafe(name string, fn TemplateFunc, args ...string) (val any, err error) {
	defer func() {
		if p := recover(); p != nil {
			val = nil
			err = newFoxErrf(ErrInternal, "", "panic in template function %q: %v\n%s", name, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	return fn(args...)
}

func invokeTemplateFuncV2Safe(name string, fn TemplateFuncV2, ctx *FuncContext, args ...any) (val any, err error) {
	defer func() {
		if p := recover(); p != nil {
			val = nil
			err = newFoxErrf(ErrInternal, "", "panic in template function %q: %v\n%s", name, p, truncateStackBytes(debug.Stack(), 2048))
		}
	}()
	return fn(ctx, args...)
}

func isFuncIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || (i > 0 && c >= '0' && c <= '9') {
			continue
		}
		return false
	}
	return true
}

func splitFuncArgs(raw string) []string {
	if raw == "" {
		return nil
	}
	var (
		rawSegs    []string
		cur        strings.Builder
		quote      byte
		escaped    bool
		parenDepth int
		braceDepth int
	)
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		if escaped {
			cur.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' && quote != 0 {
			cur.WriteByte(c)
			escaped = true
			continue
		}
		if quote != 0 {
			cur.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		if (c == '"' || c == '\'') && parenDepth == 0 && braceDepth == 0 {
			quote = c
			cur.WriteByte(c)
			continue
		}
		switch c {
		case '(':
			parenDepth++
		case ')':
			if parenDepth > 0 {
				parenDepth--
			}
		case '{':
			braceDepth++
		case '}':
			if braceDepth > 0 {
				braceDepth--
			}
		case ',':
			if parenDepth == 0 && braceDepth == 0 {
				rawSegs = append(rawSegs, cur.String())
				cur.Reset()
				continue
			}
		}
		cur.WriteByte(c)
	}
	rawSegs = append(rawSegs, cur.String())

	args := make([]string, len(rawSegs))
	for i, seg := range rawSegs {
		args[i] = unquoteBalancedFuncArg(strings.TrimSpace(seg))
	}
	return args
}

// unquoteBalancedFuncArg strips matching outer single or double quotes when the
// entire trimmed argument is a single quoted literal, preserving any leading or
// trailing whitespace inside the quotes (e.g. `" : "` -> ` : `).
func unquoteBalancedFuncArg(seg string) string {
	if len(seg) < 2 {
		return seg
	}
	q := seg[0]
	if (q != '"' && q != '\'') || seg[len(seg)-1] != q {
		return seg
	}
	var b strings.Builder
	b.Grow(len(seg) - 2)
	escaped := false
	for i := 1; i < len(seg)-1; i++ {
		c := seg[i]
		if escaped {
			b.WriteByte(c)
			escaped = false
			continue
		}
		if c == '\\' {
			escaped = true
			continue
		}
		if c == q {
			// Quote closed before end of segment (e.g. `"a" + "b"`): not a single literal.
			return seg
		}
		b.WriteByte(c)
	}
	if escaped {
		return seg
	}
	return b.String()
}

func fnTimestamp(args ...string) (any, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("expected 0 arguments, got %d", len(args))
	}
	return time.Now().Unix(), nil
}

func fnTimestampMs(args ...string) (any, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("expected 0 arguments, got %d", len(args))
	}
	return time.Now().UnixMilli(), nil
}

func fnNow(args ...string) (any, error) {
	layout := "2006-01-02 15:04:05"
	if len(args) == 1 && args[0] != "" {
		layout = args[0]
	} else if len(args) > 1 {
		return nil, fmt.Errorf("expected at most 1 argument, got %d", len(args))
	}
	return time.Now().Format(layout), nil
}

func fnToday(args ...string) (any, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("expected 0 arguments, got %d", len(args))
	}
	return time.Now().Format("2006-01-02"), nil
}

func parseOptionalOffsetDays(args []string) (int, error) {
	if len(args) == 0 || strings.TrimSpace(args[0]) == "" {
		return 0, nil
	}
	days, err := strconv.Atoi(strings.TrimSpace(args[0]))
	if err != nil {
		return 0, fmt.Errorf("invalid offset days %q: %w", args[0], err)
	}
	return days, nil
}

func fnDateOffset(args ...string) (any, error) {
	if len(args) < 1 || len(args) > 2 {
		return nil, fmt.Errorf("expected 1 or 2 arguments (offset_days[, layout]), got %d", len(args))
	}
	days, err := strconv.Atoi(strings.TrimSpace(args[0]))
	if err != nil {
		return nil, fmt.Errorf("invalid offset days %q: %w", args[0], err)
	}
	layout := "2006-01-02"
	if len(args) == 2 && args[1] != "" {
		layout = args[1]
	}
	return time.Now().AddDate(0, 0, days).Format(layout), nil
}

func fnDayStartMs(args ...string) (any, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("expected at most 1 argument (offset_days), got %d", len(args))
	}
	days, err := parseOptionalOffsetDays(args)
	if err != nil {
		return nil, err
	}
	t := time.Now().AddDate(0, 0, days)
	start := time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
	return start.UnixMilli(), nil
}

func fnDayStartMsStr(args ...string) (any, error) {
	v, err := fnDayStartMs(args...)
	if err != nil {
		return nil, err
	}
	return strconv.FormatInt(v.(int64), 10), nil
}

func fnDayEndMs(args ...string) (any, error) {
	if len(args) > 1 {
		return nil, fmt.Errorf("expected at most 1 argument (offset_days), got %d", len(args))
	}
	days, err := parseOptionalOffsetDays(args)
	if err != nil {
		return nil, err
	}
	t := time.Now().AddDate(0, 0, days)
	end := time.Date(t.Year(), t.Month(), t.Day(), 23, 59, 59, 0, t.Location())
	return end.UnixMilli(), nil
}

func fnDayEndMsStr(args ...string) (any, error) {
	v, err := fnDayEndMs(args...)
	if err != nil {
		return nil, err
	}
	return strconv.FormatInt(v.(int64), 10), nil
}

func fnRandChoice(args ...string) (any, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("expected at least 1 candidate argument, got 0")
	}
	idx, err := cryptoRandInt64(0, int64(len(args)-1))
	if err != nil {
		return nil, err
	}
	return args[idx], nil
}

func fnUUID(args ...string) (any, error) {
	if len(args) != 0 {
		return nil, fmt.Errorf("expected 0 arguments, got %d", len(args))
	}
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}

func cryptoRandInt64(min, max int64) (int64, error) {
	if min > max {
		return 0, fmt.Errorf("min (%d) > max (%d)", min, max)
	}
	if min == max {
		return min, nil
	}
	span := big.NewInt(0).Sub(big.NewInt(max), big.NewInt(min))
	span.Add(span, big.NewInt(1))
	n, err := rand.Int(rand.Reader, span)
	if err != nil {
		return 0, err
	}
	return min + n.Int64(), nil
}

func fnRandInt(args ...string) (any, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("expected 2 arguments (min, max), got %d", len(args))
	}
	minVal, err := strconv.ParseInt(args[0], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid min %q: %w", args[0], err)
	}
	maxVal, err := strconv.ParseInt(args[1], 10, 64)
	if err != nil {
		return nil, fmt.Errorf("invalid max %q: %w", args[1], err)
	}
	return cryptoRandInt64(minVal, maxVal)
}

func fnRandIntStr(args ...string) (any, error) {
	v, err := fnRandInt(args...)
	if err != nil {
		return nil, err
	}
	return strconv.FormatInt(v.(int64), 10), nil
}

func sampleRandFloat(args ...string) (float64, int, error) {
	if len(args) < 2 || len(args) > 3 {
		return 0, 0, fmt.Errorf("expected 2 or 3 arguments (min, max[, decimals]), got %d", len(args))
	}
	minVal, err := strconv.ParseFloat(args[0], 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid min %q: %w", args[0], err)
	}
	maxVal, err := strconv.ParseFloat(args[1], 64)
	if err != nil {
		return 0, 0, fmt.Errorf("invalid max %q: %w", args[1], err)
	}
	if minVal > maxVal {
		return 0, 0, fmt.Errorf("min (%v) > max (%v)", minVal, maxVal)
	}
	decimals := 2
	if len(args) == 3 {
		d, err := strconv.Atoi(args[2])
		if err != nil || d < 0 || d > 6 {
			return 0, 0, fmt.Errorf("decimals must be integer in [0, 6], got %q", args[2])
		}
		decimals = d
	}
	scale := math.Pow10(decimals)
	minScaled := int64(math.Ceil(minVal * scale))
	maxScaled := int64(math.Floor(maxVal * scale))
	if minScaled > maxScaled {
		return minVal, decimals, nil
	}
	picked, err := cryptoRandInt64(minScaled, maxScaled)
	if err != nil {
		return 0, 0, err
	}
	return float64(picked) / scale, decimals, nil
}

func fnRandFloat(args ...string) (any, error) {
	val, _, err := sampleRandFloat(args...)
	if err != nil {
		return nil, err
	}
	return val, nil
}

func fnRandFloatStr(args ...string) (any, error) {
	val, decimals, err := sampleRandFloat(args...)
	if err != nil {
		return nil, err
	}
	return fmt.Sprintf("%.*f", decimals, val), nil
}

func parseDateBound(raw string, isEnd bool) (time.Time, error) {
	raw = strings.TrimSpace(raw)
	if len(raw) == 4 {
		if isEnd {
			raw += "-12-31"
		} else {
			raw += "-01-01"
		}
	}
	return time.Parse("2006-01-02", raw)
}

func fnRandDate(args ...string) (any, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("expected 2 arguments (start, end), got %d", len(args))
	}
	start, err := parseDateBound(args[0], false)
	if err != nil {
		return nil, fmt.Errorf("invalid start date %q (want YYYY-MM-DD): %w", args[0], err)
	}
	end, err := parseDateBound(args[1], true)
	if err != nil {
		return nil, fmt.Errorf("invalid end date %q (want YYYY-MM-DD): %w", args[1], err)
	}
	if start.After(end) {
		return nil, fmt.Errorf("start date %s is after end date %s", args[0], args[1])
	}
	days := int64(end.Sub(start) / (24 * time.Hour))
	offset, err := cryptoRandInt64(0, days)
	if err != nil {
		return nil, err
	}
	return start.AddDate(0, 0, int(offset)).Format("2006-01-02"), nil
}

func fnRandStr(args ...string) (any, error) {
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	length := 8
	if len(args) == 1 {
		n, err := strconv.Atoi(args[0])
		if err != nil || n <= 0 || n > 1024 {
			return nil, fmt.Errorf("length must be in [1, 1024], got %q", args[0])
		}
		length = n
	} else if len(args) > 1 {
		return nil, fmt.Errorf("expected at most 1 argument (length), got %d", len(args))
	}
	var b strings.Builder
	b.Grow(length)
	maxIdx := int64(len(alphabet) - 1)
	for i := 0; i < length; i++ {
		idx, err := cryptoRandInt64(0, maxIdx)
		if err != nil {
			return nil, err
		}
		b.WriteByte(alphabet[idx])
	}
	return b.String(), nil
}

func fnMD5(args ...string) (any, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("expected at least 1 argument, got 0")
	}
	sum := md5.Sum([]byte(strings.Join(args, "")))
	return hex.EncodeToString(sum[:]), nil
}

func fnSHA1(args ...string) (any, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("expected at least 1 argument, got 0")
	}
	sum := sha1.Sum([]byte(strings.Join(args, "")))
	return hex.EncodeToString(sum[:]), nil
}

func fnSHA256(args ...string) (any, error) {
	if len(args) == 0 {
		return nil, fmt.Errorf("expected at least 1 argument, got 0")
	}
	sum := sha256.Sum256([]byte(strings.Join(args, "")))
	return hex.EncodeToString(sum[:]), nil
}

func fnHMACSHA256(args ...string) (any, error) {
	if len(args) != 2 {
		return nil, fmt.Errorf("expected 2 arguments (key, message), got %d", len(args))
	}
	mac := hmac.New(sha256.New, []byte(args[0]))
	_, _ = mac.Write([]byte(args[1]))
	return hex.EncodeToString(mac.Sum(nil)), nil
}

func fnBase64Encode(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	return base64.StdEncoding.EncodeToString([]byte(args[0])), nil
}

func fnBase64Decode(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	decoded, err := base64.StdEncoding.DecodeString(args[0])
	if err != nil {
		return nil, fmt.Errorf("invalid base64: %w", err)
	}
	return string(decoded), nil
}

func fnFileBase64V2(ctx *FuncContext, args ...any) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 non-empty file path argument")
	}
	rawPath := strings.TrimSpace(formatScalar(args[0]))
	if rawPath == "" {
		return nil, fmt.Errorf("expected 1 non-empty file path argument")
	}
	resolved, err := ctx.ResolveAsset(rawPath)
	if err != nil {
		return nil, err
	}
	allowedRoot := ""
	if ctx != nil && ctx.scope != nil {
		allowedRoot = ctx.scope.allowedRoot
	}
	return readFileAsBase64(allowedRoot, resolved)
}

// readFileAsBase64 reads path through openInWorkspace so the size check and the
// read operate on the same root-anchored file handle.
func readFileAsBase64(allowedRoot, path string) (string, error) {
	f, err := openInWorkspace(allowedRoot, path, os.O_RDONLY, 0)
	if err != nil {
		return "", fmt.Errorf("open file %q: %w", path, err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat file %q: %w", path, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("path %q is a directory", path)
	}
	if info.Size() > maxFileBase64Bytes {
		return "", fmt.Errorf("file %q size %d exceeds %d bytes limit", path, info.Size(), maxFileBase64Bytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBase64Bytes+1))
	if err != nil {
		return "", fmt.Errorf("read file %q: %w", path, err)
	}
	if int64(len(raw)) > maxFileBase64Bytes {
		return "", fmt.Errorf("file %q exceeds %d bytes limit", path, maxFileBase64Bytes)
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

func fnURLEncode(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	return url.QueryEscape(args[0]), nil
}

func fnPathEncode(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	return url.PathEscape(args[0]), nil
}

func fnURLDecode(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	decoded, err := url.QueryUnescape(args[0])
	if err != nil {
		return nil, fmt.Errorf("invalid url-encoded string: %w", err)
	}
	return decoded, nil
}

func fnUpper(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	return strings.ToUpper(args[0]), nil
}

func fnLower(args ...string) (any, error) {
	if len(args) != 1 {
		return nil, fmt.Errorf("expected 1 argument, got %d", len(args))
	}
	return strings.ToLower(args[0]), nil
}
