package fox

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// PlatformRunConfig binds a fox batch execution to platform metadata
// (tenant/project/module/runId/injected variables) and optional safe-report/v1
// file output or HTTP callback delivery.
type PlatformRunConfig struct {
	RunID                string
	Env                  string
	CollectionID         string
	EnvironmentID        string
	RowID                string
	TenantID             string
	ProjectID            string
	BusinessModuleID     string
	WorkspaceID          string
	IdentityID           string
	RequestHash          string
	WorkDir              string
	FailurePolicy        FailurePolicy
	Variables            map[string]any
	ReportDir            string
	ReportFormats        []ReportFormat
	SafeReportOut        string
	JUnitReportOut       string
	HTMLReportOut        string
	JUnitSuiteName       string
	JUnitClassName       string
	JUnitHTTPDetail      JUnitHTTPDetailMode
	CallbackURL          string
	CallbackToken        string
	CallbackTokenFile    string
	CallbackRequireHTTPS bool
	CallbackTimeout      time.Duration
	CallbackRetryBackoff time.Duration
}

// RunPlatform configures the runner for platform/CI batch execution, runs all
// selected CaseEntries, writes reports (including schema-valid fox.safe-report/v1),
// and optionally delivers the safe-report/v1 payload to CallbackURL.
func (r *Runner) RunPlatform(cfg PlatformRunConfig, entries []CaseEntry) (*RunReport, error) {
	return r.RunPlatformContext(r.defaultContext(), cfg, entries)
}

// RunPlatformContext executes RunPlatform under ctx, using an independent bounded
// flush context so partial/cancelled reports are still delivered on SIGINT/SIGTERM.
func (r *Runner) RunPlatformContext(ctx context.Context, cfg PlatformRunConfig, entries []CaseEntry) (*RunReport, error) {
	if ctx == nil {
		ctx = r.defaultContext()
	}
	r.resetLastResults()

	// Clone per-invocation Runner state so reusing the same *Runner across
	// sequential or concurrent platform jobs never leaks variables, RunID, WorkDir, or report paths.
	exec := r.cloneForExecution()

	// Establish multi-tenant platformMode and enforce its --update-schemas gate
	// BEFORE toolchain/env capability checks so Go 1.24 and Go 1.25+ return the
	// exact same ErrConfig tenant policy error.
	if cfg.TenantID != "" {
		if strings.TrimSpace(cfg.ProjectID) == "" || strings.TrimSpace(cfg.BusinessModuleID) == "" {
			return nil, newFoxErrf(ErrConfig, "", "platform mode (tenantId=%q) requires non-empty projectId and businessModuleId", cfg.TenantID)
		}
		exec.platformMode = true
		if exec.updateSchemas {
			return nil, newFoxErrf(ErrConfig, "", "platform mode does not allow --update-schemas")
		}
		if exec.redactor == nil {
			exec.redactor = NewRedactor(RedactMask, false)
		} else if exec.redactor.IsOff() {
			exec.redactor = exec.redactor.CloneWith(RedactMask, nil)
		}
	}
	if strings.TrimSpace(string(cfg.JUnitHTTPDetail)) != "" {
		exec.WithJUnitHTTPDetail(cfg.JUnitHTTPDetail)
	}
	if err := exec.envConfigError(); err != nil {
		return nil, err
	}
	if cfg.CallbackURL != "" {
		if err := exec.validateCallbackURL(cfg.CallbackURL, cfg.CallbackRequireHTTPS); err != nil {
			return nil, err
		}
	}
	resolvedToken, err := resolveCallbackToken(cfg.CallbackTokenFile, cfg.CallbackToken)
	if err != nil {
		return nil, err
	}
	cfg.CallbackToken = resolvedToken
	if cfg.CallbackToken != "" && exec.redactor != nil {
		exec.redactor.TrackCredential(cfg.CallbackToken)
	}

	if cfg.Env != "" {
		exec.WithEnv(cfg.Env)
	}
	if cfg.RunID != "" {
		exec.WithRunID(cfg.RunID)
	}
	if cfg.WorkDir != "" {
		exec.WithWorkDir(cfg.WorkDir)
	}
	if cfg.FailurePolicy != "" {
		exec.WithFailurePolicy(cfg.FailurePolicy)
	}
	if len(cfg.Variables) > 0 {
		exec.WithPlatformVars(cfg.Variables)
	}
	if exec.redactor != nil && len(exec.platformVars) > 0 {
		exec.redactor.ObserveMap(exec.platformVars)
	}
	if cfg.ReportDir != "" {
		exec.WithReportDir(cfg.ReportDir)
	}
	if len(cfg.ReportFormats) > 0 {
		exec.WithReportFormats(cfg.ReportFormats...)
	}
	if cfg.SafeReportOut != "" {
		exec.WithSafeReportOut(cfg.SafeReportOut)
	}
	if cfg.JUnitReportOut != "" {
		exec.WithJUnitReportOut(cfg.JUnitReportOut)
	}
	if cfg.HTMLReportOut != "" {
		exec.WithHTMLReportOut(cfg.HTMLReportOut)
	}
	if cfg.JUnitSuiteName != "" || cfg.JUnitClassName != "" || exec.redactor != nil {
		junitOpts := exec.junitReportOpts
		if cfg.JUnitSuiteName != "" {
			junitOpts.SuiteName = cfg.JUnitSuiteName
		}
		if cfg.JUnitClassName != "" {
			junitOpts.ClassName = cfg.JUnitClassName
		}
		if junitOpts.Redactor == nil {
			junitOpts.Redactor = exec.redactor
		}
		exec.WithJUnitReportOptions(junitOpts)
	}

	safeOpts := SafeReportOptions{
		CollectionID:     cfg.CollectionID,
		EnvironmentID:    nonEmptyOr(cfg.EnvironmentID, cfg.Env),
		RowID:            cfg.RowID,
		TenantID:         cfg.TenantID,
		ProjectID:        cfg.ProjectID,
		BusinessModuleID: cfg.BusinessModuleID,
		WorkspaceID:      cfg.WorkspaceID,
		IdentityID:       cfg.IdentityID,
		RequestHash:      strings.TrimSpace(cfg.RequestHash),
		WorkDir:          cfg.WorkDir,
		FailurePolicy:    cfg.FailurePolicy,
		Redactor:         exec.redactor,
	}
	exec.WithSafeReportOptions(safeOpts)

	runErr := exec.RunSuiteContext(ctx, entries)
	rep := exec.LastReport()
	r.setLastResults(rep, exec.LastHTMLReportPath(), exec.LastJUnitReportPath())

	if cfg.CallbackURL != "" && rep != nil {
		flushCtx, cancelFlush := context.WithTimeout(context.Background(), 15*time.Second)
		cbErr := exec.deliverSafeReportCallback(flushCtx, cfg, rep, safeOpts)
		cancelFlush()
		if cbErr != nil {
			if runErr != nil {
				return rep, scrubError(exec.redactor, wrapFoxErr(KindOf(runErr), "", fmt.Errorf("%w; report callback failed: %v", runErr, cbErr)))
			}
			return rep, scrubError(exec.redactor, wrapFoxErr(ErrDelivery, "", fmt.Errorf("report callback failed: %w", cbErr)))
		}
	}
	return rep, scrubError(exec.redactor, runErr)
}

func resolveCallbackToken(tokenFile, directToken string) (string, error) {
	if p := strings.TrimSpace(tokenFile); p != "" {
		raw, err := os.ReadFile(p)
		if err != nil {
			return "", newFoxErrf(ErrConfig, "", "read callback token file %q: %w", p, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	if envTok := strings.TrimSpace(os.Getenv("FOX_CALLBACK_TOKEN")); envTok != "" {
		return envTok, nil
	}
	return strings.TrimSpace(directToken), nil
}

func (r *Runner) validateCallbackURL(rawURL string, requireHTTPS bool) error {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return newFoxErrf(ErrConfig, "", "invalid callback URL %q (expected http:// or https://)", rawURL)
	}
	if u.Scheme == "http" && !isLoopbackHost(u.Hostname()) {
		if requireHTTPS {
			return newFoxErrf(ErrConfig, "", "plaintext HTTP callback URL %q rejected by --callback-require-https", rawURL)
		}
		r.logf("[WARN] callback URL %q uses plaintext HTTP on non-loopback host\n", rawURL)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func (r *Runner) deliverSafeReportCallback(ctx context.Context, cfg PlatformRunConfig, rep *RunReport, opts SafeReportOptions) error {
	payload, err := rep.MarshalSafeReportV1(opts)
	if err != nil {
		return wrapFoxErr(ErrDelivery, "", err)
	}
	timeout := cfg.CallbackTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	baseWait := cfg.CallbackRetryBackoff
	if baseWait <= 0 {
		baseWait = time.Second
	}
	client := r.clientFor(timeout, true)

	const maxAttempts = 4 // 1 initial + 3 retries (1s, 2s, 4s)
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		if attempt > 0 {
			wait := baseWait * time.Duration(1<<(attempt-1))
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return wrapFoxErr(ErrDelivery, "", fmt.Errorf("callback flush timeout after %d attempts: %w", attempt, lastErr))
			case <-timer.C:
			}
		}
		reqCtx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, cfg.CallbackURL, bytes.NewReader(payload))
		if err != nil {
			cancel()
			return wrapFoxErr(ErrConfig, "", err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Fox-Run-Id", rep.RunID)
		req.Header.Set("Idempotency-Key", rep.RunID)
		if cfg.TenantID != "" {
			req.Header.Set("X-Fox-Tenant-Id", cfg.TenantID)
		}
		if cfg.ProjectID != "" {
			req.Header.Set("X-Fox-Project-Id", cfg.ProjectID)
		}
		if cfg.CallbackToken != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.CallbackToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			cancel()
			lastErr = err
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		_ = resp.Body.Close()
		cancel()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		lastErr = fmt.Errorf("callback %s returned HTTP %d: %s", cfg.CallbackURL, resp.StatusCode, strings.TrimSpace(string(body)))
		// Retry only 429 Too Many Requests and 5xx Server Errors; fail immediately on other 4xx.
		if resp.StatusCode != http.StatusTooManyRequests && resp.StatusCode < 500 {
			return wrapFoxErr(ErrDelivery, "", lastErr)
		}
	}
	return wrapFoxErr(ErrDelivery, "", lastErr)
}
