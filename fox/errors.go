package fox

import (
	"context"
	"errors"
	"fmt"
)

// ErrKind classifies execution, validation, configuration, and delivery errors
// for CLI exit codes and fox.safe-report/v1 diagnostics.
type ErrKind string

const (
	ErrAssertion ErrKind = "assertion"
	ErrExtract   ErrKind = "extract"
	ErrTransport ErrKind = "transport"
	ErrTimeout   ErrKind = "timeout"
	ErrConfig    ErrKind = "config"
	ErrGate      ErrKind = "gate"
	ErrCancelled ErrKind = "cancelled"
	ErrInternal  ErrKind = "internal"
	ErrDelivery  ErrKind = "delivery"
)

// FoxError wraps an underlying error with an explicit ErrKind and optional Step name.
type FoxError struct {
	Kind ErrKind
	Step string
	Err  error
}

func (e *FoxError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *FoxError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

func wrapFoxErr(kind ErrKind, step string, err error) error {
	if err == nil {
		return nil
	}
	var existing *FoxError
	if errors.As(err, &existing) {
		return err
	}
	return &FoxError{Kind: kind, Step: step, Err: err}
}

func newFoxErrf(kind ErrKind, step, format string, args ...any) error {
	return &FoxError{Kind: kind, Step: step, Err: fmt.Errorf(format, args...)}
}

// KindOf extracts the ErrKind of err, honoring any explicit *FoxError first,
// then context cancellation/deadline sentinels, and defaulting to ErrAssertion.
func KindOf(err error) ErrKind {
	if err == nil {
		return ""
	}
	var fe *FoxError
	if errors.As(err, &fe) && fe.Kind != "" {
		return fe.Kind
	}
	if errors.Is(err, context.Canceled) {
		return ErrCancelled
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrTimeout
	}
	return ErrAssertion
}
