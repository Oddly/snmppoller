package emit

import (
	"context"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/pmetric/pmetricotlp"
	"go.uber.org/zap"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// mockGRPCClient implements pmetricotlp.GRPCClient for testing the retry loop.
type mockGRPCClient struct {
	mu     sync.Mutex
	calls  int
	errors []error // errors to return in order; nil = success
}

func (m *mockGRPCClient) Export(_ context.Context, _ pmetricotlp.ExportRequest, _ ...grpc.CallOption) (pmetricotlp.ExportResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.calls
	m.calls++
	if idx < len(m.errors) && m.errors[idx] != nil {
		return pmetricotlp.NewExportResponse(), m.errors[idx]
	}
	return pmetricotlp.NewExportResponse(), nil
}

func TestIsRetryable(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want bool
	}{
		{"Unavailable", status.Error(codes.Unavailable, "connection refused"), true},
		{"DeadlineExceeded", status.Error(codes.DeadlineExceeded, "timeout"), true},
		{"ResourceExhausted", status.Error(codes.ResourceExhausted, "rate limited"), true},
		{"InvalidArgument", status.Error(codes.InvalidArgument, "bad request"), false},
		{"Internal", status.Error(codes.Internal, "server error"), false},
		{"PermissionDenied", status.Error(codes.PermissionDenied, "denied"), false},
		{"NonGRPCError", nil, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				// nil error is not retryable (status.FromError returns OK for nil)
				if isRetryable(nil) {
					t.Error("nil error should not be retryable")
				}
				return
			}
			got := isRetryable(tt.err)
			if got != tt.want {
				t.Errorf("isRetryable(%v) = %v, want %v", tt.err, got, tt.want)
			}
		})
	}
}

func TestExport_RetryOnTransientError(t *testing.T) {
	mock := &mockGRPCClient{
		errors: []error{
			status.Error(codes.Unavailable, "connection refused"),
			status.Error(codes.Unavailable, "connection refused"),
			nil, // succeed on third attempt
		},
	}

	e := &Emitter{
		client:            mock,
		logger:            zap.NewNop(),
		maxRetries:        3,
		retryInitialDelay: 1 * time.Millisecond,
	}

	md := pmetric.NewMetrics()
	md.ResourceMetrics().AppendEmpty()

	err := e.export(context.Background(), md)
	if err != nil {
		t.Fatalf("expected success after retry, got: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.calls != 3 {
		t.Errorf("expected 3 calls (2 failures + 1 success), got %d", mock.calls)
	}
}

func TestExport_NonRetryableError(t *testing.T) {
	mock := &mockGRPCClient{
		errors: []error{
			status.Error(codes.InvalidArgument, "bad request"),
		},
	}

	e := &Emitter{
		client:            mock,
		logger:            zap.NewNop(),
		maxRetries:        3,
		retryInitialDelay: 1 * time.Millisecond,
	}

	md := pmetric.NewMetrics()
	err := e.export(context.Background(), md)
	if err == nil {
		t.Fatal("expected error for non-retryable status")
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.calls != 1 {
		t.Errorf("expected 1 call (no retries for non-retryable), got %d", mock.calls)
	}
}

func TestExport_AllRetriesExhausted(t *testing.T) {
	mock := &mockGRPCClient{
		errors: []error{
			status.Error(codes.Unavailable, "unavailable"),
			status.Error(codes.Unavailable, "unavailable"),
			status.Error(codes.Unavailable, "unavailable"),
			status.Error(codes.Unavailable, "unavailable"),
		},
	}

	e := &Emitter{
		client:            mock,
		logger:            zap.NewNop(),
		maxRetries:        3,
		retryInitialDelay: 1 * time.Millisecond,
	}

	md := pmetric.NewMetrics()
	err := e.export(context.Background(), md)
	if err == nil {
		t.Fatal("expected error after retries exhausted")
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	// 1 initial + 3 retries = 4 total
	if mock.calls != 4 {
		t.Errorf("expected 4 calls, got %d", mock.calls)
	}
}

func TestExport_ContextCancellation(t *testing.T) {
	mock := &mockGRPCClient{
		errors: []error{
			status.Error(codes.Unavailable, "unavailable"),
			status.Error(codes.Unavailable, "unavailable"),
			status.Error(codes.Unavailable, "unavailable"),
		},
	}

	e := &Emitter{
		client:            mock,
		logger:            zap.NewNop(),
		maxRetries:        10,
		retryInitialDelay: 200 * time.Millisecond,
	}

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	md := pmetric.NewMetrics()
	err := e.export(ctx, md)
	if err == nil {
		t.Fatal("expected error from context cancellation")
	}

	// Should have been cancelled before all retries could complete
	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.calls > 3 {
		t.Errorf("expected fewer than 4 calls due to cancellation, got %d", mock.calls)
	}
}

func TestExport_SuccessOnFirstAttempt(t *testing.T) {
	mock := &mockGRPCClient{
		errors: []error{nil},
	}

	e := &Emitter{
		client:            mock,
		logger:            zap.NewNop(),
		maxRetries:        3,
		retryInitialDelay: 1 * time.Millisecond,
	}

	md := pmetric.NewMetrics()
	err := e.export(context.Background(), md)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.calls != 1 {
		t.Errorf("expected 1 call, got %d", mock.calls)
	}
}

func TestExport_MixedRetryableErrors(t *testing.T) {
	mock := &mockGRPCClient{
		errors: []error{
			status.Error(codes.DeadlineExceeded, "timeout"),
			status.Error(codes.ResourceExhausted, "rate limited"),
			nil, // succeed
		},
	}

	e := &Emitter{
		client:            mock,
		logger:            zap.NewNop(),
		maxRetries:        5,
		retryInitialDelay: 1 * time.Millisecond,
	}

	md := pmetric.NewMetrics()
	err := e.export(context.Background(), md)
	if err != nil {
		t.Fatalf("expected success, got: %v", err)
	}

	mock.mu.Lock()
	defer mock.mu.Unlock()
	if mock.calls != 3 {
		t.Errorf("expected 3 calls, got %d", mock.calls)
	}
}
