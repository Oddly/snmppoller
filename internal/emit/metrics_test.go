package emit

import (
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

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
