package controlhttp

import (
	"testing"

	"github.com/ai-builder/controller/internal/contract"
)

func TestCommandResultOutbox(t *testing.T) {
	for _, tc := range []struct {
		status int
		code   contract.ErrorCode
		accept bool
	}{
		{409, "ACK_STALE", true},
		{409, "CASE_LEASE_STALE", true},
		{409, "INSTANCE_CHANGED", true},
		{409, "WORKSPACE_OPERATION_INTERRUPTED", true},
		{404, "NOT_FOUND", true},
		{400, "INVALID_REQUEST", false},
		{403, "COMMAND_FORBIDDEN", false},
		{403, "SESSION_FORBIDDEN", false},
		{409, "EVENT_CONFLICT", false},
		{409, "SEQUENCE_CONFLICT", false},
	} {
		err := contract.NewProblem(tc.status, tc.code, "receipt")
		status, body, got := commandResultResponse(err)
		if tc.accept {
			if status != 200 || got != nil || !body.(map[string]bool)["ok"] {
				t.Fatalf("%s was not acknowledged", tc.code)
			}
		} else if got != err || staleOutboxReceipt(err) {
			t.Fatalf("%s must propagate", tc.code)
		}
	}
}
