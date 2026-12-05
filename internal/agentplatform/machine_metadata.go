package agentplatform

import (
	"encoding/json"
	"net/http"
	"unicode/utf8"
)

const maximumMachineMetadataVersion int64 = 1<<53 - 1

// Description belongs to the Controller owner, independently of the Node's
// reported executable version, liveness and negotiated execution capabilities.
func (s *Server) updateMachineMetadata(st *state, r *http.Request, raw []byte) (int, any, error) {
	var input struct {
		Description     json.RawMessage `json:"description,omitempty"`
		ExpectedVersion *int64          `json:"expectedVersion"`
	}
	if err := decodeBody(raw, &input); err != nil {
		return 0, nil, err
	}
	if input.ExpectedVersion == nil || *input.ExpectedVersion < 0 || *input.ExpectedVersion > maximumMachineMetadataVersion {
		return 0, nil, invalid("expectedVersion must be a safe nonnegative integer from the current machine metadata.")
	}
	machine := st.Machines[r.PathValue("id")]
	if machine == nil || machine.Machine.OwnerID != actor(r).UserID {
		return 0, nil, missing()
	}
	description := machine.Machine.Description
	if input.Description != nil {
		var decoded *string
		if !utf8.Valid(input.Description) || json.Unmarshal(input.Description, &decoded) != nil || decoded == nil || !bounded(*decoded, 1024) {
			return 0, nil, invalid("Description must be UTF-8 text of at most 1024 characters without NUL or unsupported control characters; use an empty string to clear it.")
		}
		description = *decoded
	}
	if machine.Machine.MetadataVersion != *input.ExpectedVersion {
		return 0, nil, problem(409, "RESOURCE_CHANGED", "The machine description changed in another client; reload its metadata before retrying. Your current edits can be retained.")
	}
	if description != machine.Machine.Description {
		if machine.Machine.MetadataVersion >= maximumMachineMetadataVersion {
			return 0, nil, conflict("This machine metadata version cannot be incremented; contact the administrator before retrying.")
		}
		machine.Machine.Description = description
		machine.Machine.MetadataVersion++
	}
	view := machine.Machine
	view.Online = machineOnline(view, s.now())
	return 200, map[string]any{"machine": view}, nil
}
