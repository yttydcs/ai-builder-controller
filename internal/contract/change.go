package contract

// Change identifies an entity written by a committed operation. MachineID
// identifies the Node or machine subscription that needs to be woken.
type Change struct {
	Kind          string   `json:"kind"`
	ID            EntityID `json:"id"`
	MachineID     EntityID `json:"machineId,omitempty"`
	Deleted       bool     `json:"deleted,omitempty"`
	FirstSequence int64    `json:"firstSequence,omitempty"`
	LastSequence  int64    `json:"lastSequence,omitempty"`
}

type CommittedChanges []Change
