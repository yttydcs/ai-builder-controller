package contract

type PermissionOption struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Kind            string `json:"kind,omitempty"`
	ExternalAllowed bool   `json:"externalAllowed"`
}
