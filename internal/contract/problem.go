package contract

type ErrorCode string

type Problem struct {
	Status  int
	Code    ErrorCode
	Message string
	Details map[string]any
}

func (p *Problem) Error() string { return p.Message }

func NewProblem(status int, code ErrorCode, message string) error {
	return &Problem{Status: status, Code: code, Message: message}
}
