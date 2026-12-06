package agentplatform

// Build metadata injected at link time via -ldflags during CI builds.
var (
	BuildVersion = "dev"
	BuildChannel = "dev"
	BuildCommit  = ""
	BuildTime    = ""
)
