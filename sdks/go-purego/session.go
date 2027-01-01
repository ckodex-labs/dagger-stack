package gopurego

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// DefaultSessionConnectTimeout is the safe default connect timeout for offline sessions.
const DefaultSessionConnectTimeout = 30 * time.Second

// SessionConfig configures an offline Dagger session without downloading binaries.
type SessionConfig struct {
	WorkdirPath          string
	ConfigPath           string
	LoadWorkspaceModules bool
	CLIPath              string
	ConnectTimeout       time.Duration
	ExecuteTimeout       time.Duration
}

// DefaultSessionConfig returns a SessionConfig initialized with safe offline defaults.
func DefaultSessionConfig() SessionConfig {
	return SessionConfig{
		ConnectTimeout: DefaultSessionConnectTimeout,
	}
}

// ParseSessionPortURI validates a DAGGER_SESSION_PORT string (integer 1..=65535)
// and returns the strict loopback HTTP session URI "http://127.0.0.1:<port>/query".
func ParseSessionPortURI(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", &AbiError{
			Status:  StatusErrInvalidArg,
			Message: "invalid DAGGER_SESSION_PORT '': expected integer 1..=65535",
		}
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			return "", &AbiError{
				Status:  StatusErrInvalidArg,
				Message: fmt.Sprintf("invalid DAGGER_SESSION_PORT '%s': expected integer 1..=65535", trimmed),
			}
		}
	}
	port, err := strconv.ParseUint(trimmed, 10, 16)
	if err != nil {
		return "", &AbiError{
			Status:  StatusErrInvalidArg,
			Message: fmt.Sprintf("invalid DAGGER_SESSION_PORT '%s': expected integer 1..=65535", trimmed),
		}
	}
	if port == 0 {
		return "", &AbiError{
			Status:  StatusErrInvalidArg,
			Message: "invalid DAGGER_SESSION_PORT '0': port must be in 1..=65535",
		}
	}
	return fmt.Sprintf("http://127.0.0.1:%d/query", port), nil
}
