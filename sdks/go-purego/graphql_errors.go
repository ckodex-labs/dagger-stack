package gopurego

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// GraphQLErrorLocation identifies the source position of a GraphQL error.
type GraphQLErrorLocation struct {
	Line   uint32 `json:"line"`
	Column uint32 `json:"column"`
}

// GraphQLPathSegment represents one element of a GraphQL error path (either a field name or array index).
type GraphQLPathSegment struct {
	Field   string
	Index   uint32
	IsIndex bool
}

// String renders the path segment in GraphQL dotted/indexed form.
func (s GraphQLPathSegment) String() string {
	if s.IsIndex {
		return fmt.Sprintf("%d", s.Index)
	}
	return s.Field
}

// MarshalJSON encodes a GraphQLPathSegment as a JSON string (field) or integer (index).
func (s GraphQLPathSegment) MarshalJSON() ([]byte, error) {
	if s.IsIndex {
		return json.Marshal(s.Index)
	}
	return json.Marshal(s.Field)
}

// UnmarshalJSON decodes a GraphQLPathSegment from a JSON string or non-negative integer.
func (s *GraphQLPathSegment) UnmarshalJSON(data []byte) error {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty GraphQL path segment")
	}
	if trimmed[0] == '"' {
		var field string
		if err := json.Unmarshal(trimmed, &field); err != nil {
			return err
		}
		s.Field = field
		s.Index = 0
		s.IsIndex = false
		return nil
	}
	var idx uint64
	if err := json.Unmarshal(trimmed, &idx); err != nil {
		return fmt.Errorf("invalid GraphQL path segment %s: %w", string(trimmed), err)
	}
	if idx > math.MaxUint32 {
		return fmt.Errorf("GraphQL path index %d exceeds uint32", idx)
	}
	s.Field = ""
	s.Index = uint32(idx)
	s.IsIndex = true
	return nil
}

// GraphQLExecError represents a structured container execution error from Dagger's EXEC_ERROR extension.
type GraphQLExecError struct {
	Cmd      []string `json:"cmd"`
	ExitCode int      `json:"exitCode"`
	Stdout   string   `json:"stdout"`
	Stderr   string   `json:"stderr"`
}

// GraphQLErrorMessage represents a structured GraphQL domain error and optional Dagger extensions.
type GraphQLErrorMessage struct {
	Message       string
	Locations     []GraphQLErrorLocation
	Path          []GraphQLPathSegment
	ExecError     *GraphQLExecError
	ExtensionKind string
}

// GraphQLDomainError wraps one or more GraphQL domain errors returned by the engine.
type GraphQLDomainError struct {
	Errors []GraphQLErrorMessage
}

// Error implements the error interface.
func (e *GraphQLDomainError) Error() string {
	if e == nil || len(e.Errors) == 0 {
		return "graphql domain error"
	}
	first := e.Errors[0]
	if first.ExecError != nil {
		return fmt.Sprintf("graphql EXEC_ERROR (exit %d): %s", first.ExecError.ExitCode, first.Message)
	}
	if len(e.Errors) == 1 {
		return fmt.Sprintf("graphql error: %s", first.Message)
	}
	return fmt.Sprintf("graphql errors (%d): %s", len(e.Errors), first.Message)
}

// ExecError returns the first structured EXEC_ERROR extension, if present.
func (e *GraphQLDomainError) ExecError() *GraphQLExecError {
	if e == nil {
		return nil
	}
	for i := range e.Errors {
		if e.Errors[i].ExecError != nil {
			return e.Errors[i].ExecError
		}
	}
	return nil
}

type rawGraphQLEnvelope struct {
	Errors json.RawMessage `json:"errors"`
}

type rawGraphQLError struct {
	Message    string                 `json:"message"`
	Locations  []GraphQLErrorLocation `json:"locations"`
	Path       []GraphQLPathSegment   `json:"path"`
	Extensions *rawGraphQLExtensions  `json:"extensions"`
}

type rawGraphQLExtensions struct {
	Type     string   `json:"_type"`
	Cmd      []string `json:"cmd"`
	ExitCode *int     `json:"exitCode"`
	Stdout   string   `json:"stdout"`
	Stderr   string   `json:"stderr"`
}

// ParseGraphQLErrors parses the top-level "errors" array from a GraphQL JSON response payload.
// Returns (nil, nil) when the response has no "errors" field or when "errors" is null or empty.
func ParseGraphQLErrors(payload []byte) ([]GraphQLErrorMessage, error) {
	trimmed := bytes.TrimSpace(payload)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty GraphQL response payload")
	}
	var env rawGraphQLEnvelope
	if err := json.Unmarshal(trimmed, &env); err != nil {
		return nil, fmt.Errorf("decode GraphQL response envelope: %w", err)
	}
	rawErrors := bytes.TrimSpace(env.Errors)
	if len(rawErrors) == 0 || bytes.Equal(rawErrors, []byte("null")) {
		return nil, nil
	}
	var parsed []rawGraphQLError
	if err := json.Unmarshal(rawErrors, &parsed); err != nil {
		return nil, fmt.Errorf("decode GraphQL errors array: %w", err)
	}
	if len(parsed) == 0 {
		return nil, nil
	}
	out := make([]GraphQLErrorMessage, len(parsed))
	for i, item := range parsed {
		msg := GraphQLErrorMessage{
			Message:   item.Message,
			Locations: item.Locations,
			Path:      item.Path,
		}
		if item.Extensions != nil {
			kind := strings.TrimSpace(item.Extensions.Type)
			if kind == "EXEC_ERROR" {
				exitCode := -1
				if item.Extensions.ExitCode != nil {
					exitCode = *item.Extensions.ExitCode
				}
				var cmd []string
				if len(item.Extensions.Cmd) > 0 {
					cmd = make([]string, len(item.Extensions.Cmd))
					copy(cmd, item.Extensions.Cmd)
				}
				msg.ExecError = &GraphQLExecError{
					Cmd:      cmd,
					ExitCode: exitCode,
					Stdout:   item.Extensions.Stdout,
					Stderr:   item.Extensions.Stderr,
				}
				msg.ExtensionKind = "EXEC_ERROR"
			} else if kind != "" {
				msg.ExtensionKind = kind
			}
		}
		out[i] = msg
	}
	return out, nil
}
