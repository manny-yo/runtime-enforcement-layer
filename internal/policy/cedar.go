package policy

import "fmt"

// EvaluateCedar is a stub for future Cedar policy engine integration.
func EvaluateCedar(_ string, _ map[string]any) (bool, error) {
	return false, fmt.Errorf("cedar evaluation not implemented")
}
