package upin

import "errors"

// ErrNotElevated is returned by the operations that change the system when
// the process lacks the privileges for it. Test it with errors.Is.
var ErrNotElevated = errors.New("administrator privileges are required")

// ErrElevationCancelled is returned by RunElevated when the user answers no to
// the system. Test it with errors.Is.
var ErrElevationCancelled = errors.New("elevation was cancelled")
