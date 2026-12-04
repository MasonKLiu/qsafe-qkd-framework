package cryptoagility

import (
	"crypto/fips140"
	"errors"
)

// ErrFIPSNotEnabled is returned when --fips-strict is requested but the Go runtime
// was not built/started with the validated Go FIPS 140-3 cryptographic module.
var ErrFIPSNotEnabled = errors.New("cryptoagility: Go FIPS 140-3 module is not active (build with GOFIPS140=v1.0.0 and run with GODEBUG=fips140=on|only)")

// FIPSModuleEnabled reports whether Go 1.26's native FIPS 140-3 module is active.
func FIPSModuleEnabled() bool {
	return fips140.Enabled()
}

// RequireFIPS140 enforces fail-closed startup in regulated financial/government modes.
func RequireFIPS140() error {
	if !fips140.Enabled() {
		return ErrFIPSNotEnabled
	}
	return nil
}
