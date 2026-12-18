// SPDX-License-Identifier: Apache-2.0

package state

import "time"

// NewLoader builds a Loader with the given SB cache TTL; tests only (the
// production path uses NewLoaderWithLogger so failovers are visible).
func NewLoader(sbTTL time.Duration) *Loader {
	return &Loader{SBTTL: sbTTL}
}
