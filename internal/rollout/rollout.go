// Package rollout decides which devices are inside a staged rollout.
package rollout

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
)

// Bucket maps a device to a stable number in [0, 100) for one patch. The
// same device always lands in the same bucket for the same patch, so raising
// the percentage only ever adds devices.
func Bucket(appID, releaseVersion, platform string, patchNumber int, clientID string) int {
	h := sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%s\x00%d\x00%s",
		appID, releaseVersion, platform, patchNumber, clientID)))
	return int(binary.BigEndian.Uint32(h[:4]) % 100)
}

// Includes reports whether the device is inside a rollout of percent (0-100).
func Includes(percent int, bucket int) bool {
	return bucket < percent
}
