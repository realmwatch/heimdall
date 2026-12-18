// SPDX-License-Identifier: AGPL-3.0-or-later

package netx

import (
	"slices"
	"strings"
)

// secondLevel are the labels that, under a two-letter country TLD, are
// usually a public suffix (co.uk, com.au), not a registrable domain. Without
// the public suffix list this is an approximation.
var secondLevel = map[string]bool{"co": true, "com": true, "net": true, "org": true, "gov": true, "edu": true, "ac": true, "ltd": true, "plc": true, "me": true, "sch": true, "nhs": true}

// Registrable returns the domain someone would register to own name
// (example.com for a.b.example.com, example.co.uk for x.example.co.uk), or
// "" when name is too short to have one.
func Registrable(name string) string {
	l := strings.Split(strings.TrimSuffix(strings.ToLower(name), "."), ".")
	n := 2
	if len(l) >= 2 && len(l[len(l)-1]) == 2 && secondLevel[l[len(l)-2]] {
		n = 3
	}
	if len(l) < n || slices.Contains(l[len(l)-n:], "") {
		return ""
	}
	return strings.Join(l[len(l)-n:], ".")
}
