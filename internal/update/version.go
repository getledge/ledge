package update

import (
	"regexp"
	"strconv"
	"strings"
)

const DefaultRepoSlug = "getledge/ledge"

var (
	releaseTagRE = regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+$`)
	repoSlugRE   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}/[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	sha256RE     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Version is a parsed numeric major.minor.patch release version.
type Version struct {
	Major      int
	Minor      int
	Patch      int
	Prerelease string
}

// DisplayVersion returns a normalized display string ("dev" or "vX.Y.Z...").
func DisplayVersion(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || v == "dev" {
		return "dev"
	}
	if strings.HasPrefix(v, "v") {
		return v
	}
	return "v" + v
}

// ShortCommit returns a compact 7-character commit identifier or empty string
// when commit metadata is absent or unknown.
func ShortCommit(commit string) string {
	c := strings.TrimSpace(commit)
	if c == "" || c == "unknown" {
		return ""
	}
	if len(c) > 7 {
		return c[:7]
	}
	return c
}

// IsValidReleaseTag reports whether tag is a stable semantic release tag ("vMAJOR.MINOR.PATCH").
func IsValidReleaseTag(tag string) bool {
	return releaseTagRE.MatchString(strings.TrimSpace(tag))
}

// IsValidRepoSlug reports whether slug is a safe GitHub "owner/repo" identifier.
func IsValidRepoSlug(slug string) bool {
	return repoSlugRE.MatchString(strings.TrimSpace(slug))
}

// Newer reports whether candidate is strictly newer than running.
// dev builds, blank strings, malformed versions, and prerelease candidates are
// never considered newer so prereleases and dev checkouts are never auto-replaced.
func Newer(running, candidate string) bool {
	have, ok := ParseVersion(running)
	if !ok {
		return false
	}
	want, ok := ParseVersion(candidate)
	if !ok || want.Prerelease != "" {
		return false
	}
	if want.Major != have.Major {
		return want.Major > have.Major
	}
	if want.Minor != have.Minor {
		return want.Minor > have.Minor
	}
	if want.Patch != have.Patch {
		return want.Patch > have.Patch
	}
	// A stable release (no prerelease suffix) is newer than a prerelease of the same X.Y.Z.
	return have.Prerelease != "" && want.Prerelease == ""
}

// ParseVersion parses "[v]MAJOR.MINOR.PATCH[-prerelease][+build]".
func ParseVersion(s string) (Version, bool) {
	s = strings.TrimSpace(s)
	if s == "" || s == "dev" {
		return Version{}, false
	}
	s = strings.TrimPrefix(s, "v")
	s, _, _ = strings.Cut(s, "+")
	core, pre, hasPre := strings.Cut(s, "-")
	if hasPre && pre == "" {
		return Version{}, false
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, false
	}
	var nums [3]int
	for i, part := range parts {
		if part == "" || len(part) > 9 || part[0] == '+' || part[0] == '-' {
			return Version{}, false
		}
		if len(part) > 1 && part[0] == '0' {
			return Version{}, false
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 0 {
			return Version{}, false
		}
		nums[i] = n
	}
	return Version{
		Major:      nums[0],
		Minor:      nums[1],
		Patch:      nums[2],
		Prerelease: pre,
	}, true
}
