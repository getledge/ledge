package update

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	UserAgent = "ledge-update"
	maxMeta   = 1 << 20   // 1 MiB for SHA256SUMS
	maxAsset  = 128 << 20 // 128 MiB for server binary
)

// Release describes a verified GitHub Release candidate.
type Release struct {
	Version     string
	Asset       string
	SHA256      string
	DownloadURL string
	Notes       string
}

// Checker fetches release metadata and binaries from GitHub Releases.
// Tests can supply Client and ReleaseBase (pointing at an httptest server).
type Checker struct {
	RepoSlug    string
	ReleaseBase string
	Client      *http.Client
	Now         func() time.Time
	GOOS        string
	GOARCH      string
}

func (c *Checker) repoSlug() string {
	if s := strings.TrimSpace(c.RepoSlug); s != "" {
		return s
	}
	return DefaultRepoSlug
}

func (c *Checker) releaseBase() string {
	if b := strings.TrimRight(strings.TrimSpace(c.ReleaseBase), "/"); b != "" {
		return b
	}
	return "https://github.com/" + c.repoSlug() + "/releases"
}

func (c *Checker) targetOS() string {
	if c.GOOS != "" {
		return c.GOOS
	}
	return runtime.GOOS
}

func (c *Checker) targetArch() string {
	if c.GOARCH != "" {
		return c.GOARCH
	}
	return runtime.GOARCH
}

func (c *Checker) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

func serverAssetName(version, goos, goarch string) string {
	return fmt.Sprintf("ledge-%s-%s-%s", version, goos, goarch)
}

// FetchLatest resolves the latest GitHub Release tag and verifies that SHA256SUMS
// publishes a valid checksum for the target server binary.
func (c *Checker) FetchLatest(ctx context.Context) (Release, error) {
	slug := c.repoSlug()
	if !IsValidRepoSlug(slug) {
		return Release{}, errors.New("invalid release repository")
	}
	base := c.releaseBase()

	tag, err := c.resolveLatestTag(ctx, base+"/latest")
	if err != nil {
		return Release{}, err
	}
	if !IsValidReleaseTag(tag) {
		return Release{}, errors.New("latest release tag is invalid")
	}

	sumsURL := base + "/download/" + tag + "/SHA256SUMS"
	sumsRaw, err := c.getBytes(ctx, sumsURL, maxMeta)
	if err != nil {
		return Release{}, errors.New("failed to download release checksums")
	}
	sums, err := ParseSHA256SUMS(sumsRaw)
	if err != nil {
		return Release{}, err
	}

	asset := serverAssetName(tag, c.targetOS(), c.targetArch())
	sum, ok := sums[asset]
	if !ok {
		return Release{}, errors.New("release checksums missing server binary")
	}
	return Release{
		Version:     tag,
		Asset:       asset,
		SHA256:      sum,
		DownloadURL: base + "/download/" + tag + "/" + asset,
		Notes:       "https://github.com/" + slug + "/releases/tag/" + tag,
	}, nil
}

// Check queries the latest release and computes the cache state relative to runningVersion.
func (c *Checker) Check(ctx context.Context, runningVersion string) (Cache, error) {
	rel, err := c.FetchLatest(ctx)
	if err != nil {
		return Cache{}, err
	}
	checkedAt := c.now().UTC().Format(time.RFC3339)
	if !Newer(runningVersion, rel.Version) {
		return Cache{CheckedAt: checkedAt}, nil
	}
	return Cache{
		Available: true,
		Version:   rel.Version,
		Asset:     rel.Asset,
		SHA256:    rel.SHA256,
		Notes:     rel.Notes,
		CheckedAt: checkedAt,
	}, nil
}

// DownloadBinary downloads rel.DownloadURL to dstPath, enforcing maxAsset and
// verifying the exact SHA-256 checksum from SHA256SUMS before returning.
func (c *Checker) DownloadBinary(ctx context.Context, rel Release, dstPath string) error {
	if !IsValidReleaseTag(rel.Version) || !sha256RE.MatchString(rel.SHA256) || !safeAssetFileName(rel.Asset) {
		return errors.New("invalid release metadata")
	}
	if err := c.validateURL(rel.DownloadURL); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rel.DownloadURL, nil)
	if err != nil {
		return errors.New("invalid download url")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/octet-stream")

	resp, err := c.binaryDownloadClient().Do(req)
	if err != nil {
		return errors.New("binary download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return errors.New("binary download returned non-200")
	}

	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, ".ledge-download-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()

	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxAsset+1))
	if err != nil {
		return errors.New("binary download stream failed")
	}
	if n <= 0 || n > maxAsset {
		return errors.New("binary download size invalid")
	}
	actual := hex.EncodeToString(h.Sum(nil))
	if actual != rel.SHA256 {
		return errors.New("binary sha256 mismatch")
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		return err
	}
	ok = true
	return nil
}

func (c *Checker) resolveLatestTag(ctx context.Context, latestURL string) (string, error) {
	if err := c.validateURL(latestURL); err != nil {
		return "", err
	}
	// Shallow clone the client so we stop at the first redirect and inspect Location
	// without downloading GitHub's full HTML release page.
	baseClient := c.downloadClient()
	noRedir := *baseClient
	noRedir.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, latestURL, nil)
	if err != nil {
		return "", errors.New("invalid release url")
	}
	req.Header.Set("User-Agent", UserAgent)

	resp, err := noRedir.Do(req)
	if err != nil {
		return "", errors.New("release lookup failed")
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		if loc == "" {
			return "", errors.New("missing release redirect")
		}
		target, err := resp.Request.URL.Parse(loc)
		if err != nil {
			return "", errors.New("invalid release redirect")
		}
		if err := c.validateURL(target.String()); err != nil {
			return "", err
		}
		if tag, ok := tagFromReleasePath(target.Path); ok {
			return tag, nil
		}
		return "", errors.New("no published release found")
	}
	return "", errors.New("unexpected release lookup response")
}

func tagFromReleasePath(p string) (string, bool) {
	const marker = "/releases/tag/"
	idx := strings.Index(p, marker)
	if idx < 0 {
		return "", false
	}
	tag := strings.Trim(p[idx+len(marker):], "/")
	if tag == "" || strings.Contains(tag, "/") {
		return "", false
	}
	return tag, true
}

func (c *Checker) getBytes(ctx context.Context, rawURL string, limit int64) ([]byte, error) {
	if err := c.validateURL(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, errors.New("invalid url")
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/octet-stream")

	resp, err := c.binaryDownloadClient().Do(req)
	if err != nil {
		return nil, errors.New("download failed")
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, errors.New("download failed")
	}
	if resp.StatusCode != http.StatusOK || len(body) == 0 || int64(len(body)) > limit {
		return nil, errors.New("download failed")
	}
	return body, nil
}

func (c *Checker) validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return errors.New("release url is invalid")
	}
	if c.Client != nil {
		// Tests provide a custom Client (typically httptest.Server on loopback).
		if u.Scheme != "http" && u.Scheme != "https" {
			return errors.New("release url scheme is invalid")
		}
		return nil
	}
	if u.Scheme != "https" || !allowedReleaseHost(u.Hostname()) {
		return errors.New("release host is not allowed")
	}
	return nil
}

func (c *Checker) downloadClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return defaultHTTPClient(30 * time.Second)
}

func (c *Checker) binaryDownloadClient() *http.Client {
	if c.Client != nil {
		return c.Client
	}
	return defaultHTTPClient(5 * time.Minute)
}

func defaultHTTPClient(timeout time.Duration) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" || !allowedReleaseHost(req.URL.Hostname()) {
				return errors.New("redirect host is not allowed")
			}
			return nil
		},
	}
}

func allowedReleaseHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	switch host {
	case "github.com", "api.github.com",
		"objects.githubusercontent.com",
		"release-assets.githubusercontent.com",
		"github-releases.githubusercontent.com":
		return true
	default:
		return strings.HasSuffix(host, ".githubusercontent.com")
	}
}

// ParseSHA256SUMS parses standard GNU sha256sum output ("<64-hex>  <filename>" or "<64-hex> *<filename>").
func ParseSHA256SUMS(raw []byte) (map[string]string, error) {
	text := strings.TrimSpace(string(raw))
	if text == "" {
		return nil, errors.New("checksums file is empty")
	}
	out := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		var sum, name string
		if s, n, ok := strings.Cut(line, "  "); ok {
			sum, name = s, n
		} else if s, n, ok := strings.Cut(line, " *"); ok {
			sum, name = s, n
		} else {
			return nil, errors.New("checksum line format is invalid")
		}
		sum = strings.ToLower(strings.TrimSpace(sum))
		name = strings.TrimSpace(name)
		if !sha256RE.MatchString(sum) || !safeAssetFileName(name) {
			return nil, errors.New("checksum entry is invalid")
		}
		if _, dup := out[name]; dup {
			return nil, errors.New("duplicate checksum entry")
		}
		out[name] = sum
	}
	if len(out) == 0 {
		return nil, errors.New("checksums file is empty")
	}
	return out, nil
}

func safeAssetFileName(name string) bool {
	if name == "" || name == "." || name == ".." || len(name) > 128 {
		return false
	}
	for _, r := range name {
		if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '_' && r != '.' && r != '-' {
			return false
		}
	}
	return true
}
