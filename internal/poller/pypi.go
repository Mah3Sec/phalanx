package poller

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"sort"
	"time"
)

// PypiPackageMeta mirrors the structure of https://pypi.org/pypi/{pkg}/json
type PypiPackageMeta struct {
	Info struct {
		Name        string `json:"name"`
		Version     string `json:"version"` // latest stable version
		Author      string `json:"author"`
		AuthorEmail string `json:"author_email"`
		HomePage    string `json:"home_page"`
		ProjectURL  string `json:"project_url"`
	} `json:"info"`
	Releases map[string][]PypiReleaseFile `json:"releases"`
	URLs     []PypiReleaseFile            `json:"urls"` // files for current version
}

// PypiReleaseFile is one distribution file (wheel, sdist, etc.) within a release.
type PypiReleaseFile struct {
	Filename        string    `json:"filename"`
	PackageType     string    `json:"packagetype"` // "sdist" or "bdist_wheel"
	UploadTime      time.Time `json:"upload_time_iso_8601"`
	Digests         map[string]string `json:"digests"`
	RequiresPython  string    `json:"requires_python"`
	HasSig          bool      `json:"has_sig"`
	CommentText     string    `json:"comment_text"`
}

// PypiSnapshot is the PyPI equivalent of PackageSnapshot.
// We reuse the same channel type by embedding into PackageSnapshot.
type PypiSnapshot struct {
	Name        string
	Version     string
	PrevVersion string
	Info        PypiPackageMeta
	PrevInfo    *PypiPackageMeta
	PublishedAt time.Time
	FetchedAt   time.Time
}

// PypiPoller watches PyPI packages for new versions.
type PypiPoller struct {
	packages     []string
	interval     time.Duration
	client       *http.Client
	snapshots    chan<- PackageSnapshot
	seenVersions map[string]string
}

// NewPypiPoller creates a PyPI poller.
func NewPypiPoller(packages []string, interval time.Duration, snapshots chan<- PackageSnapshot) *PypiPoller {
	return &PypiPoller{
		packages: packages,
		interval: interval,
		client: &http.Client{
			Timeout: 15 * time.Second,
		},
		snapshots:    snapshots,
		seenVersions: make(map[string]string),
	}
}

// Run starts the polling loop. Blocks until ctx is cancelled.
func (p *PypiPoller) Run(ctx context.Context) {
	log.Printf("[pypi poller] starting — watching %d packages every %s", len(p.packages), p.interval)

	p.seedInitial(ctx)

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Println("[pypi poller] shutting down")
			return
		case <-ticker.C:
			for _, pkg := range p.packages {
				if err := p.poll(ctx, pkg); err != nil {
					log.Printf("[pypi poller] error polling %s: %v", pkg, err)
				}
			}
		}
	}
}

func (p *PypiPoller) seedInitial(ctx context.Context) {
	log.Println("[pypi poller] seeding initial versions")
	for _, pkg := range p.packages {
		meta, err := p.fetchMeta(ctx, pkg)
		if err != nil {
			log.Printf("[pypi poller] seed error for %s: %v", pkg, err)
			continue
		}
		p.seenVersions[pkg] = meta.Info.Version
		log.Printf("[pypi poller] seeded %s@%s", pkg, meta.Info.Version)
	}
}

func (p *PypiPoller) poll(ctx context.Context, pkg string) error {
	meta, err := p.fetchMeta(ctx, pkg)
	if err != nil {
		return err
	}

	latest := meta.Info.Version
	prev := p.seenVersions[pkg]

	if latest == prev {
		return nil
	}

	log.Printf("[pypi poller] new version detected: %s@%s (was %s)", pkg, latest, prev)

	// Find publish time from the latest release files
	publishedAt := time.Time{}
	if files, ok := meta.Releases[latest]; ok && len(files) > 0 {
		publishedAt = files[0].UploadTime
	}

	// Build a PackageSnapshot that the unified analyzer can consume.
	// For PyPI we adapt: put author info into NpmUser equivalent fields,
	// put the setup.py scripts field as "postinstall" if present.
	snapshot := PackageSnapshot{
		Ecosystem:   "pypi",
		Name:        pkg,
		Version:     latest,
		PrevVersion: prev,
		PublishedAt: publishedAt,
		FetchedAt:   time.Now().UTC(),
		Detail: NpmVersionDetail{
			Name:    meta.Info.Name,
			Version: meta.Info.Version,
		},
	}
	snapshot.Detail.NpmUser.Name = meta.Info.Author
	snapshot.Detail.NpmUser.Email = meta.Info.AuthorEmail

	// Attach previous version author info if we have it
	if prev != "" {
		prevMeta, err := p.fetchVersionMeta(ctx, pkg, prev)
		if err == nil {
			snapshot.PrevDetail.NpmUser.Name = prevMeta.Info.Author
			snapshot.PrevDetail.NpmUser.Email = prevMeta.Info.AuthorEmail
		}
	}

	select {
	case p.snapshots <- snapshot:
	default:
		log.Printf("[pypi poller] warning: snapshot channel full, dropping %s@%s", pkg, latest)
	}

	p.seenVersions[pkg] = latest
	return nil
}

// fetchMeta fetches the latest package metadata from PyPI.
func (p *PypiPoller) fetchMeta(ctx context.Context, pkg string) (*PypiPackageMeta, error) {
	url := fmt.Sprintf("https://pypi.org/pypi/%s/json", pkg)
	return p.fetchURL(ctx, url)
}

// fetchVersionMeta fetches metadata for a specific version from PyPI.
func (p *PypiPoller) fetchVersionMeta(ctx context.Context, pkg, version string) (*PypiPackageMeta, error) {
	url := fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", pkg, version)
	return p.fetchURL(ctx, url)
}

func (p *PypiPoller) fetchURL(ctx context.Context, url string) (*PypiPackageMeta, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("pypi returned %d for %s", resp.StatusCode, url)
	}

	var meta PypiPackageMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return nil, fmt.Errorf("decoding json: %w", err)
	}

	return &meta, nil
}

// LatestVersion returns the most recently uploaded version string from a
// releases map, useful when the info.version field lags.
func latestVersionFromReleases(releases map[string][]PypiReleaseFile) string {
	type versionTime struct {
		version string
		t       time.Time
	}
	var vts []versionTime
	for v, files := range releases {
		if len(files) == 0 {
			continue
		}
		vts = append(vts, versionTime{v, files[0].UploadTime})
	}
	if len(vts) == 0 {
		return ""
	}
	sort.Slice(vts, func(i, j int) bool {
		return vts[i].t.After(vts[j].t)
	})
	return vts[0].version
}
