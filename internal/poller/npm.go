package poller

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

// NpmPackageMeta is what the npm registry returns for a specific package.
// We only decode the fields we care about for anomaly detection.
type NpmPackageMeta struct {
	Name     string                      `json:"name"`
	Versions map[string]NpmVersionDetail `json:"versions"`
	Time     map[string]string           `json:"time"` // version -> publish timestamp
	DistTags map[string]string           `json:"dist-tags"`
}

// NpmVersionDetail holds the fields inside a single version entry.
type NpmVersionDetail struct {
	Name            string            `json:"name"`
	Version         string            `json:"version"`
	Dependencies    map[string]string `json:"dependencies"`
	DevDependencies map[string]string `json:"devDependencies"`
	Scripts         map[string]string `json:"scripts"` // postinstall lives here
	NpmUser         struct {
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"_npmUser"`
	NpmOperationalInternal struct {
		Host string `json:"host"`
		Tmp  string `json:"tmp"`
	} `json:"_npmOperationalInternal"`
	GitHead string `json:"gitHead"`
	Dist    struct {
		Integrity string `json:"integrity"`
		Shasum    string `json:"shasum"`
		Tarball   string `json:"tarball"`
	} `json:"dist"`
}

// PackageSnapshot is what we hand off to the analyzer after polling.
type PackageSnapshot struct {
	Ecosystem   string
	Name        string
	Version     string
	PrevVersion string // the version just before this one
	Detail      NpmVersionDetail
	PrevDetail  NpmVersionDetail
	PublishedAt time.Time
	FetchedAt   time.Time
}

// NpmPoller watches a list of npm packages and emits snapshots when new
// versions are detected.
type NpmPoller struct {
	packages  []string
	interval  time.Duration
	client    *http.Client
	snapshots chan<- PackageSnapshot
	// seenVersions tracks the latest version we've already processed
	// so we don't re-emit on every tick
	seenVersions map[string]string
}

// NewNpmPoller creates a poller for the given package names.
// snapshots is the channel where new version events will be sent.
func NewNpmPoller(packages []string, interval time.Duration, snapshots chan<- PackageSnapshot) *NpmPoller {
	return &NpmPoller{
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
func (p *NpmPoller) Run(ctx context.Context) {
	log.Printf("[npm poller] starting — watching %d packages every %s", len(p.packages), p.interval)

	// Do an initial poll immediately so we seed seenVersions
	// without firing alerts for existing versions
	p.seedInitial(ctx)

	ticker := time.NewTicker(p.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			log.Println("[npm poller] shutting down")
			return
		case <-ticker.C:
			for _, pkg := range p.packages {
				if err := p.poll(ctx, pkg); err != nil {
					log.Printf("[npm poller] error polling %s: %v", pkg, err)
				}
			}
		}
	}
}

// seedInitial fetches all packages once and records their current latest
// version so we don't alert on versions that already existed before phalanx
// started watching.
func (p *NpmPoller) seedInitial(ctx context.Context) {
	log.Println("[npm poller] seeding initial versions (no alerts during seed)")
	for _, pkg := range p.packages {
		meta, err := p.fetchMeta(ctx, pkg)
		if err != nil {
			log.Printf("[npm poller] seed error for %s: %v", pkg, err)
			continue
		}
		latest := meta.DistTags["latest"]
		p.seenVersions[pkg] = latest
		log.Printf("[npm poller] seeded %s@%s", pkg, latest)
	}
}

// poll fetches the registry metadata for one package and emits a snapshot
// if a version newer than what we last saw has appeared.
func (p *NpmPoller) poll(ctx context.Context, pkg string) error {
	meta, err := p.fetchMeta(ctx, pkg)
	if err != nil {
		return err
	}

	latest := meta.DistTags["latest"]
	prev := p.seenVersions[pkg]

	if latest == prev {
		return nil // nothing new
	}

	log.Printf("[npm poller] new version detected: %s@%s (was %s)", pkg, latest, prev)

	detail, ok := meta.Versions[latest]
	if !ok {
		return fmt.Errorf("version %s not found in metadata for %s", latest, pkg)
	}

	var prevDetail NpmVersionDetail
	if prev != "" {
		prevDetail = meta.Versions[prev]
	}

	publishedAt := time.Time{}
	if ts, ok := meta.Time[latest]; ok {
		publishedAt, _ = time.Parse(time.RFC3339, ts)
	}

	snapshot := PackageSnapshot{
		Ecosystem:   "npm",
		Name:        pkg,
		Version:     latest,
		PrevVersion: prev,
		Detail:      detail,
		PrevDetail:  prevDetail,
		PublishedAt: publishedAt,
		FetchedAt:   time.Now().UTC(),
	}

	// Non-blocking send — if the analyzer is backed up we skip rather than hang
	select {
	case p.snapshots <- snapshot:
	default:
		log.Printf("[npm poller] warning: snapshot channel full, dropping %s@%s", pkg, latest)
	}

	p.seenVersions[pkg] = latest
	return nil
}

// fetchMeta calls the npm registry and returns parsed metadata for a package.
func (p *NpmPoller) fetchMeta(ctx context.Context, pkg string) (*NpmPackageMeta, error) {
	url := fmt.Sprintf("https://registry.npmjs.org/%s", pkg)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, fmt.Errorf("building request: %w", err)
	}
	// Ask for the compact abbreviated manifest — much smaller response
	req.Header.Set("Accept", "application/vnd.npm.install-v1+json")

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http get: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("registry returned %d for %s", resp.StatusCode, pkg)
	}

	var meta NpmPackageMeta
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return nil, fmt.Errorf("decoding json: %w", err)
	}

	return &meta, nil
}
