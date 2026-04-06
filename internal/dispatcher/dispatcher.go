package dispatcher

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/Mah3sec/phalanx/internal/analyzer"
)

// Dispatcher sends alerts to external destinations (Slack, webhooks, etc.)
type Dispatcher struct {
	client       *http.Client
	slackWebhook string
	webhookURL   string
}

// New creates a Dispatcher configured from environment variables.
func New() *Dispatcher {
	return &Dispatcher{
		client:       &http.Client{Timeout: 10 * time.Second},
		slackWebhook: os.Getenv("SLACK_WEBHOOK"),
		webhookURL:   os.Getenv("WEBHOOK_URL"),
	}
}

// Send dispatches a finding to all configured destinations.
func (d *Dispatcher) Send(ctx context.Context, f analyzer.Finding) {
	if d.slackWebhook != "" {
		if err := d.sendSlack(ctx, f); err != nil {
			fmt.Fprintf(os.Stderr, "[dispatcher] slack error: %v\n", err)
		}
	}
	if d.webhookURL != "" {
		if err := d.sendWebhook(ctx, f); err != nil {
			fmt.Fprintf(os.Stderr, "[dispatcher] webhook error: %v\n", err)
		}
	}
}

// ── Slack ─────────────────────────────────────────────────────────────────

// slackPayload is the Slack Block Kit message structure.
type slackPayload struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`
}

type slackBlock struct {
	Type string      `json:"type"`
	Text *slackText  `json:"text,omitempty"`
	Fields []slackText `json:"fields,omitempty"`
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

func (d *Dispatcher) sendSlack(ctx context.Context, f analyzer.Finding) error {
	sev := severity(f.Score)

	emoji := map[string]string{
		"critical": ":rotating_light:",
		"medium":   ":warning:",
		"low":      ":white_check_mark:",
	}[sev]

	sevUpper := map[string]string{
		"critical": "CRITICAL",
		"medium":   "MEDIUM",
		"low":      "LOW",
	}[sev]

	// Plain text fallback (for notifications)
	plainText := fmt.Sprintf("%s phalanx %s: %s/%s@%s (score: %.0f/100)",
		emoji, sevUpper,
		f.Snapshot.Ecosystem, f.Snapshot.Name, f.Snapshot.Version,
		f.Score)

	// Build signal list
	signalLines := ""
	for _, sig := range f.Signals {
		signalLines += fmt.Sprintf("• *%s* (%.0f pts): %s\n  `%s`\n",
			sig.Type, sig.Weight, sig.Description, sig.Evidence)
	}
	if signalLines == "" {
		signalLines = "No signals — clean package"
	}

	payload := slackPayload{
		Text: plainText,
		Blocks: []slackBlock{
			{
				Type: "header",
				Text: &slackText{
					Type: "plain_text",
					Text: fmt.Sprintf("%s phalanx %s Alert", emoji, sevUpper),
				},
			},
			{
				Type: "section",
				Fields: []slackText{
					{Type: "mrkdwn", Text: fmt.Sprintf("*Package*\n`%s/%s`", f.Snapshot.Ecosystem, f.Snapshot.Name)},
					{Type: "mrkdwn", Text: fmt.Sprintf("*Version*\n`%s` (was `%s`)", f.Snapshot.Version, f.Snapshot.PrevVersion)},
					{Type: "mrkdwn", Text: fmt.Sprintf("*Risk score*\n%.0f / 100", f.Score)},
					{Type: "mrkdwn", Text: fmt.Sprintf("*Signals*\n%d detected", len(f.Signals))},
				},
			},
			{
				Type: "section",
				Text: &slackText{
					Type: "mrkdwn",
					Text: "*Signals detected:*\n" + signalLines,
				},
			},
			{
				Type: "section",
				Text: &slackText{
					Type: "mrkdwn",
					Text: fmt.Sprintf("*Action:* %s", actionText(sev)),
				},
			},
			{
				Type: "context",
				Fields: []slackText{
					{
						Type: "mrkdwn",
						Text: fmt.Sprintf("phalanx | %s", time.Now().UTC().Format("2006-01-02 15:04 UTC")),
					},
				},
			},
		},
	}

	return d.postJSON(ctx, d.slackWebhook, payload)
}

// ── Generic webhook ───────────────────────────────────────────────────────

// webhookPayload is the JSON body sent to generic webhook endpoints.
// Compatible with Discord (via Execute Webhook), Teams, PagerDuty, etc.
type webhookPayload struct {
	Event     string          `json:"event"`
	Ecosystem string          `json:"ecosystem"`
	Package   string          `json:"package"`
	Version   string          `json:"version"`
	PrevVersion string        `json:"prev_version"`
	Score     float64         `json:"score"`
	Severity  string          `json:"severity"`
	Signals   []signalPayload `json:"signals"`
	Timestamp string          `json:"timestamp"`
}

type signalPayload struct {
	Type        string  `json:"type"`
	Description string  `json:"description"`
	Weight      float64 `json:"weight"`
	Evidence    string  `json:"evidence"`
}

func (d *Dispatcher) sendWebhook(ctx context.Context, f analyzer.Finding) error {
	var signals []signalPayload
	for _, s := range f.Signals {
		signals = append(signals, signalPayload{
			Type:        s.Type,
			Description: s.Description,
			Weight:      s.Weight,
			Evidence:    s.Evidence,
		})
	}

	payload := webhookPayload{
		Event:       "phalanx.alert",
		Ecosystem:   f.Snapshot.Ecosystem,
		Package:     f.Snapshot.Name,
		Version:     f.Snapshot.Version,
		PrevVersion: f.Snapshot.PrevVersion,
		Score:       f.Score,
		Severity:    severity(f.Score),
		Signals:     signals,
		Timestamp:   time.Now().UTC().Format(time.RFC3339),
	}

	return d.postJSON(ctx, d.webhookURL, payload)
}

// ── Helpers ───────────────────────────────────────────────────────────────

func (d *Dispatcher) postJSON(ctx context.Context, url string, payload any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshalling payload: %w", err)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("building request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.Do(req)
	if err != nil {
		return fmt.Errorf("posting: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %d", resp.StatusCode)
	}
	return nil
}

func severity(score float64) string {
	switch {
	case score >= 70:
		return "critical"
	case score >= 40:
		return "medium"
	default:
		return "low"
	}
}

func actionText(sev string) string {
	switch sev {
	case "critical":
		return "Do NOT install. Rotate all credentials on machines that ran `npm install` with this version."
	case "medium":
		return "Review before installing. Consider pinning to the previous version until investigated."
	default:
		return "Package appears clean. No action required."
	}
}
