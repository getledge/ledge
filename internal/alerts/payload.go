package alerts

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/getledge/ledge/internal/storage/sqlite"
)

const (
	AlertEventTest = "alert_test"

	maxPayloadTitleBytes   = 200
	maxPayloadSummaryBytes = 400
)

type alertEvent struct {
	EventKind      string
	WorkspaceID    string
	Rule           sqlite.AlertRule
	DeliveryID     string
	FiredAt        time.Time
	Summary        string
	ErrorDetail    *jsonErrorPayload
	SavedViewState *jsonSavedViewPayload
	IsTest         bool
}

type jsonRulePayload struct {
	RuleID string `json:"rule_id"`
	Name   string `json:"name"`
	Kind   string `json:"kind"`
}

type jsonErrorPayload struct {
	IssueID         string `json:"issue_id"`
	SourceID        string `json:"source_id"`
	ExceptionType   string `json:"exception_type"`
	Title           string `json:"title"`
	Culprit         string `json:"culprit"`
	Severity        int    `json:"severity"`
	SeverityText    string `json:"severity_text"`
	OccurrenceCount int64  `json:"occurrence_count"`
	RegressionCount int64  `json:"regression_count"`
	SampleTraceID   string `json:"sample_trace_id,omitempty"`
}

type jsonSavedViewPayload struct {
	ViewName      string `json:"view_name"`
	MatchedCount  int    `json:"matched_count"`
	Threshold     int    `json:"threshold,omitempty"`
	WindowMinutes int    `json:"window_minutes"`
}

type jsonWebhookPayload struct {
	Version     int                   `json:"version"`
	DeliveryID  string                `json:"delivery_id"`
	Event       string                `json:"event"`
	FiredAt     string                `json:"fired_at"`
	WorkspaceID string                `json:"workspace_id"`
	Rule        jsonRulePayload       `json:"rule"`
	Summary     string                `json:"summary"`
	Error       *jsonErrorPayload     `json:"error,omitempty"`
	SavedView   *jsonSavedViewPayload `json:"saved_view,omitempty"`
	Test        bool                  `json:"test,omitempty"`
}

func severityText(n int) string {
	switch {
	case n >= 21:
		return "FATAL"
	case n >= 17:
		return "ERROR"
	case n >= 13:
		return "WARN"
	case n >= 9:
		return "INFO"
	case n >= 5:
		return "DEBUG"
	default:
		return "TRACE"
	}
}

func cleanText(s string, maxBytes int) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\t", " ")
	s = strings.TrimSpace(s)
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if maxBytes > 0 && len(s) > maxBytes {
		cut := maxBytes
		for cut > 0 && !utf8.RuneStart(s[cut]) {
			cut--
		}
		s = strings.TrimSpace(s[:cut])
	}
	return s
}

func buildSummary(ev alertEvent) string {
	switch ev.EventKind {
	case sqlite.AlertKindErrorNew:
		if ev.ErrorDetail != nil {
			return cleanText(fmt.Sprintf("[Ledge] New %s issue in %s (%s): %s",
				ev.ErrorDetail.SeverityText, ev.ErrorDetail.SourceID, ev.ErrorDetail.ExceptionType, ev.ErrorDetail.Title), maxPayloadSummaryBytes)
		}
	case sqlite.AlertKindErrorRegression:
		if ev.ErrorDetail != nil {
			return cleanText(fmt.Sprintf("[Ledge] Regressed %s issue in %s (%s, regression #%d): %s",
				ev.ErrorDetail.SeverityText, ev.ErrorDetail.SourceID, ev.ErrorDetail.ExceptionType, ev.ErrorDetail.RegressionCount, ev.ErrorDetail.Title), maxPayloadSummaryBytes)
		}
	case sqlite.AlertKindSavedViewThreshold:
		if ev.SavedViewState != nil {
			return cleanText(fmt.Sprintf("[Ledge] Saved view %q matched %d events in %dm (threshold >= %d)",
				ev.SavedViewState.ViewName, ev.SavedViewState.MatchedCount, ev.SavedViewState.WindowMinutes, ev.SavedViewState.Threshold), maxPayloadSummaryBytes)
		}
	case sqlite.AlertKindSavedViewAbsence:
		if ev.SavedViewState != nil {
			return cleanText(fmt.Sprintf("[Ledge] Saved view %q matched 0 events in last %dm (absence alert)",
				ev.SavedViewState.ViewName, ev.SavedViewState.WindowMinutes), maxPayloadSummaryBytes)
		}
	case AlertEventTest:
		return cleanText(fmt.Sprintf("[Ledge] Synthetic test alert for rule %q (%s)", ev.Rule.Name, ev.Rule.Kind), maxPayloadSummaryBytes)
	}
	return cleanText(fmt.Sprintf("[Ledge] Alert %q (%s)", ev.Rule.Name, ev.EventKind), maxPayloadSummaryBytes)
}

func formatWebhookPayload(format string, ev alertEvent) ([]byte, string, error) {
	summary := ev.Summary
	if summary == "" {
		summary = buildSummary(ev)
	}
	firedAt := ev.FiredAt.UTC().Truncate(time.Second).Format(time.RFC3339)

	switch format {
	case sqlite.AlertFormatSlack:
		body, err := formatSlackPayload(ev, summary, firedAt)
		return body, summary, err
	case sqlite.AlertFormatDiscord:
		body, err := formatDiscordPayload(ev, summary, firedAt)
		return body, summary, err
	default:
		body, err := formatJSONPayload(ev, summary, firedAt)
		return body, summary, err
	}
}

func formatJSONPayload(ev alertEvent, summary, firedAt string) ([]byte, error) {
	p := jsonWebhookPayload{
		Version:     1,
		DeliveryID:  ev.DeliveryID,
		Event:       ev.EventKind,
		FiredAt:     firedAt,
		WorkspaceID: ev.WorkspaceID,
		Rule: jsonRulePayload{
			RuleID: ev.Rule.RuleID,
			Name:   ev.Rule.Name,
			Kind:   ev.Rule.Kind,
		},
		Summary:   summary,
		Error:     ev.ErrorDetail,
		SavedView: ev.SavedViewState,
		Test:      ev.IsTest,
	}
	return json.Marshal(p)
}

type slackText struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

type slackBlock struct {
	Type     string      `json:"type"`
	Text     *slackText  `json:"text,omitempty"`
	Fields   []slackText `json:"fields,omitempty"`
	Elements []slackText `json:"elements,omitempty"`
}

type slackPayload struct {
	Text   string       `json:"text"`
	Blocks []slackBlock `json:"blocks"`
}

func formatSlackPayload(ev alertEvent, summary, firedAt string) ([]byte, error) {
	fields := []slackText{
		{Type: "mrkdwn", Text: "*Workspace:*\n`" + ev.WorkspaceID + "`"},
		{Type: "mrkdwn", Text: "*Rule:*\n`" + ev.Rule.Name + "`"},
		{Type: "mrkdwn", Text: "*Event:*\n`" + ev.EventKind + "`"},
	}
	if ev.ErrorDetail != nil {
		fields = append(fields,
			slackText{Type: "mrkdwn", Text: "*Source:*\n`" + ev.ErrorDetail.SourceID + "`"},
			slackText{Type: "mrkdwn", Text: "*Issue:*\n`" + ev.ErrorDetail.IssueID + "`"},
			slackText{Type: "mrkdwn", Text: "*Severity:*\n" + ev.ErrorDetail.SeverityText},
		)
	}
	if ev.SavedViewState != nil {
		fields = append(fields,
			slackText{Type: "mrkdwn", Text: "*Saved View:*\n`" + ev.SavedViewState.ViewName + "`"},
			slackText{Type: "mrkdwn", Text: fmt.Sprintf("*Matches:*\n%d (window %dm)", ev.SavedViewState.MatchedCount, ev.SavedViewState.WindowMinutes)},
		)
	}
	p := slackPayload{
		Text: summary,
		Blocks: []slackBlock{
			{
				Type: "section",
				Text: &slackText{Type: "mrkdwn", Text: "*" + summary + "*"},
			},
			{
				Type:   "section",
				Fields: fields,
			},
			{
				Type: "context",
				Elements: []slackText{
					{Type: "mrkdwn", Text: fmt.Sprintf("Delivery `%s` · %s", ev.DeliveryID, firedAt)},
				},
			},
		},
	}
	return json.Marshal(p)
}

type discordField struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type discordEmbed struct {
	Title       string         `json:"title"`
	Description string         `json:"description"`
	Color       int            `json:"color"`
	Fields      []discordField `json:"fields,omitempty"`
	Timestamp   string         `json:"timestamp"`
}

type discordPayload struct {
	Content string         `json:"content"`
	Embeds  []discordEmbed `json:"embeds"`
}

func formatDiscordPayload(ev alertEvent, summary, firedAt string) ([]byte, error) {
	color := 0x4A9EFF // info blue
	switch ev.EventKind {
	case sqlite.AlertKindErrorNew, sqlite.AlertKindErrorRegression:
		color = 0xFF6B6B // error red
	case sqlite.AlertKindSavedViewThreshold, sqlite.AlertKindSavedViewAbsence:
		color = 0xFCC419 // warning yellow
	}
	fields := []discordField{
		{Name: "Workspace", Value: ev.WorkspaceID, Inline: true},
		{Name: "Rule", Value: ev.Rule.Name, Inline: true},
		{Name: "Event", Value: ev.EventKind, Inline: true},
	}
	if ev.ErrorDetail != nil {
		fields = append(fields,
			discordField{Name: "Source", Value: ev.ErrorDetail.SourceID, Inline: true},
			discordField{Name: "Issue", Value: ev.ErrorDetail.IssueID, Inline: true},
			discordField{Name: "Severity", Value: ev.ErrorDetail.SeverityText, Inline: true},
		)
	}
	if ev.SavedViewState != nil {
		fields = append(fields,
			discordField{Name: "Saved View", Value: ev.SavedViewState.ViewName, Inline: true},
			discordField{Name: "Matches", Value: fmt.Sprintf("%d in %dm", ev.SavedViewState.MatchedCount, ev.SavedViewState.WindowMinutes), Inline: true},
		)
	}
	p := discordPayload{
		Content: summary,
		Embeds: []discordEmbed{
			{
				Title:       cleanText("Ledge Alert: "+ev.Rule.Name, maxPayloadTitleBytes),
				Description: summary,
				Color:       color,
				Fields:      fields,
				Timestamp:   firedAt,
			},
		},
	}
	return json.Marshal(p)
}
