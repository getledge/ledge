package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/getledge/ledge/internal/model"
)

func formatCompactRecord(rec model.Record) string {
	var b strings.Builder
	b.WriteString(rec.EventTime)
	b.WriteByte(' ')
	sev := rec.SeverityText
	if sev == "" {
		sev = fmt.Sprintf("SEV%d", rec.SeverityNumber)
	}
	b.WriteString(sev)
	b.WriteByte(' ')
	b.WriteString(rec.SourceID)
	b.WriteString(" #")
	b.WriteString(rec.IngestID)
	if rec.TraceID != "" {
		b.WriteString(" trace=")
		b.WriteString(rec.TraceID)
	}
	b.WriteByte(' ')
	b.WriteString(sanitizeSingleLine(rec.Message))
	return b.String()
}

func sanitizeSingleLine(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	return s
}

func writeRows(w io.Writer, format string, rows []model.Record) error {
	switch format {
	case "compact":
		for _, rec := range rows {
			if _, err := fmt.Fprintln(w, formatCompactRecord(rec)); err != nil {
				return err
			}
		}
		return nil
	case "jsonl":
		enc := json.NewEncoder(w)
		enc.SetEscapeHTML(false)
		for _, rec := range rows {
			if err := enc.Encode(rec); err != nil {
				return err
			}
		}
		return nil
	default:
		return fmt.Errorf("unsupported format %q", format)
	}
}

func writePrettyJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

func writePrettyRawJSON(w io.Writer, raw json.RawMessage) error {
	var buf bytes.Buffer
	if err := json.Indent(&buf, raw, "", "  "); err != nil {
		return err
	}
	buf.WriteByte('\n')
	_, err := w.Write(buf.Bytes())
	return err
}

func writePrettyDetail(w io.Writer, rec model.Record) error {
	var b strings.Builder
	fmt.Fprintf(&b, "Ingest ID:   %s\n", rec.IngestID)
	fmt.Fprintf(&b, "Event ID:    %s\n", rec.EventID)
	fmt.Fprintf(&b, "Source:      %s\n", rec.SourceID)
	fmt.Fprintf(&b, "Severity:    %s (%d)\n", rec.SeverityText, rec.SeverityNumber)
	fmt.Fprintf(&b, "Event Time:  %s\n", rec.EventTime)
	fmt.Fprintf(&b, "Received At: %s\n", rec.ReceivedAt)
	if rec.TraceID != "" {
		fmt.Fprintf(&b, "Trace ID:    %s\n", rec.TraceID)
	}
	if rec.SpanID != "" {
		fmt.Fprintf(&b, "Span ID:     %s\n", rec.SpanID)
	}
	fmt.Fprintf(&b, "Message:     %s\n", rec.Message)
	attrs := bytes.TrimSpace(rec.Attributes)
	if len(attrs) == 0 {
		attrs = []byte("{}")
	}
	var attrBuf bytes.Buffer
	if err := json.Indent(&attrBuf, attrs, "  ", "  "); err == nil {
		fmt.Fprintf(&b, "Attributes:\n  %s\n", attrBuf.String())
	} else {
		fmt.Fprintf(&b, "Attributes:  %s\n", string(attrs))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func writeSourcesTable(w io.Writer, sources []SourceItem) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "SOURCE_ID\tSERVICE\tENVIRONMENT\tSTATUS"); err != nil {
		return err
	}
	for _, s := range sources {
		status := "active"
		if s.Revoked {
			status = "revoked"
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", s.SourceID, s.Service, s.Environment, status); err != nil {
			return err
		}
	}
	return tw.Flush()
}

func writeViewsTable(w io.Writer, views []SavedViewItem) error {
	tw := tabwriter.NewWriter(w, 0, 2, 2, ' ', 0)
	if _, err := fmt.Fprintln(tw, "NAME\tPRESET\tMIN_SEVERITY\tSOURCES\tTERMS\tTRACE_ID"); err != nil {
		return err
	}
	for _, v := range views {
		srcs := "-"
		if len(v.Sources) > 0 {
			srcs = strings.Join(v.Sources, ",")
		}
		terms := "-"
		if len(v.Terms) > 0 {
			terms = strings.Join(v.Terms, ",")
		}
		traceID := "-"
		if v.TraceID != "" {
			traceID = v.TraceID
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t%s\t%s\n", v.Name, v.Preset, v.MinSeverity, srcs, terms, traceID); err != nil {
			return err
		}
	}
	return tw.Flush()
}
