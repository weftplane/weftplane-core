package core

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/weftplane/weftplane-core/internal/metrics"
	"github.com/weftplane/weftplane-core/internal/store"
)

const auditTailSample = 10000

// RunAuditVerifier runs the §6.8 verifier: hourly tail check over the last
// 10k rows and a weekly full scan that writes an anchor and appends the head
// hash to the configured append-only sink.
func (s *Server) RunAuditVerifier(ctx context.Context) {
	tail := s.auditTailInterval
	if tail <= 0 {
		tail = time.Hour
	}
	full := s.auditFullInterval
	if full <= 0 {
		full = 7 * 24 * time.Hour
	}
	tailTicker := time.NewTicker(tail)
	fullTicker := time.NewTicker(full)
	defer tailTicker.Stop()
	defer fullTicker.Stop()

	s.refreshAuditChainHeadAge(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tailTicker.C:
			if _, err := s.verifyAuditOnce(ctx, "tail", false); err != nil && s.log != nil {
				s.log.Warn("audit tail verification failed", "err", err)
			}
			s.refreshAuditChainHeadAge(ctx)
		case <-fullTicker.C:
			if _, err := s.verifyAuditOnce(ctx, "full", true); err != nil && s.log != nil {
				s.log.Warn("audit full verification failed", "err", err)
			}
			s.refreshAuditChainHeadAge(ctx)
		}
	}
}

func (s *Server) refreshAuditChainHeadAge(ctx context.Context) {
	t, err := s.st.AuditChainHeadTime(ctx)
	if err != nil || t.IsZero() {
		return
	}
	age := time.Since(t).Seconds()
	if age < 0 {
		age = 0
	}
	metrics.AuditChainHeadAgeSeconds.Set(age)
}

// verifyAuditOnce runs one verifier pass and persists the outcome. mode is
// "tail" or "full"; anchor is implied by mode == "full".
func (s *Server) verifyAuditOnce(ctx context.Context, mode string, anchor bool) (store.AuditVerification, error) {
	started := time.Now().UTC()
	v := store.AuditVerification{Mode: mode, Valid: true, StartedAt: started}

	interrupted, err := s.st.InterruptPendingAudits(ctx, store.AuditPendingDeadline)
	if err != nil {
		v.Valid = false
		v.Err = "interrupt pending audits: " + err.Error()
		v.FinishedAt = time.Now().UTC()
		out, rerr := s.st.RecordAuditVerification(ctx, v)
		s.emitAuditVerifyFailed(ctx, v, "interrupt_error")
		if rerr != nil {
			return out, rerr
		}
		return out, err
	}
	v.InterruptedPending = int(interrupted)

	var res store.AuditVerifyResult
	if mode == "full" {
		res, err = s.st.Verify(ctx)
	} else {
		res, err = s.st.VerifyTail(ctx, auditTailSample)
	}
	if err != nil {
		v.Valid = false
		v.Err = err.Error()
		v.FinishedAt = time.Now().UTC()
		out, rerr := s.st.RecordAuditVerification(ctx, v)
		s.emitAuditVerifyFailed(ctx, v, "scan_error")
		if rerr != nil {
			return out, rerr
		}
		return out, err
	}

	v.Valid = res.Valid
	v.VerifiedRows = res.VerifiedRows
	v.HeadID = res.HeadID
	v.HeadHash = res.HeadHash
	v.BrokenAt = res.BrokenAt

	if !res.Valid {
		v.FinishedAt = time.Now().UTC()
		out, rerr := s.st.RecordAuditVerification(ctx, v)
		s.emitAuditVerifyFailed(ctx, v, "chain_broken")
		if rerr != nil {
			return out, rerr
		}
		return out, nil
	}

	if anchor {
		anchoredAt, aerr := s.st.WriteAuditAnchor(ctx, res.HeadID, res.HeadHash, res.VerifiedRows)
		if aerr != nil {
			v.Err = "anchor write: " + aerr.Error()
			v.FinishedAt = time.Now().UTC()
			out, rerr := s.st.RecordAuditVerification(ctx, v)
			s.emitAuditVerifyFailed(ctx, v, "anchor_failed")
			if rerr != nil {
				return out, rerr
			}
			return out, aerr
		}
		v.Anchored = true
		if serr := s.appendAuditAnchor(ctx, anchoredAt, res); serr != nil {
			v.Err = "anchor sink append: " + serr.Error()
			if s.log != nil {
				s.log.Warn("audit anchor sink append failed", "err", serr)
			}
		}
		s.recordAuditSystem(ctx, "audit.anchor", res.HeadID, mustJSON(map[string]any{
			"headId": res.HeadID, "headHash": hex.EncodeToString(res.HeadHash),
			"verifiedRows": res.VerifiedRows, "anchoredAt": anchoredAt,
			"sinkAppended": v.Err == "",
		}))
		s.emitEvent(ctx, store.Event{
			Type: store.EventAuditAnchored, Subject: res.HeadID,
			Data: mustJSON(map[string]any{
				"headId": res.HeadID, "headHash": hex.EncodeToString(res.HeadHash),
				"verifiedRows": res.VerifiedRows, "anchoredAt": anchoredAt,
				"sinkAppended": v.Err == "",
			}),
		})
		if v.Err != "" {
			s.emitAuditVerifyFailed(ctx, v, "anchor_sink_failed")
		}
	}
	v.FinishedAt = time.Now().UTC()
	out, rerr := s.st.RecordAuditVerification(ctx, v)
	if rerr != nil {
		return out, rerr
	}
	return out, nil
}

func (s *Server) emitAuditVerifyFailed(ctx context.Context, v store.AuditVerification, reason string) {
	data := mustJSON(map[string]any{
		"mode":            v.Mode,
		"reason":          reason,
		"brokenAt":        v.BrokenAt,
		"headId":          v.HeadID,
		"verifiedRows":    v.VerifiedRows,
		"error":           v.Err,
		"interruptedRows": v.InterruptedPending,
	})
	s.recordAuditSystem(ctx, "audit.verification_failed", v.BrokenAt, data)
	s.emitEvent(ctx, store.Event{
		Type: store.EventAuditVerifyFailed, Subject: v.HeadID, Data: data,
	})
}

func (s *Server) recordAuditSystem(ctx context.Context, action, resourceID string, payload []byte) {
	entry := &store.AuditEntry{
		ActorType: "system", ActorDisplay: "core-audit-verifier",
		Action: action, ResourceType: "audit", ResourceID: resourceID,
		Payload: payload,
	}
	if err := s.st.Append(ctx, entry); err != nil {
		if s.log != nil {
			s.log.Warn("audit verifier audit append failed", "action", action, "err", err)
		}
		return
	}
	_ = s.st.Complete(ctx, entry.ID, "success", []byte("{}"))
}

// appendAuditAnchor appends the weekly head record to the operator-configured
// append-only sink as a single newline-terminated JSON line.
func (s *Server) appendAuditAnchor(ctx context.Context, anchoredAt time.Time, res store.AuditVerifyResult) error {
	if s.auditSinkURL == "" {
		return nil
	}
	body, err := json.Marshal(map[string]any{
		"anchoredAt":   anchoredAt.UTC().Format(time.RFC3339Nano),
		"headId":       res.HeadID,
		"headHash":     hex.EncodeToString(res.HeadHash),
		"verifiedRows": res.VerifiedRows,
		"component":    "weftplane-core",
	})
	if err != nil {
		return err
	}
	body = append(body, '\n')
	reqCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, s.auditSinkURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	if s.auditSinkToken != "" {
		req.Header.Set("Authorization", "Bearer "+s.auditSinkToken)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("anchor sink returned HTTP %d", resp.StatusCode)
	}
	return nil
}
