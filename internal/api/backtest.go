package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/search"
)

// Thử luật trên log của những ngày trước (LLD 09 mục 3.7 và 3.9). Đường này chỉ đặt một câu tìm loại backtest; kết quả
// đọc bằng các đường của câu tìm, và việc tính là của gói detect.

// maxBacktestBody là trần thân của POST /v1/rules/{id}/test: tệp luật tối đa 64 KiB, viết thành JSON dài nhất gấp sáu.
const maxBacktestBody = 6*detect.MaxFileBytes + 1024

// newRuleDays là tuổi của chế độ "chỉ ghi nhận" mà dưới đó người thử được nhắc đợi thêm.
const newRuleDays = 7

// warnNewRule là lời nhắc đó (LLD 09 mục 3.7). Nhắc chứ không chặn.
const warnNewRule = "This rule has been recording for less than 7 days: compare this with its real findings before it alerts."

// testRule là POST /v1/rules/{id}/test, thân {"days": 1..30, "source": "…"}: source vắng thì thử bản đang lưu, có thì thử
// tệp đó mà không lưu. Trả 202 cùng địa chỉ của câu tìm.
func (h *Handler) testRule(w http.ResponseWriter, r *http.Request, by Caller) {
	var body []byte
	created, apiErr := h.newBacktest(r, by)
	if apiErr == nil {
		body, apiErr = encode(searchCreated{SearchID: created.ID, State: created.State})
	}
	if apiErr == nil {
		w.Header().Set("Location", "/v1/searches/"+created.ID.String())
	}
	h.respond(w, r, http.StatusAccepted, body, apiErr)
}

// newBacktest kiểm quyền, đọc và kiểm tệp luật được thử, rồi đặt câu tìm. Tệp chưa lưu được kiểm đúng như lúc lưu, nên
// chỗ sai được nói ngay chứ không thành một câu tìm hỏng.
func (h *Handler) newBacktest(r *http.Request, by Caller) (search.Search, *apiError) {
	id, apiErr := h.ruleID(r)
	if apiErr != nil {
		return search.Search{}, apiErr
	}
	if !by.Allows(auth.EventsSearch) {
		return search.Search{}, h.forbid(r.Context(), by, search.Action, id, "Testing a rule on past events needs events.search")
	}
	if r.URL.RawQuery != "" {
		return search.Search{}, badParameter("This path takes no parameters")
	}
	var body struct {
		Days   int    `json:"days"`
		Source string `json:"source"`
	}
	const want = `The body must be one JSON object {"days":1..30,"source":"<optional rule YAML>"}`
	if apiErr := decodeWithin(r.Body, maxBacktestBody, &body, want); apiErr != nil {
		return search.Search{}, apiErr
	}
	ctx, cancel := context.WithTimeout(r.Context(), queryTimeout)
	defer cancel()
	stored, _, err := h.rules.Get(ctx, id)
	found := err == nil
	// Bản nháp của một luật chưa lưu vẫn thử được.
	if err != nil && (body.Source == "" || !errors.Is(err, detect.ErrNoRule)) {
		return search.Search{}, h.ruleError(r.Context(), err)
	}
	rule, source, apiErr := h.triedRule(r.Context(), id, stored, body.Source)
	if apiErr != nil {
		return search.Search{}, apiErr
	}
	var warnings []string
	if rule.WaitsForClose() {
		warnings = append(warnings, warnAbsence)
	}
	if found && stored.Mode == string(detect.ModeRecord) && time.Since(stored.ModeSince) < newRuleDays*24*time.Hour {
		warnings = append(warnings, warnNewRule)
	}
	job, err := json.Marshal(detect.BacktestJob{RuleID: id, Source: source})
	if err != nil {
		return search.Search{}, h.storeError(r.Context(), err)
	}
	s, err := h.searches.CreateBacktest(ctx, by.Principal, search.Backtest{Query: rule.Query, Rule: id, Days: body.Days, Job: job, Warnings: warnings},
		search.Origin{ClientIP: by.ClientIP, RequestID: by.RequestID})
	if err != nil {
		return search.Search{}, h.searchError(r.Context(), err)
	}
	h.storeUp(true)
	return s, nil
}

// triedRule trả luật sẽ được thử và tệp của nó: source khi người gọi gửi, không thì bản đang lưu. Bản đang lưu được đọc
// như jobs đọc (không chạy lại tests), tệp gửi lên được đọc như lúc lưu.
func (h *Handler) triedRule(requestCtx context.Context, id string, stored detect.Stored, source string) (detect.Rule, string, *apiError) {
	if source == "" {
		rule := stored.Rule()
		if rule.Broken != nil {
			return detect.Rule{}, "", h.ruleError(requestCtx, &detect.InvalidError{Err: rule.Broken})
		}
		return rule, stored.Source, nil
	}
	invalid := func(err error) (detect.Rule, string, *apiError) {
		return detect.Rule{}, "", h.ruleError(requestCtx, &detect.InvalidError{Err: err})
	}
	// Câu tìm cất phần việc trong jsonb, thứ không nhận byte NUL.
	if len(source) > detect.MaxFileBytes || strings.ContainsRune(source, 0) {
		return invalid(errors.New("the rule must be at most 64 KiB of text"))
	}
	rule, err := detect.Parse(id+".yaml", []byte(source))
	if err == nil && rule.ID != id {
		err = errors.New("the id in the file is not the rule in the path")
	}
	if err != nil {
		return invalid(err)
	}
	return rule, source, nil
}
