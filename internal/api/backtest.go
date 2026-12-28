package api

import (
	"net/http"

	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/search"
)

// Thử luật trên log của những ngày trước (LLD 09 mục 3.7 và 3.9). Đường này chỉ đặt một câu tìm loại backtest; kết quả
// đọc bằng các đường của câu tìm, và việc tính là của gói detect.

// maxBacktestBody là trần thân của POST /v1/rules/{id}/test: tệp luật tối đa 64 KiB, viết thành JSON dài nhất gấp sáu.
const maxBacktestBody = 6*MaxRuleBytes + 1024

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

// newBacktest đọc thân rồi đặt lần thử qua RuleDesk. Người không được tìm sự kiện bị từ chối trước khi thân được đọc.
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
	s, err := h.desk.Test(r.Context(), by, id, body.Days, body.Source)
	if err != nil {
		return search.Search{}, h.deskError(r.Context(), err)
	}
	h.storeUp(true)
	return s, nil
}
