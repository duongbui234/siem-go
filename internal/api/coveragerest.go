package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/duongbui234/siem-go/internal/auth"
)

// REST của trang độ phủ (ADR-0059). Hợp đồng: thêm trường được, đổi hay bỏ trường thì sang /v2.

// coverageRoutes là đường của trang độ phủ. Quyền tìm sự kiện, vì câu trả lời nói nguồn đang gửi trường nào.
func (h *Handler) coverageRoutes() []Route {
	return []Route{{Pattern: "GET /v1/coverage", Perm: auth.EventsSearch, Handler: h.adapt(h.getCoverage)}}
}

// coverageBody là thân của GET /v1/coverage.
type coverageBody struct {
	MeasuredAt        *string             `json:"measured_at"` // null: chưa đo hay số đo đã cũ
	Attack            coverageAttack      `json:"attack"`
	Rules             int                 `json:"rules"` // số luật đang chạy
	Techniques        []coverageTechnique `json:"techniques"`
	Channels          []coverageChannel   `json:"channels"`
	UnknownTechniques []string            `json:"unknown_techniques,omitempty"`
}

// coverageAttack nói bảng ATT&CK nào, kèm dòng bản quyền mà giấy phép đòi đi cùng.
type coverageAttack struct {
	Version   string `json:"version"`
	Copyright string `json:"copyright"`
}

// coverageTechnique là một kỹ thuật trong phản hồi.
type coverageTechnique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics"`
	State   *string  `json:"state"` // "covered", "no_data", "none"; null khi có luật mà chưa đo
	Rules   int      `json:"rules"`
	RuleIDs []string `json:"rule_ids,omitempty"` // chỉ khi người gọi có rules.read
}

// coverageChannel là một kênh Windows mà luật đang chạy đọc.
type coverageChannel struct {
	Name     string  `json:"name"`
	Rules    int     `json:"rules"`
	LastSeen *string `json:"last_seen"` // null: không thấy trong 24 giờ, hay chưa đo (xem measured_at)
}

// jsonTime đổi t sang RFC 3339 UTC; zero thì nil, để JSON ghi null.
func jsonTime(t time.Time) *string {
	if t.IsZero() {
		return nil
	}
	s := t.UTC().Format(time.RFC3339)
	return &s
}

// getCoverage là GET /v1/coverage: mỗi kỹ thuật ATT&CK một trạng thái theo nguồn người gọi được xem.
func (h *Handler) getCoverage(r *http.Request, by Caller) ([]byte, *apiError) {
	if r.URL.RawQuery != "" {
		return nil, badParameter("This path takes no parameters")
	}
	if apiErr := h.checkReady(); apiErr != nil {
		return nil, apiErr
	}
	view, err := h.coverage.Coverage(r.Context(), by.Principal)
	if err != nil {
		if refusal, ok := errors.AsType[*Refused](err); ok {
			h.storeUp(false)
			return nil, refusal.problem
		}
		return nil, internalError(err)
	}
	h.storeUp(true)
	out := coverageBody{
		Attack: coverageAttack{Version: view.Version, Copyright: view.Copyright}, Rules: view.Rules,
		Techniques: make([]coverageTechnique, len(view.Grid.Techniques)), Channels: []coverageChannel{},
		UnknownTechniques: view.Grid.Unknown,
	}
	if view.Measured {
		out.MeasuredAt = jsonTime(view.MeasuredUntil)
	}
	for i, t := range view.Grid.Techniques {
		item := coverageTechnique{ID: t.ID, Name: t.Name, Tactics: t.Tactics, Rules: len(t.Rules)}
		if t.State != CoverageUnmeasured {
			item.State = new(string(t.State))
		}
		for _, rule := range t.Rules {
			if rule.ID != "" {
				item.RuleIDs = append(item.RuleIDs, rule.ID)
			}
		}
		out.Techniques[i] = item
	}
	for _, c := range view.Grid.Channels {
		out.Channels = append(out.Channels, coverageChannel{Name: c.Name, Rules: c.Rules, LastSeen: jsonTime(c.LastSeen)})
	}
	return encode(out)
}
