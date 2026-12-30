package detect

import (
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/contract"
)

// Seam: hàm xét trạng thái sức khoẻ, không cần database. Thứ tự xét là của LLD 09 mục 3.8.

// TestHealthState: trạng thái nào đứng trước khi nhiều điều cùng đúng; "chưa từng chạy" và "30 ngày không khớp" là hai
// trạng thái riêng, khác "khoẻ".
func TestHealthState(t *testing.T) {
	t.Parallel()
	now := time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)
	ago := func(d time.Duration) time.Time { return now.Add(-d) }
	day := 24 * time.Hour
	// ran là một luật khoẻ: vừa chạy, khớp hôm qua.
	ran := Health{LastRun: ago(time.Minute), LastMatch: ago(day)}
	// with trả ran sau khi change sửa một điều.
	with := func(change func(*Health)) Health {
		h := ran
		change(&h)
		return h
	}
	// everything có mọi chuyện xấu cùng lúc, để thấy cái nào được nói trước.
	everything := Health{LastRun: ago(time.Minute), DisabledAt: ago(time.Hour), ErrorSince: ago(time.Hour), PartialAt: ago(time.Hour)}
	for name, tc := range map[string]struct {
		mode  Mode
		h     Health
		first time.Time // lúc bản đầu tiên được lưu
		want  HealthState
	}{
		"nháp":                        {ModeDraft, everything, ago(90 * day), HealthDraft},
		"tạm dừng":                    {ModePaused, everything, ago(90 * day), HealthPaused},
		"bị ngắt trước hỏng":          {ModeAlert, everything, ago(90 * day), HealthDisabled},
		"hỏng trước một phần":         {ModeAlert, with(func(h *Health) { h.ErrorSince, h.PartialAt = ago(time.Hour), ago(time.Hour) }), ago(90 * day), HealthBroken},
		"chưa từng chạy":              {ModeRecord, Health{}, ago(time.Minute), HealthNeverRan},
		"chưa từng chạy, luật cũ":     {ModeAlert, Health{}, ago(90 * day), HealthNeverRan},
		"một phần trong 24 giờ":       {ModeAlert, with(func(h *Health) { h.PartialAt = ago(23 * time.Hour) }), ago(90 * day), HealthPartial},
		"một phần đã quá 24 giờ":      {ModeAlert, with(func(h *Health) { h.PartialAt = ago(25 * time.Hour) }), ago(90 * day), HealthOK},
		"30 ngày không khớp":          {ModeAlert, with(func(h *Health) { h.LastMatch = ago(31 * day) }), ago(90 * day), HealthSilent},
		"chưa khớp lần nào, đã lâu":   {ModeRecord, with(func(h *Health) { h.LastMatch = time.Time{} }), ago(31 * day), HealthSilent},
		"chưa khớp lần nào, còn mới":  {ModeRecord, with(func(h *Health) { h.LastMatch = time.Time{} }), ago(29 * day), HealthOK},
		"khoẻ":                        {ModeAlert, ran, ago(90 * day), HealthOK},
		"khớp gần đây dù luật mới cũ": {ModeAlert, with(func(h *Health) { h.LastMatch = ago(29 * day) }), ago(90 * day), HealthOK},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if got := healthState(tc.mode, tc.h, tc.first, now); got != tc.want {
				t.Errorf("healthState = %q, muốn %q", got, tc.want)
			}
		})
	}
}

// TestGapCause: mỗi lý do khoảng hở thuộc đúng một trong các nhóm người đọc hiểu được; lý do mới chưa xếp thì coi là bị
// cắt, để nó không biến mất khỏi sức khoẻ.
func TestGapCause(t *testing.T) {
	t.Parallel()
	for reason, want := range map[string]string{
		reasonPaused: causePaused, reasonCatchUp: causeLate, reasonTooOld: causeLate, reasonLimit: causeCut,
		reasonTooManyGroups: causeCut, reasonTooManyResults: causeCut, reasonTooManyEntities: causeCut,
		reasonTooManyEvents: causeCut, reasonBroken: causeBroken, "ly_do_moi": causeCut,
	} {
		if got := gapCause(reason); got != want {
			t.Errorf("gapCause(%q) = %q, muốn %q", reason, got, want)
		}
	}
}

// TestHealth_ForRealtime: luật tức thời chỉ giữ lỗi mà đường của nó sinh ra: matcher ngắt, và không chạy được (bảng tra
// thiếu). Lỗi và lần ngắt còn lại từ lúc nó chạy theo lịch thì bỏ.
func TestHealth_ForRealtime(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 30, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		lastError string
		kept      bool
	}{
		{kindQuery, true},
		{contract.ReasonMatcherPanic, true},
		{contract.ReasonMatcherCPU, true},
		{kindPanic, false},
		{"limit-rows", false},
	} {
		h := Health{Realtime: true, Error: tc.lastError, ErrorSince: at, DisabledAt: at, LastRun: at}
		h.forRealtime()
		if kept := h.Error == tc.lastError && h.ErrorSince.Equal(at); kept != tc.kept || !h.DisabledAt.IsZero() || !h.LastRun.IsZero() {
			t.Errorf("lỗi %q: giữ = %v (muốn %v), sức khoẻ = %+v", tc.lastError, kept, tc.kept, h)
		}
	}
}
