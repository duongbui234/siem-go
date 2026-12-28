package app

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/duongbui234/siem-go/internal/auth"
)

// TestRefreshReport_CountsAndLogs_INV09: mỗi kết quả hỏi lại vào đúng nhãn, cả ba nhãn có từ đầu, và chỉ kết quả khác
// ok mới ghi log, kèm tên người và lỗi.
func TestRefreshReport_CountsAndLogs_INV09(t *testing.T) {
	t.Parallel()
	reg := prometheus.NewRegistry()
	var logs bytes.Buffer
	report, err := refreshReport(reg, slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	counts := func() map[string]float64 {
		t.Helper()
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]float64{}
		for _, f := range families {
			for _, m := range f.GetMetric() {
				out[f.GetName()+"/"+m.GetLabel()[0].GetValue()] = m.GetCounter().GetValue()
			}
		}
		return out
	}
	const name = "siem_oidc_refresh_total/"
	if diff := cmp.Diff(map[string]float64{name + "ok": 0, name + "rejected": 0, name + "unavailable": 0}, counts()); diff != "" {
		t.Errorf("lúc đầu (-muốn +nhận):\n%s", diff)
	}

	report(t.Context(), auth.RefreshOK, "lan", nil)
	if logs.Len() != 0 {
		t.Errorf("lượt tốt mà ghi log: %s", logs.String())
	}
	report(t.Context(), auth.RefreshRejected, "lan", errors.New("400 invalid_grant"))
	report(t.Context(), auth.RefreshUnavailable, "truc", errors.New("connection refused"))
	report(t.Context(), auth.RefreshUnavailable, "truc", errors.New("connection refused"))
	if diff := cmp.Diff(map[string]float64{name + "ok": 1, name + "rejected": 1, name + "unavailable": 2}, counts()); diff != "" {
		t.Errorf("sau bốn lượt (-muốn +nhận):\n%s", diff)
	}
	for _, want := range []string{"level=INFO", "actor=lan", "invalid_grant", "level=WARN", "actor=truc", "connection refused"} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("log thiếu %q:\n%s", want, logs.String())
		}
	}
	if _, err := refreshReport(reg, slog.New(slog.DiscardHandler)); err == nil {
		t.Error("đăng ký số đo lần hai mà không lỗi")
	}
}
