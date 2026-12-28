package app

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/alert"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/notify"
	"github.com/duongbui234/siem-go/internal/source"
)

// Tệp này nối ba gói không biết nhau: monitor và detect có chuyện để nói, notify biết nói với ai (kien-truc mục 3.3).

// TellIssues là monitor.Tell trên hộp thư chờ của notify.
func TellIssues(ctx context.Context, tx pgx.Tx, notices []monitor.Notice) error {
	out := make([]notify.Issue, len(notices))
	for i, n := range notices {
		out[i] = notify.Issue(n) // hai kiểu có cùng các trường; đổi một bên thì chỗ này không biên dịch
	}
	return notify.TellIssues(ctx, tx, out)
}

// TellAlerts là detect.Tell trên hộp thư chờ của notify. Tin chỉ có những gì bảng cảnh báo có: không có dòng log nào
// (G2-8). Cảnh báo mang ReturnedSources là cảnh báo vừa quay về "mới", nên tin của nó khác tin lúc tạo.
func TellAlerts(ctx context.Context, tx pgx.Tx, changed []alert.Alert) error {
	out := make([]notify.Alert, len(changed))
	for i, a := range changed {
		out[i] = notify.Alert{
			ID: a.ID, RuleID: a.RuleID, Rule: a.RuleName, Severity: int(a.Severity),
			Events: a.EventCount, First: a.FirstEventTime, Last: a.LastEventTime, Sources: a.SourceIDs,
		}
		if len(a.ReturnedSources) > 0 {
			out[i].Added, out[i].AcknowledgedBy = a.ReturnedSources, a.AcknowledgedBy
		}
		for _, e := range a.Entity {
			out[i].Fields, out[i].Values = append(out[i].Fields, e.Name), append(out[i].Values, e.Value)
		}
	}
	return notify.TellAlerts(ctx, tx, out)
}

// WatchedSources trả hàm đọc các nguồn của store cho việc canh nguồn im.
func WatchedSources(store *source.Store) func(context.Context) ([]monitor.Source, error) {
	return func(ctx context.Context) ([]monitor.Source, error) {
		all, err := store.Watched(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]monitor.Source, len(all))
		for i, s := range all {
			out[i] = monitor.Source(s)
		}
		return out, nil
	}
}
