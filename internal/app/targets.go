package app

import (
	"context"

	"github.com/duongbui234/mini-siem/internal/platform/health"
)

// defaultTargets là bảng target của Phase 1. Bảng khai báo tường minh thay vì init() tự đăng ký
// (quy-tac-code mục 6): nhìn một chỗ thấy đủ target, và F-10 so được với workspace.dsl.
// Ticket 04–09 thay New của từng dòng bằng hàm tạo trong internal/<container>.
func defaultTargets() []Target {
	return []Target{
		{Name: "ingest-gateway", New: newIdle},      // ticket 04
		{Name: "normalizer", New: newIdle},          // ticket 05
		{Name: "event-sink", New: newIdle},          // ticket 07
		{Name: "detection-scheduler", New: newIdle}, // ticket 08
		{Name: "alert-case", New: newIdle},          // ticket 09
	}
}

// idle là thân tạm của target chưa viết: sẵn sàng ngay rồi chờ tắt.
type idle struct{}

func newIdle(context.Context, Deps) (Service, error) { return idle{}, nil }

func (idle) Run(ctx context.Context, p *health.Probe) error {
	p.SetReady(true)
	<-ctx.Done()
	return nil
}

func (idle) Close(context.Context) error { return nil }
