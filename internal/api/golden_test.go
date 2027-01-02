package api_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
)

// TestGolden_Lists: thân JSON của các đường đọc luật, ngoại lệ và nguồn đúng từng trường như tệp golden (F-08). Đổi tên,
// bỏ hay thêm một trường là đổi hợp đồng với client, nên phải đỏ ở đây và được sửa tệp một cách có chủ ý.
func TestGolden_Lists(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	later := at.Add(5 * time.Minute)
	// Hạn ở rất xa: "active" tính theo giờ thật, mà tệp golden thì đứng yên.
	expires := time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	analyst := builtin("truc-1", auth.RoleAnalyst)
	broken := storedRule("hong")
	broken.Source = "id: hong\n"
	stored := []detect.Stored{storedRule("do-mat-khau"), broken}
	health := map[string]detect.Health{
		"do-mat-khau": {
			State: detect.HealthPartial, LastRun: at, LastOK: at, LastMatch: at, PartialAt: at, Matches: 8, EmptyEntities: 2,
			Gaps: []detect.HealthGap{{Cause: "cut", Reason: "too_many_results", From: at, To: later}},
		},
		"hong": {State: detect.HealthBroken, LastRun: at, Error: "query-error", ErrorSince: at, DisabledAt: later},
	}
	// Mỗi ca một kho giả: kho giả ghi lại lời gọi mà không khoá, các ca song song dùng chung thì là đua dữ liệu.
	ruled := func() http.Handler {
		return rulesHandler(t, &fakeRules{rules: stored, health: health}, analyst, &fakeDenials{})
	}
	exceptions := &fakeExceptions{list: []detect.Exception{
		{
			ID: uuid.UUID{15: 1}, RuleID: "do-mat-khau", Condition: "src_endpoint.ip=10.0.0.7", Reason: "máy quét",
			Author: "truc-1", CreatedAt: at, ExpiresAt: expires, Hits: 3, LastHitAt: &later,
		},
		{
			ID: uuid.UUID{15: 2}, Condition: "user.name=sv", Reason: "tài khoản dịch vụ", Author: "qt-1", CreatedAt: at,
			ExpiresAt: expires, DisabledAt: &later, DisabledBy: "qt-1",
		},
	}}
	sources := &fakeSourceStore{records: []api.SourceRecord{
		{
			ID: "bastion", Parser: "sshd", Timezone: "UTC", SilentAfter: 8 * time.Minute, CreatedAt: at, LastSeen: &later,
			Batches: 5, Unnamed: 2, MaxBytesPerSecond: 3_000_000, QuotaHits: 17, QuotaDropped: 240, Identities: []api.SourceIdentity{{Kind: "token", ID: "abcdef012345", CreatedAt: at}},
		},
		{ID: "web-1", Parser: "sshd", Timezone: "Asia/Ho_Chi_Minh", StorageClass: 1, CreatedAt: at, MaxBytesPerSecond: 2_000_000},
	}}
	for name, tc := range map[string]struct {
		h      http.Handler
		target string
	}{
		"rules.golden.json":      {ruled(), "/v1/rules"},
		"rule.golden.json":       {ruled(), "/v1/rules/do-mat-khau"},
		"exceptions.golden.json": {exceptionsHandler(t, exceptions, analyst, &fakeDenials{}), "/v1/exceptions"},
		"sources.golden.json":    {sourcesHandler(t, sources, analyst, &fakeDenials{}), "/v1/sources"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			golden(t, ruleRequest(t, tc.h, http.MethodGet, tc.target, ""), "testdata/"+name)
		})
	}
}
