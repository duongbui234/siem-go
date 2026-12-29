package normalize_test

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"google.golang.org/protobuf/testing/protocmp"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/retention"
)

// auditRow là một lần đăng nhập sai vào siem-go, chép ra sau hai tháng.
func auditRow() normalize.Audit {
	at := time.Date(2026, 10, 28, 9, 0, 0, 123456000, time.UTC)
	return normalize.Audit{
		InstallID: testkit.InstallID, SourceID: "audit", EventID: ids.EventID{0xab}, Seq: 12, At: at,
		Actor: "truc-1", Action: "auth.login", Object: "truc-1", ClientIP: "203.0.113.9", RequestID: "req-1",
		Raw: []byte(`{"seq":12}`), ReceivedAt: at.AddDate(0, 2, 0), Policy: retention.Policy{StorageClass: 0, RetentionDays: 90},
	}
}

// Đăng nhập sai vào siem-go là đúng loại sự kiện mà đăng nhập sai vào một máy Linux là: lớp 3002, status 2, tên và địa
// chỉ ở đúng cột. Giờ sự kiện là giờ của dòng, còn hạn giữ tính từ lúc chép.
func TestBuildAudit(t *testing.T) {
	t.Parallel()
	got := normalize.BuildAudit(auditRow())
	want := &eventv1.NormalizedEvent{
		SchemaVersion: 1, InstallId: testkit.InstallID[:], EventId: append([]byte{0xab}, make([]byte, 15)...),
		SourceId: "audit", SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL,
		ClassUid: 3002, CategoryUid: 3, ActivityId: 1, TypeUid: 300201, SeverityId: 2, StatusId: 2, OcsfVersion: "1.10.0",
		RawData:      []byte(`{"seq":12}`),
		UnmappedJson: `{"action":"auth.login","object":"truc-1","request_id":"req-1","result":"denied","seq":"12"}`,
	}
	if diff := cmp.Diff(want, got, protocmp.Transform(),
		protocmp.IgnoreFields(want, "time", "received_at", "expires_at", "columns", "ocsf_json")); diff != "" {
		t.Errorf("sự kiện (-muốn +được):\n%s", diff)
	}
	if at := got.GetTime().AsTime(); !at.Equal(time.Date(2026, 10, 28, 9, 0, 0, 123456000, time.UTC)) {
		t.Errorf("time = %s, muốn giờ của dòng", at)
	}
	if at := got.GetExpiresAt().AsTime(); !at.Equal(time.Date(2027, 3, 29, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("expires_at = %s, muốn 90 ngày sau ngày chép", at)
	}
	if c := got.GetColumns(); c.GetUserName() != "truc-1" || string(c.GetSrcIp()[10:]) != "\xff\xff\xcb\x00\x71\x09" {
		t.Errorf("cột = %v", c)
	}
}

// Mỗi việc trong nhật ký ra đúng lớp OCSF, và ocsf_json nói cùng điều với các cột.
func TestBuildAudit_Classes(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		action                  string
		ok                      bool
		class, activity, status uint32
		operation               string
	}{
		{"auth.login", true, 3002, 1, 1, ""},
		{"auth.code", false, 3002, 1, 2, ""},
		{"auth.oidc", false, 3002, 1, 2, ""},
		{"auth.logout", true, 3002, 2, 1, ""},
		{"auth.close_sessions", true, 3002, 2, 1, ""},
		{"alert.close", true, 6003, 99, 1, "alert.close"},
		{"audit.overflow", false, 6003, 99, 2, "audit.overflow"},
	} {
		t.Run(tt.action, func(t *testing.T) {
			t.Parallel()
			in := auditRow()
			in.Action, in.OK, in.Count, in.ClientIP, in.RequestID = tt.action, tt.ok, 40, "", ""
			got := normalize.BuildAudit(in)
			if got.GetClassUid() != tt.class || got.GetActivityId() != tt.activity || got.GetStatusId() != tt.status ||
				got.GetTypeUid() != uint64(tt.class)*100+uint64(tt.activity) || got.GetCategoryUid() != tt.class/1000 {
				t.Errorf("lớp %d, việc %d, kết quả %d", got.GetClassUid(), got.GetActivityId(), got.GetStatusId())
			}
			var ocsf struct {
				ClassUID uint32 `json:"class_uid"`
				StatusID uint32 `json:"status_id"`
				Count    int64  `json:"count"`
				API      struct {
					Operation string `json:"operation"`
				} `json:"api"`
				Src *struct{} `json:"src_endpoint"`
			}
			if err := json.Unmarshal(got.GetOcsfJson(), &ocsf); err != nil {
				t.Fatal(err)
			}
			if ocsf.ClassUID != tt.class || ocsf.StatusID != tt.status || ocsf.Count != 40 || ocsf.API.Operation != tt.operation || ocsf.Src != nil {
				t.Errorf("ocsf_json = %s", got.GetOcsfJson())
			}
		})
	}
}
