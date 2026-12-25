package siemctl

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/reconcile"
)

// TestReconcile_BadArgs: dùng sai thì mã 2 và chưa nối đâu cả.
func TestReconcile_BadArgs(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct{ name, args, want string }{
		{"không có lệnh con", "reconcile", "usage:"},
		{"lệnh con lạ", "reconcile sửa", "usage:"},
		{"đối số thừa", "reconcile status 3", `unexpected argument "3"`},
		{"thiếu DSN", "reconcile status", "SIEM_POSTGRES_ADMIN_DSN"},
		{"run thiếu DSN", "reconcile run", "SIEM_POSTGRES_ADMIN_DSN"},
		{"run với dải, thiếu DSN", "reconcile run -partition 0 -from 0 -to 5", "SIEM_POSTGRES_ADMIN_DSN"},
		{"run thiếu -to", "reconcile run -partition 3 -from 5", "all of -partition, -from and -to"},
		{"run dải ngược", "reconcile run -partition 3 -from 5 -to 5", "invalid range"},
		{"run partition âm", "reconcile run -partition -1 -from 5 -to 9", "invalid range"},
		{"run cờ lạ", "reconcile run -topic x", "flag provided but not defined"},
		{"run đối số thừa", "reconcile run ngay", `unexpected argument "ngay"`},
	} {
		var out, errOut bytes.Buffer
		err := Run(t.Context(), strings.Fields(tt.args), nil, Stdin{}, &out, &errOut)
		if ExitCode(err) != 2 || !strings.Contains(err.Error(), tt.want) || out.Len() > 0 {
			t.Errorf("%s: %v (mã %d), in %q; muốn mã 2 và %q", tt.name, err, ExitCode(err), out.String(), tt.want)
		}
	}
}

// TestReconcile_Print: đủ, thiếu, đang dồn, và chưa từng chạy. Người vận hành phải phân biệt được "không
// thiếu" với "chưa biết".
func TestReconcile_Print(t *testing.T) {
	t.Parallel()
	at := time.Date(2026, 12, 25, 10, 20, 3, 0, time.UTC)
	for _, tt := range []struct {
		name   string
		status lease.Status
		report *reconcile.Report
		want   []string
	}{
		{"chưa chạy lần nào", lease.Status{LastError: "unavailable"}, nil, []string{
			"Đối soát: chưa chạy lần nào; lần chạy sau đó lỗi: unavailable",
		}},
		{"đủ", lease.Status{LastOK: at}, &reconcile.Report{Topic: "events.norm", Partitions: 12, CheckedTo: at, Checked: 52_200_000, Excused: 5, Took: 1900 * time.Millisecond}, []string{
			"events.norm: 12 partition, đã kiểm tới 2026-12-25T10:20:03Z, đang thiếu 0, có lý do 5",
			"",
			"Lượt cuối xét 52200000 sự kiện trong 1.9s.",
			"Đối soát: lần cuối 2026-12-25T10:20:03Z, không thấy sự cố",
		}},
		{"thiếu, còn partition chưa đọc, phần cũ quay vòng", lease.Status{LastOK: at, Problems: make([]lease.Problem, 1)}, &reconcile.Report{
			Topic: "events.norm", Partitions: 12, NotRead: []int32{4, 7}, Checked: 900, Missing: 101, FullSweep: 35 * time.Minute,
			Gaps: []reconcile.Gap{{Partition: 3, From: 390_000, To: 390_100}, {Partition: 7, From: 77, To: 78}},
		}, []string{
			"events.norm: 12 partition, chưa kiểm hết phần đã nhận, đang thiếu 101, có lý do 0",
			"  partition 3 thiếu [390000, 390100), 100 sự kiện",
			"  partition 7 thiếu [77, 78), 1 sự kiện",
			"  event-sink chưa đọc partition [4 7]",
			"",
			"Lượt cuối xét 900 sự kiện trong 0s. Nhiều hơn mức một lượt: phần cũ được xét lại mỗi 35m0s.",
			"Đối soát: lần cuối 2026-12-25T10:20:03Z, thấy 1 sự cố",
		}},
		{"đã bù, và kiểm thêm một dải cũ", lease.Status{LastOK: at}, &reconcile.Report{
			Topic: "events.norm", Partitions: 12, CheckedTo: at, Checked: 6000, Refilled: 66, Took: 45 * time.Millisecond,
			Asked: &reconcile.Asked{Partition: 3, From: 10, To: 5000, Checked: 900},
		}, []string{
			"events.norm: 12 partition, đã kiểm tới 2026-12-25T10:20:03Z, đang thiếu 0, có lý do 0",
			"",
			"Lượt cuối xét 6000 sự kiện trong 45ms. Thiếu 66, đã bù 66 từ Kafka. Dải đã nhờ, partition 3 [10, 5000): xét thêm 900 sự kiện.",
			"Đối soát: lần cuối 2026-12-25T10:20:03Z, không thấy sự cố",
		}},
	} {
		if tt.report != nil {
			raw, err := json.Marshal(tt.report) // đi qua đúng dạng nằm trong job_state
			if err != nil {
				t.Fatal(err)
			}
			tt.status.Report = raw
		}
		var out bytes.Buffer
		if err := printReconcile(&out, tt.status); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(strings.Join(tt.want, "\n")+"\n", out.String()); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", tt.name, diff)
		}
	}
}
