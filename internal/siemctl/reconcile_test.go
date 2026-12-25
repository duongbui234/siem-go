package siemctl

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"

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
		{"ack không nhận dải nào", "reconcile ack 3", `unexpected argument "3"`},
		{"ack thiếu DSN", "reconcile ack", "SIEM_POSTGRES_ADMIN_DSN"},
		{"thiếu DSN", "reconcile status", "SIEM_POSTGRES_ADMIN_DSN"},
		{"run thiếu DSN", "reconcile run", "SIEM_POSTGRES_ADMIN_DSN"},
		{"run với dải, thiếu DSN", "reconcile run -partition 0 -from 0 -to 5", "SIEM_POSTGRES_ADMIN_DSN"},
		{"run thiếu -to", "reconcile run -partition 3 -from 5", "all of -partition, -from and -to"},
		{"run dải ngược", "reconcile run -partition 3 -from 5 -to 5", "invalid range"},
		{"run partition âm", "reconcile run -partition -1 -from 5 -to 9", "invalid range"},
		{"run -mark-lost mà không nêu dải", "reconcile run -mark-lost", "all of -partition, -from and -to"},
		{"run -mark-lost thiếu một cờ", "reconcile run -mark-lost -partition 0 -from 5", "all of -partition, -from and -to"},
		{"run -mark-lost với dải, thiếu DSN", "reconcile run -partition 0 -from 0 -to 5 -mark-lost", "SIEM_POSTGRES_ADMIN_DSN"},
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
	topic, old := uuid.MustParse("0b9d6c1e-4a2f-4c11-9e55-730d128abb01"), uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	for _, tt := range []struct {
		name   string
		status lease.Status
		report *reconcile.Report
		lost   reconcile.Losses
		want   []string
	}{
		{"chưa chạy lần nào", lease.Status{LastError: "unavailable"}, nil, reconcile.Losses{}, []string{
			"Đối soát: chưa chạy lần nào; lần chạy sau đó lỗi: unavailable",
		}},
		{"đủ", lease.Status{LastOK: at}, &reconcile.Report{
			Topic: "events.norm", Partitions: 12, CheckedTo: at, Checked: 52_200_000, Took: 1900 * time.Millisecond,
			Excused: 108, ExcusedBy: map[reconcile.Reason]int64{reconcile.DeadLetter: 5, reconcile.Expired: 101, reconcile.NoRecord: 2},
		}, reconcile.Losses{}, []string{
			"events.norm: 12 partition, đã kiểm tới 2026-12-25T10:20:03Z, đang thiếu 0, có lý do 108",
			"  có lý do: kho từ chối (bản gốc ở topic lỗi) 5, đã quá hạn giữ 101, Kafka không có bản ghi 2",
			"",
			"Lượt cuối xét 52200000 sự kiện trong 1.9s.",
			"Đối soát: lần cuối 2026-12-25T10:20:03Z, không thấy sự cố",
		}},
		{"thiếu, còn partition chưa đọc, phần cũ quay vòng", lease.Status{LastOK: at, Problems: make([]lease.Problem, 1)}, &reconcile.Report{
			Topic: "events.norm", Partitions: 12, NotRead: []int32{4, 7}, Checked: 900, Missing: 101, FullSweep: 35 * time.Minute,
			Gaps: []reconcile.Gap{{Partition: 3, From: 390_000, To: 390_100}, {Partition: 7, From: 77, To: 78}},
		}, reconcile.Losses{}, []string{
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
			Asked: &reconcile.Asked{Partition: 3, From: 10, To: 5000, Checked: 900, Gone: 40},
		}, reconcile.Losses{}, []string{
			"events.norm: 12 partition, đã kiểm tới 2026-12-25T10:20:03Z, đang thiếu 0, có lý do 0",
			"",
			"Lượt cuối xét 6000 sự kiện trong 45ms. Thiếu 66, đã bù 66 từ Kafka. Dải đã nhờ, partition 3 [10, 5000): xét thêm 900 sự kiện. Không kiểm được 40 sự kiện của dải vì Kafka không còn giữ. Bản lưu vướng ở đó thì chạy lại với -mark-lost: phần nào kho cũng không có sẽ được ghi là mất hẳn.",
			"Đối soát: lần cuối 2026-12-25T10:20:03Z, không thấy sự cố",
		}},
		{"mất hẳn, cả ở topic cũ", lease.Status{LastOK: at, Problems: make([]lease.Problem, 1)}, &reconcile.Report{
			Topic: "events.norm", TopicID: topic, Partitions: 12, CheckedTo: at, Checked: 900, Excused: 40, ExcusedBy: map[reconcile.Reason]int64{reconcile.Lost: 40},
		}, reconcile.Losses{Events: 60, Ranges: 23, First: []reconcile.Loss{
			{TopicID: topic, Partition: 3, From: 100, To: 140}, {TopicID: old, Partition: 0, From: 7, To: 8},
		}}, []string{
			"events.norm: 12 partition, đã kiểm tới 2026-12-25T10:20:03Z, đang thiếu 0, có lý do 40",
			"  có lý do: mất hẳn 40",
			"  mất hẳn, chưa ai xác nhận: 60 sự kiện ở 23 dải. Kho không có và Kafka đã xoá; xem rồi thì gõ: siemctl reconcile ack",
			"  partition 3 mất hẳn [100, 140), 40 sự kiện",
			"  partition 0 mất hẳn [7, 8), 1 sự kiện, của topic cũ mang mã 6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10",
			"  và 21 dải nữa",
			"",
			"Lượt cuối xét 900 sự kiện trong 0s.",
			"Đối soát: lần cuối 2026-12-25T10:20:03Z, thấy 1 sự cố",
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
		if err := printReconcile(&out, tt.status, tt.lost); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(strings.Join(tt.want, "\n")+"\n", out.String()); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", tt.name, diff)
		}
	}
}

// TestReconcile_PrintAck: người gõ ack thấy đúng những dải vừa đóng, và biết rằng dữ liệu không quay lại.
func TestReconcile_PrintAck(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		lost reconcile.Losses
		want []string
	}{
		{"không có gì", reconcile.Losses{}, []string{"Không có phần mất hẳn nào chưa xác nhận."}},
		{"một dải", reconcile.Losses{Events: 40, Ranges: 1, First: []reconcile.Loss{{Partition: 3, From: 100, To: 140}}}, []string{
			"Đã xác nhận 40 sự kiện mất hẳn ở 1 dải:",
			"  partition 3 mất hẳn [100, 140), 40 sự kiện",
			"Dữ liệu không quay lại; sự cố đóng ở lượt đối soát kế, trong khoảng 5 phút.",
		}},
	} {
		var out bytes.Buffer
		if err := printAck(&out, tt.lost); err != nil {
			t.Fatal(err)
		}
		if diff := cmp.Diff(strings.Join(tt.want, "\n")+"\n", out.String()); diff != "" {
			t.Errorf("%s (-muốn +được):\n%s", tt.name, diff)
		}
	}
}
