package normalize_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/testing/protocmp"

	eventv1 "github.com/duongbui234/siem-go/gen/siem/event/v1"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
	"github.com/duongbui234/siem-go/internal/retention"
)

// finding là một lần khớp mẫu của luật dò mật khẩu.
func finding() normalize.Finding {
	start := time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)
	return normalize.Finding{
		InstallID: testkit.InstallID, SourceID: "findings", UID: ids.SignalID{0xab, 0xcd}, RuleID: "do-mat-khau", RuleVersion: 2,
		Title: "Dò mật khẩu SSH", SeverityID: 4, Revision: 1, Count: 12,
		WindowStart: start, WindowEnd: start.Add(5 * time.Minute),
		Entity: []ids.EntityField{{Name: "src_endpoint.ip", Value: "203.0.113.9"}, {Name: "user.name", Value: "root"}},
		Origin: []string{"bastion"}, ReceivedAt: start.Add(6 * time.Minute),
		Policy: retention.Policy{StorageClass: 0, RetentionDays: 90},
	}
}

// Một lần khớp thành một sự kiện Detection Finding tìm được như log: lớp 2004, mã sự kiện là mã tín hiệu, nguồn
// "findings", thực thể nằm đúng cột (LLD 09 mục 3.4).
func TestBuildFinding(t *testing.T) {
	t.Parallel()
	got := normalize.BuildFinding(finding())

	want := &eventv1.NormalizedEvent{
		SchemaVersion: 1, InstallId: testkit.InstallID[:], EventId: append([]byte{0xab, 0xcd}, make([]byte, 14)...),
		SourceId: "findings", SourceAuth: ingestv1.SourceAuth_SOURCE_AUTH_INTERNAL, OriginSourceIds: []string{"bastion"},
		ClassUid: 2004, CategoryUid: 2, ActivityId: 1, TypeUid: 200401, SeverityId: 4, StatusId: 1, OcsfVersion: "1.10.0",
		StorageClass: 0,
	}
	ignore := protocmp.IgnoreFields(want, "time", "received_at", "expires_at", "columns", "ocsf_json", "raw_data", "unmapped_json")
	if diff := cmp.Diff(want, got, protocmp.Transform(), ignore); diff != "" {
		t.Errorf("sự kiện (-muốn +được):\n%s", diff)
	}
	if at := got.GetTime().AsTime(); !at.Equal(time.Date(2026, 12, 28, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("time = %s, muốn đầu cửa sổ", at)
	}
	if at := got.GetExpiresAt().AsTime(); !at.Equal(time.Date(2027, 3, 29, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("expires_at = %s, muốn 90 ngày của lớp 0 sau ngày nhận", at)
	}
	cols := got.GetColumns()
	if cols.GetUserName() != "root" || string(cols.GetSrcIp()[10:]) != "\xff\xff\xcb\x00\x71\x09" {
		t.Errorf("cột thực thể = %v", cols)
	}
	var unmapped map[string]string
	if err := json.Unmarshal([]byte(got.GetUnmappedJson()), &unmapped); err != nil {
		t.Fatalf("unmapped_json: %v", err)
	}
	if diff := cmp.Diff(map[string]string{
		"rule_id": "do-mat-khau", "rule_version": "2", "signal_count": "12",
		"window_start": "2026-12-28T09:00:00Z", "window_end": "2026-12-28T09:05:00Z",
	}, unmapped); diff != "" {
		t.Errorf("unmapped (-muốn +được):\n%s", diff)
	}
	var ocsf struct {
		ClassUID    uint32 `json:"class_uid"`
		Count       int64  `json:"count"`
		FindingInfo struct {
			UID   string `json:"uid"`
			Title string `json:"title"`
		} `json:"finding_info"`
		SrcEndpoint struct {
			IP string `json:"ip"`
		} `json:"src_endpoint"`
	}
	if err := json.Unmarshal(got.GetOcsfJson(), &ocsf); err != nil {
		t.Fatalf("ocsf_json: %v", err)
	}
	if ocsf.ClassUID != 2004 || ocsf.Count != 12 || ocsf.FindingInfo.Title != "Dò mật khẩu SSH" ||
		ocsf.FindingInfo.UID != "abcd"+strings.Repeat("0", 28) || ocsf.SrcEndpoint.IP != "203.0.113.9" {
		t.Errorf("ocsf_json = %s", got.GetOcsfJson())
	}
	// Tìm chữ tự do phải ra được tín hiệu theo tên luật và giá trị thực thể.
	for _, part := range []string{"Dò mật khẩu SSH", "src_endpoint.ip=203.0.113.9", "user.name=root"} {
		if !strings.Contains(string(got.GetRawData()), part) {
			t.Errorf("raw_data %q thiếu %q", got.GetRawData(), part)
		}
	}
}

// TestBuildFinding_FeedHits: dòng danh sách tải đã khớp nằm trong unmapped.feed_hits của sự kiện phát hiện, nguyên chữ;
// không có dòng nào thì không có khoá đó.
func TestBuildFinding_FeedHits(t *testing.T) {
	t.Parallel()
	in := finding()
	in.FeedHits = "ip_xau 45.9.1.0/24 nguon=spamhaus_drop ngay_them=2026-12-30"
	var unmapped map[string]string
	if err := json.Unmarshal([]byte(normalize.BuildFinding(in).GetUnmappedJson()), &unmapped); err != nil {
		t.Fatal(err)
	}
	if unmapped["feed_hits"] != in.FeedHits {
		t.Errorf("unmapped = %v", unmapped)
	}
	if strings.Contains(normalize.BuildFinding(finding()).GetUnmappedJson(), "feed_hits") {
		t.Errorf("không khớp danh sách nào mà có feed_hits")
	}
}

// Ghi lại một tín hiệu: cùng mã, activity "cập nhật", giờ muộn hơn đúng 1 ms mỗi phiên bản để người đọc giữ bản mới.
func TestBuildFinding_Rewrite(t *testing.T) {
	t.Parallel()
	f := finding()
	f.Revision = 3
	got := normalize.BuildFinding(f)
	if got.GetActivityId() != 2 || got.GetTypeUid() != 200402 {
		t.Errorf("activity = %d, type = %d, muốn 2 và 200402", got.GetActivityId(), got.GetTypeUid())
	}
	if d := got.GetTime().AsTime().Sub(f.WindowStart); d != 2*time.Millisecond {
		t.Errorf("time lệch đầu cửa sổ %s, muốn 2ms", d)
	}
}

// Tín hiệu của luật khớp từng sự kiện mang giờ của chính sự kiện đã khớp, không phải đầu cửa sổ; lần ghi lại vẫn cộng 1 ms
// mỗi phiên bản.
func TestBuildFinding_EventTime(t *testing.T) {
	t.Parallel()
	f := finding()
	f.At, f.Revision = f.WindowStart.Add(83*time.Second), 2
	if d := normalize.BuildFinding(f).GetTime().AsTime().Sub(f.At); d != time.Millisecond {
		t.Errorf("time lệch giờ sự kiện %s, muốn 1ms", d)
	}
}

// Tín hiệu bị ngoại lệ chặn vẫn thành sự kiện, mang status_id 3 và mã ngoại lệ, để tìm được "đã chặn những gì" bằng
// đúng ngôn ngữ truy vấn (LLD 09 mục 3.4). Tín hiệu không bị chặn không có khoá đó.
func TestBuildFinding_Suppressed(t *testing.T) {
	t.Parallel()
	f := finding()
	f.Exception = uuid.MustParse("01990000-0000-7000-8000-000000000001")
	got := normalize.BuildFinding(f)
	if got.GetStatusId() != 3 {
		t.Errorf("status_id = %d, muốn 3 (Suppressed)", got.GetStatusId())
	}
	var unmapped map[string]string
	if err := json.Unmarshal([]byte(got.GetUnmappedJson()), &unmapped); err != nil {
		t.Fatalf("unmapped_json: %v", err)
	}
	if unmapped["exception_id"] != "01990000-0000-7000-8000-000000000001" {
		t.Errorf("unmapped = %v", unmapped)
	}
	var ocsf struct {
		StatusID int `json:"status_id"`
	}
	if err := json.Unmarshal(got.GetOcsfJson(), &ocsf); err != nil || ocsf.StatusID != 3 {
		t.Errorf("ocsf_json = %s, %v", got.GetOcsfJson(), err)
	}
}

// Giá trị thực thể đến từ nội dung log: thiếu, không đổi được về kiểu cột, không phải UTF-8 hay dài bất thường đều
// không được làm hỏng sự kiện (cột đó bỏ trống, chữ được làm sạch và cắt).
func TestBuildFinding_HostileEntity(t *testing.T) {
	t.Parallel()
	f := finding()
	f.Entity = []ids.EntityField{
		{Name: "src_endpoint.ip", Value: "not-an-ip"},
		{Name: "dst_endpoint.port", Value: "99999999"},
		{Name: "user.name", Value: "a\xff" + strings.Repeat("x", 100_000)},
	}
	got := normalize.BuildFinding(f)
	cols := got.GetColumns()
	if len(cols.GetSrcIp()) != 0 || cols.GetDstPort() != 0 {
		t.Errorf("cột không đổi được phải bỏ trống: %v", cols)
	}
	if n := len(got.GetRawData()); n > 8<<10 {
		t.Errorf("raw_data dài %d byte, muốn bị cắt", n)
	}
	if !strings.Contains(string(got.GetRawData()), "src_endpoint.ip=not-an-ip") {
		t.Errorf("giá trị không vào cột vẫn phải tìm được trong raw_data: %q", got.GetRawData()[:80])
	}
}

// FuzzBuildFinding_AlwaysEncodes_T40: giá trị thực thể lấy từ nội dung log, tức byte do người lạ chọn. Dù là byte gì thì
// sự kiện vẫn phải mã hoá được thành bản ghi Kafka, ocsf_json và unmapped_json vẫn là JSON, raw_data không phình theo
// giá trị, và dựng lại ra đúng bản cũ. Không mã hoá được thì jobs không ghi được tín hiệu, mà tín hiệu phải bền trước
// khi mốc dời: một dòng log làm một luật đứng hẳn.
func FuzzBuildFinding_AlwaysEncodes_T40(f *testing.F) {
	names := []string{
		"src_endpoint.ip", "dst_endpoint.ip", "src_endpoint.port", "dst_endpoint.port", "user.name",
		"actor.user.name", "device.hostname", "process.name", "event_id",
	}
	for i, value := range []string{"203.0.113.9", "fe80::1%eth0", "65536", "-1", "root\xff\x00", "\u202e\"}", strings.Repeat("é", 2000)} {
		f.Add(uint8(i), value, uint8(i))
	}
	f.Fuzz(func(t *testing.T, first uint8, value string, second uint8) {
		in := finding()
		in.Entity = []ids.EntityField{
			{Name: names[int(first)%len(names)], Value: value}, {Name: names[int(second)%len(names)], Value: value},
		}
		got := normalize.BuildFinding(in)
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(got)
		if err != nil {
			t.Fatalf("Marshal(%q) = %v", value, err)
		}
		if !json.Valid(got.GetOcsfJson()) || !json.Valid([]byte(got.GetUnmappedJson())) {
			t.Fatalf("JSON hỏng với %q", value)
		}
		// Mỗi giá trị được chép tối đa 1 KiB; phần còn lại là tên luật, tên trường và số đếm.
		if n := len(got.GetRawData()); n > 3<<10 {
			t.Fatalf("raw_data dài %d byte", n)
		}
		again, err := proto.MarshalOptions{Deterministic: true}.Marshal(normalize.BuildFinding(in))
		if err != nil || !bytes.Equal(wire, again) {
			t.Fatalf("dựng lại %q ra bản khác (%v)", value, err)
		}
	})
}
