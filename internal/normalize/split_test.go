package normalize_test

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"google.golang.org/protobuf/proto"

	"github.com/duongbui234/siem-go/content"
	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
	"github.com/duongbui234/siem-go/internal/ids"
	"github.com/duongbui234/siem-go/internal/normalize"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Normalizer.Process với một parser người dùng có split_array (ADR-0057).

// cloudParser là tệp parser "cloud": tách mảng Records, bỏ sự kiện Ping, lấy một nửa sự kiện Rare.
var cloudParser = parsers.File{Name: "cloud", Source: `id: cloud
version: 1.0.0
author: test
license: MIT
read: [json]
split_array: Records
cases:
  - name: bo
    when: {field: eventName, eq: Ping}
    drop: true
  - name: hiem
    when: {field: eventName, eq: Rare}
    class: 6003
    activity: 99
    sample: {one_in: 2}
    set:
      severity_id: {const: 1}
  - name: goi
    when: {field: eventName, exists: true}
    class: 6003
    activity: 99
    set:
      severity_id: {const: 1}
      src_endpoint.ip: {from: ip, as: ip}
`}

// splitNormalizer dựng Normalizer có nguồn "aws01" đọc bằng cloudParser và sổ metric reg.
func splitNormalizer(t *testing.T, reg *prometheus.Registry) *normalize.Normalizer {
	t.Helper()
	sources := newFakeTable(t)
	sources.sources["aws01"] = normalize.Source{Parser: "cloud", Location: time.UTC}
	m, err := normalize.NewMetrics(reg)
	if err != nil {
		t.Fatal(err)
	}
	return normalize.NewNormalizer(normalize.NewSources(sources), testkit.InstallGate(),
		normalize.WithUserParsers(newFakeParsers(cloudParser)), normalize.WithMetrics(m))
}

// splitRecord đóng line thành bản ghi của nguồn aws01 và trả cả mã của dòng.
func splitRecord(t *testing.T, line string) (normalize.Record, ids.EventID) {
	t.Helper()
	env := envelope(t, "aws01", 0, []byte(line))
	env.Channel = ingestv1.Channel_CHANNEL_HTTP
	return record(t, env), ids.EventID(env.GetEventId())
}

// counterSum cộng mọi chuỗi của bộ đếm name trong reg.
func counterSum(t *testing.T, reg *prometheus.Registry, name string) float64 {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	total := 0.0
	for _, family := range families {
		if family.GetName() == name {
			for _, m := range family.GetMetric() {
				total += m.GetCounter().GetValue()
			}
		}
	}
	return total
}

// TestProcess_SplitArray_INV11: mỗi phần tử là một sự kiện mang mã theo chỉ số trong mảng (kể cả phần tử đứng trước bị
// bỏ), raw_data là đúng byte của phần tử, bí mật đã che, và đọc lại cùng bản ghi ra đúng các sự kiện cũ.
func TestProcess_SplitArray_INV11(t *testing.T) {
	t.Parallel()
	const line = `{"account":"111","Records":[ {"eventName":"A","ip":"10.0.0.1"} , {"eventName":"Ping"},` +
		`{"eventName":"B","password":"abc123xyz"},{"eventName":"C","ip":"khong-phai-ip"}]}`
	reg := prometheus.NewRegistry()
	n := splitNormalizer(t, reg)
	r, parent := splitRecord(t, line)
	res := process(t, n, r)

	if res.Event != nil || res.DeadLetter != nil || len(res.Children) != 3 {
		t.Fatalf("Result = %+v, muốn ba sự kiện con", res)
	}
	for i, want := range []struct {
		index uint64
		raw   string
		kind  string
	}{
		{0, `{"eventName":"A","ip":"10.0.0.1"}`, ""},
		{2, `{"eventName":"B","password":"***"}`, ""},
		{3, `{"eventName":"C","ip":"khong-phai-ip"}`, normalize.ParseErrorSyntax},
	} {
		ev := res.Children[i]
		id := ids.SplitEventID(parent, want.index)
		if hex.EncodeToString(ev.GetEventId()) != id.String() {
			t.Errorf("con %d: event_id = %x, muốn %s", i, ev.GetEventId(), id)
		}
		if string(ev.GetRawData()) != want.raw || ev.GetParseError() != want.kind {
			t.Errorf("con %d: raw %s, parse_error %q", i, ev.GetRawData(), ev.GetParseError())
		}
		var ocsf struct {
			Metadata struct {
				UID string `json:"uid"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(ev.GetOcsfJson(), &ocsf); err != nil || ocsf.Metadata.UID != id.String() {
			t.Errorf("con %d: metadata.uid = %q, %v", i, ocsf.Metadata.UID, err)
		}
		if !strings.Contains(ev.GetUnmappedJson(), `"account":"111"`) {
			t.Errorf("con %d: mất trường ngoài mảng: %s", i, ev.GetUnmappedJson())
		}
		if b, err := proto.Marshal(ev); err != nil || strings.Contains(string(b), "abc123xyz") {
			t.Errorf("con %d: còn bí mật, hay không mã hoá được: %v", i, err)
		}
	}

	again := process(t, n, r)
	if len(again.Children) != len(res.Children) {
		t.Fatalf("đọc lại ra %d sự kiện", len(again.Children))
	}
	for i := range again.Children {
		if !proto.Equal(again.Children[i], res.Children[i]) {
			t.Errorf("đọc lại: con %d khác", i)
		}
	}
	for name, want := range map[string]float64{
		"siem_normalize_split_events_total": 6, // hai lần đọc, mỗi lần ba sự kiện
		"siem_normalize_records_total":      2, // mỗi lần đọc một bản ghi
		"siem_normalize_parse_errors_total": 2,
	} {
		if got := counterSum(t, reg, name); got != want {
			t.Errorf("%s = %v, muốn %v", name, got, want)
		}
	}
}

// TestProcess_SplitArray_Sample: bước sample chọn theo mã của sự kiện con, nên đọc lại giữ đúng những phần tử cũ.
func TestProcess_SplitArray_Sample(t *testing.T) {
	t.Parallel()
	n := splitNormalizer(t, prometheus.NewRegistry())
	r, parent := splitRecord(t, `{"Records":[`+strings.TrimSuffix(strings.Repeat(`{"eventName":"Rare"},`, 64), ",")+`]}`)
	want := map[string]bool{}
	for i := range uint64(64) {
		if id := ids.SplitEventID(parent, i); binary.BigEndian.Uint32(id[:])%2 == 0 {
			want[id.String()] = true
		}
	}
	res := process(t, n, r)
	if len(res.Children) != len(want) || len(want) == 0 || len(want) == 64 {
		t.Fatalf("giữ %d trong 64 phần tử, muốn %d", len(res.Children), len(want))
	}
	for _, ev := range res.Children {
		if !want[hex.EncodeToString(ev.GetEventId())] {
			t.Errorf("giữ nhầm %x", ev.GetEventId())
		}
	}
}

// TestProcess_SplitArray_AllSkippedAndLimit: mọi phần tử bị bỏ thì bản ghi là Skipped; mảng quá trần thì một Base Event
// mang cả dòng và mã của dòng; đúng trần thì tách hết.
func TestProcess_SplitArray_AllSkippedAndLimit(t *testing.T) {
	t.Parallel()
	n := splitNormalizer(t, prometheus.NewRegistry())
	records := func(count int, name string) string {
		return `{"Records":[` + strings.TrimSuffix(strings.Repeat(fmt.Sprintf(`{"eventName":%q},`, name), count), ",") + `]}`
	}
	r, _ := splitRecord(t, records(3, "Ping"))
	if res := process(t, n, r); res.Skipped != normalize.SkipDropped || res.Source != "aws01" || res.Events() != nil {
		t.Errorf("mọi phần tử bị bỏ: %+v", res)
	}
	over := records(1001, "A")
	r, parent := splitRecord(t, over)
	res := process(t, n, r)
	ev := res.Event
	if ev == nil || res.Children != nil || ev.GetParseError() != normalize.ParseErrorSplitLimit ||
		string(ev.GetRawData()) != over || hex.EncodeToString(ev.GetEventId()) != parent.String() || ev.GetClassUid() != 0 {
		t.Errorf("1001 phần tử: parse_error %q, class %d", ev.GetParseError(), ev.GetClassUid())
	}
	r, _ = splitRecord(t, records(1000, "A"))
	if res := process(t, n, r); len(res.Children) != 1000 {
		t.Errorf("1000 phần tử: %d sự kiện", len(res.Children))
	}
}

// TestProcess_CloudTrail50 là phép "kiểm nhanh" của ticket 57 với parser đi kèm: một dòng {"Records":[50 bản ghi]} phải
// ra đúng 50 sự kiện, sự kiện nào cũng có lớp OCSF và không có lỗi đọc. Bản ghi lấy từ mẫu của parser, lặp lại cho đủ, để
// mọi ca (đăng nhập, lời gọi hỏng, IP hay tên dịch vụ) cùng đi qua một lô.
func TestProcess_CloudTrail50(t *testing.T) {
	t.Parallel()
	data, err := content.Parsers.ReadFile("parsers/samples/cloudtrail.ndjson")
	if err != nil {
		t.Fatal(err)
	}
	var records []string
	for raw := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
		var sample struct {
			Line string `json:"line"`
		}
		if err := json.Unmarshal([]byte(raw), &sample); err != nil {
			t.Fatal(err)
		}
		// Dòng gói sẵn trong Records thì bỏ qua: ở đây cần từng bản ghi trần để gói lại.
		if body := sample.Line[strings.IndexByte(sample.Line, '{'):]; !strings.Contains(body, `"Records"`) {
			records = append(records, body)
		}
	}
	batch := make([]string, 50)
	for i := range batch {
		batch[i] = records[i%len(records)]
	}

	sources := newFakeTable(t)
	sources.sources["aws01"] = normalize.Source{Parser: "cloudtrail", Location: time.UTC}
	n := normalize.NewNormalizer(normalize.NewSources(sources), testkit.InstallGate())
	r, _ := splitRecord(t, `{"Records":[`+strings.Join(batch, ",")+`]}`)
	res := process(t, n, r)
	if res.Event != nil || len(res.Children) != 50 {
		t.Fatalf("ra %d sự kiện, muốn 50: %+v", len(res.Children), res.Event.GetParseError())
	}
	for i, ev := range res.Children {
		if ev.GetClassUid() == 0 || ev.GetParseError() != "" {
			t.Errorf("sự kiện %d: class %d, parse_error %q", i, ev.GetClassUid(), ev.GetParseError())
		}
	}
}
