package normalize_test

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"

	ingestv1 "github.com/duongbui234/siem-go/gen/siem/ingest/v1"
)

// secret là chữ không được còn ở đâu trong đầu ra của một nguồn đang che.
const secret = "kho-BAU-42" //nolint:gosec // G101: bí mật giả của bài thử che, không mở được gì.

// TestMask_AllSurfaces_T39: bí mật không còn ở bất cứ phần nào của sự kiện đi tới events.norm (raw_data, ocsf_json,
// unmapped_json, cột), dù dòng được parser đọc, thành Base Event, đến từ nguồn lạ, bọc trong vỏ JSON của bộ chuyển log
// hay nằm trong thuộc tính của HEC và OTLP. event_id và cách parser đọc dòng không đổi. Nguồn tắt che thì giữ nguyên.
func TestMask_AllSurfaces_T39(t *testing.T) {
	t.Parallel()
	sshdLine := "<86>1 2026-11-25T09:15:02Z web-01 sshd 2211 - - Failed password for an from 45.9.1.2 port 51234 ssh2: token=" + secret
	cases := []struct {
		name, source string
		seq          uint64
		payload      string
		channel      ingestv1.Channel
		attributes   map[string]string
		class        uint32
		kept         bool // nguồn tắt che
	}{
		{name: "parser đọc được", source: "web01", seq: 1, payload: sshdLine, class: 3002},
		{name: "Base Event", source: "web01", seq: 2, payload: "app: db password=" + secret, class: 0},
		{name: "nguồn lạ", source: "chua-khai", seq: 3, payload: "app: db password=" + secret, class: 0},
		{
			name: "vỏ JSON của bộ chuyển log", source: "web01", seq: 4, channel: ingestv1.Channel_CHANNEL_HTTP,
			payload: `{"message":"login password=` + secret + ` failed","client_secret":"` + secret + `","host":"web-01"}`,
		},
		{
			name: "thuộc tính HEC", source: "web01", seq: 5, channel: ingestv1.Channel_CHANNEL_SPLUNK_HEC, payload: "xin chao",
			attributes: map[string]string{"db_password": secret, "cmd": "tool --token " + secret},
		},
		{name: "nguồn tắt che", source: "khong-che", seq: 6, payload: sshdLine, class: 3002, kept: true},
	}
	n := newNormalizer(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := envelope(t, tc.source, tc.seq, []byte(tc.payload))
			if tc.channel != ingestv1.Channel_CHANNEL_UNSPECIFIED {
				env.Channel = tc.channel
			}
			env.Attributes = tc.attributes
			res := process(t, n, record(t, env))
			if res.Event == nil {
				t.Fatalf("Process = DLQ %v", res.DeadLetter)
			}
			out, err := proto.Marshal(res.Event)
			if err != nil {
				t.Fatal(err)
			}
			if got := bytes.Contains(out, []byte(secret)); got != tc.kept {
				t.Errorf("bí mật còn trong sự kiện = %v, muốn %v\nraw: %s\nocsf: %s\nunmapped: %s", got, tc.kept,
					res.Event.GetRawData(), res.Event.GetOcsfJson(), res.Event.GetUnmappedJson())
			}
			if got := bytes.Contains(res.Event.GetOcsfJson(), []byte(`"masked":true`)); got == tc.kept {
				t.Errorf("cờ siem.masked = %v ở %s", got, res.Event.GetOcsfJson())
			}
			if !bytes.Equal(res.Event.GetEventId(), env.GetEventId()) {
				t.Error("event_id đổi")
			}
			if res.Event.GetClassUid() != tc.class {
				t.Errorf("class_uid = %d, muốn %d: che làm parser đọc khác đi", res.Event.GetClassUid(), tc.class)
			}
		})
	}
}
