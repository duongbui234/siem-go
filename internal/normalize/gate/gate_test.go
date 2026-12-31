package gate

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/normalize/decl"
	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// good là một parser nhỏ đạt cả sáu cổng với goodSamples: hai địa chỉ, một người dùng, một bảng map hai khoá và giờ lấy
// từ dòng. Các ca hỏng bên dưới đều là nó sửa một chỗ.
const good = `id: demo
version: 1.0.0
author: test
license: MIT
read: [syslog]
cases:
  - name: login
    when: {field: msg, regex: '^login (?P<kq>ok|bad) user=(?P<user>\S+) src=(?P<src>\S+) dst=(?P<dst>\S+)$'}
    class: 3002
    activity: 1
    set:
      severity_id: {from: kq, map: {ok: 1, bad: 2}}
      user.name: {from: user}
      src_endpoint.ip: {from: src, as: ip}
      dst_endpoint.ip: {from: dst, as: ip}
      dst_endpoint.hostname: {from: host}
core: [user.name]
`

// goodSamples là hai dòng cho hai khoá của bảng map của good.
const goodSamples = `{"line":"<86>Dec  3 10:00:00 web-01 app[1]: login ok user=an src=10.0.0.1 dst=10.0.0.2","event":{"class_uid":3002,"activity_id":1,"user.name":"an","src_endpoint.ip":"10.0.0.1","dst_endpoint.ip":"10.0.0.2","time":"2026-12-03T10:00:00Z"}}
{"line":"<86>Dec  3 11:00:00 web-01 app[1]: login bad user=binh src=10.0.0.3 dst=10.0.0.4","event":{"class_uid":3002,"activity_id":1,"severity_id":2,"user.name":"binh"}}
`

// dropping là good thêm một ca bỏ dòng kiểm tra sức khoẻ, và droppedSample là mẫu của ca đó.
var dropping = strings.Replace(good, "cases:\n", `cases:
  - name: health
    when: {field: msg, prefix: "healthcheck"}
    drop: true
`, 1)

const droppedSample = `{"line":"<86>Dec  3 12:00:00 web-01 app[1]: healthcheck ok","dropped":true}
`

// readable là good thêm một ca "đọc được, chưa có lớp" (ADR-0050), và readSample là mẫu của ca đó. Dòng mẫu mang một địa
// chỉ và một tên người mà ca không được set trường nào: cổng 5 không được tính chúng là giá trị bỏ sót.
var readable = strings.Replace(good, "core:", `  - name: closed
    when: {field: msg, prefix: "closed "}
    class: 0
core:`, 1)

const readSample = `{"line":"<86>Dec  3 12:00:00 web-01 app[1]: closed user=an src=10.0.0.1 dst=10.0.0.2","event":{"class_uid":0,"device.hostname":"web-01","unmapped.app_name":"app"}}
`

// windowsDemo là một parser đọc cấu trúc với ca lớp 0 nhận hết, thứ ADR-0050 cho phép: mọi sự kiện XML đúng cú pháp mà ca
// đăng nhập không nhận đều là "đọc được". windowsSamples có hai lần đăng nhập và một sự kiện của ca nhận hết.
const windowsDemo = `id: demo-win
version: 1.0.0
author: test
license: MIT
read: [windows_event]
cases:
  - name: login
    when: {field: event_key, eq: Security/P/4624}
    class: 3002
    activity: 1
    set:
      severity_id: {const: 1}
      user.name: {from: TargetUserName}
  - name: other
    when: {field: event_key, exists: true}
    class: 0
`

const windowsSamples = `{"line":"<Event><System><Provider Name='P'/><EventID>4624</EventID><TimeCreated SystemTime='2026-12-03T10:00:00Z'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>an</Data></EventData></Event>","event":{"class_uid":3002,"activity_id":1,"user.name":"an"}}
{"line":"<Event><System><Provider Name='P'/><EventID>4624</EventID><TimeCreated SystemTime='2026-12-03T11:00:00Z'/><Channel>Security</Channel></System><EventData><Data Name='TargetUserName'>binh</Data></EventData></Event>","event":{"class_uid":3002,"activity_id":1,"user.name":"binh"}}
{"line":"<Event><System><Provider Name='P'/><EventID>4672</EventID><Channel>Security</Channel></System></Event>","event":{"class_uid":0,"unmapped.EventID":"4672"}}
`

// masking là good thêm bước mask che tên người, và maskedSamples là goodSamples với tên đã che.
var masking = strings.Replace(good, "cases:\n", "mask: ['user=(\\S+) ']\ncases:\n", 1)

var maskedSamples = strings.NewReplacer(`"user.name":"an"`, `"user.name":"***"`, `"user.name":"binh"`, `"user.name":"***"`).Replace(goodSamples)

// timed là good thêm một ca lớp 0 đặt time (ADR-0065): giờ viết trong dòng "closed <giờ> …" thay giờ header, và
// timedSample là mẫu của nó, với giờ dòng khác cả giờ header lẫn giờ nhận giả.
var timed = strings.Replace(good, "core:", `  - name: closed
    when: {field: msg, regex: '^closed (?P<at>\S+) '}
    class: 0
    set:
      time: {from: at, as: time}
core:`, 1)

const timedSample = `{"line":"<86>Dec  3 12:00:00 web-01 app[1]: closed 2026-12-03T09:00:00Z user=an","event":{"class_uid":0,"time":"2026-12-03T09:00:00Z","device.hostname":"web-01"}}
`

// timedSplit là splitting thêm một ca lớp 0 đặt time: phần tử "seen" đứng sau phần tử bị drop, để cổng phải ghép đúng
// sự kiện với ca đã nhận nó.
var timedSplit = strings.Replace(splitting, "core:", `  - name: seen
    when: {field: kq, eq: seen}
    class: 0
    set:
      time: {from: at, as: time}
core:`, 1)

const timedSplitSamples = splitSamples + `{"line":"{\"records\":[{\"kq\":\"ping\"},{\"kq\":\"seen\",\"at\":\"2026-12-03T09:00:00Z\"},{\"kq\":\"ok\",\"at\":\"2026-12-03T09:05:00Z\",\"user\":\"an\",\"src\":\"10.0.0.1\"}]}","events":[{"class_uid":0,"time":"2026-12-03T09:00:00Z"},{"class_uid":3002,"activity_id":1,"user.name":"an"}]}
`

// splitting là một parser tách mảng records: mỗi phần tử là một lần đăng nhập, phần tử ping bị drop. splitSamples là
// hai dòng, dòng đầu ra hai sự kiện (và một phần tử bị drop), dòng sau ra một.
const splitting = `id: demo-split
version: 1.0.0
author: test
license: MIT
read: [json]
split_array: records
cases:
  - name: ping
    when: {field: kq, eq: ping}
    drop: true
  - name: login
    when: {field: kq, in: [ok, bad]}
    class: 3002
    activity: 1
    set:
      time: {from: at, as: time}
      severity_id: {from: kq, map: {ok: 1, bad: 2}}
      user.name: {from: user}
      src_endpoint.ip: {from: src, as: ip}
core: [user.name]
`

const splitSamples = `{"line":"{\"records\":[{\"kq\":\"ok\",\"at\":\"2026-12-03T10:00:00Z\",\"user\":\"an\",\"src\":\"10.0.0.1\"},{\"kq\":\"ping\"},{\"kq\":\"bad\",\"at\":\"2026-12-03T10:05:00Z\",\"user\":\"binh\",\"src\":\"10.0.0.2\"}]}","events":[{"class_uid":3002,"activity_id":1,"severity_id":1,"user.name":"an","src_endpoint.ip":"10.0.0.1"},{"class_uid":3002,"activity_id":1,"severity_id":2,"user.name":"binh","src_endpoint.ip":"10.0.0.2"}]}
{"line":"{\"records\":[{\"kq\":\"ok\",\"at\":\"2026-12-03T11:00:00Z\",\"user\":\"chi\",\"src\":\"10.0.0.3\"}]}","event":{"class_uid":3002,"activity_id":1,"user.name":"chi"}}
`

// wholeArray là splitting trước khi có split_array: cả dòng một sự kiện, trường lấy từ chính đối tượng gốc. Dùng để thử
// cổng 6 khi một parser đang chạy được thêm split_array.
var wholeArray = `{"line":"{\"records\":[{\"kq\":\"ok\",\"at\":\"2026-12-03T11:00:00Z\",\"user\":\"chi\",\"src\":\"10.0.0.3\"}]}","event":{"class_uid":3002,"activity_id":1,"user.name":"%s"}}
`

// failed trả số của các cổng hỏng.
func failed(r Report) []int {
	var out []int
	for _, g := range r.Results {
		if !g.Passed() {
			out = append(out, g.Number)
		}
	}
	return out
}

// TestGates_EachCatches đưa vào một parser đúng rồi từng bản sửa hỏng một chỗ, và đòi đúng cổng bắt được nó kèm lời nói
// đúng chuyện. Đây là phần làm cho sáu cổng có nghĩa: cổng không bắt được gì thì như không có.
func TestGates_EachCatches(t *testing.T) {
	cases := []struct {
		name    string
		source  string
		samples string
		old     string // tệp mẫu của bản trước
		want    []int
		message string
	}{
		{name: "parser đúng", source: good, samples: goodSamples},
		{name: "parser đúng, mẫu cũ vẫn khớp", source: good, samples: goodSamples, old: goodSamples},
		{name: "tách mảng: parser đúng", source: splitting, samples: splitSamples},
		{name: "tách mảng: mẫu cũ vẫn khớp", source: splitting, samples: splitSamples, old: splitSamples},
		{
			name: "tách mảng: số sự kiện không khớp", source: strings.Replace(splitting, "eq: ping", "eq: khac", 1), samples: splitSamples,
			want: []int{3, 4}, message: "not read",
		},
		{
			name: "tách mảng: mẫu nêu thiếu một sự kiện", source: splitting,
			samples: strings.Replace(splitSamples, `,{"class_uid":3002,"activity_id":1,"severity_id":2,"user.name":"binh","src_endpoint.ip":"10.0.0.2"}`, "", 1),
			// Dòng sai số sự kiện không được tính là mẫu đọc được, nên chỉ còn một giờ cho cổng 4.
			want: []int{3, 4}, message: "the line gives 2 events, the sample states 1",
		},
		{
			name: "tách mảng: sự kiện thứ hai sai", source: splitting,
			samples: strings.Replace(splitSamples, `"user.name":"binh"`, `"user.name":"khac"`, 1),
			want:    []int{3}, message: `sample 1 event 2: user.name = "binh", want "khac"`,
		},
		{
			name: "tách mảng: một con mất địa chỉ so với bản trước", source: strings.Replace(splitting, "      src_endpoint.ip: {from: src, as: ip}\n", "", 1),
			samples: strings.NewReplacer(`,"src_endpoint.ip":"10.0.0.1"`, "", `,"src_endpoint.ip":"10.0.0.2"`, "").Replace(splitSamples),
			old:     splitSamples, want: []int{6}, message: "old sample 1 event 1: src_endpoint.ip is missing",
		},
		{
			name: "thêm split_array: con mang đủ trường mẫu cũ đòi", source: splitting, samples: splitSamples,
			old: fmt.Sprintf(wholeArray, "chi"),
		},
		{
			name: "thêm split_array: không con nào ra đúng", source: splitting, samples: splitSamples,
			old: fmt.Sprintf(wholeArray, "khac"), want: []int{6}, message: `old sample 1: user.name = "chi", want "khac"`,
		},
		{name: "ca lớp 0 đặt giờ: đúng", source: timed, samples: goodSamples + timedSample},
		{
			name: "ca lớp 0 đặt giờ: mẫu không nêu time", source: timed,
			samples: goodSamples + strings.Replace(timedSample, `"time":"2026-12-03T09:00:00Z",`, "", 1),
			want:    []int{3, 4}, message: "this case sets time, so the sample must state it",
		},
		{
			name: "ca lớp 0 đặt giờ: chỉ có mẫu mang giờ nhận giả", source: timed,
			samples: goodSamples + strings.NewReplacer("2026-12-03T09:00:00Z", "2026-12-31T23:59:59Z").Replace(timedSample),
			want:    []int{4}, message: `case "closed" sets time, but no sample states a time other than the receive time`,
		},
		{name: "ca lớp 0 đặt giờ ở mảng, sau phần tử bị drop", source: timedSplit, samples: timedSplitSamples},
		{
			name: "ca lớp 0 đặt giờ ở mảng: phần tử đó không nêu time", source: timedSplit,
			samples: strings.Replace(timedSplitSamples, `{"class_uid":0,"time":"2026-12-03T09:00:00Z"}`, `{"class_uid":0}`, 1),
			want:    []int{3, 4}, message: "sample 3 event 1: this case sets time",
		},
		{
			name: "tệp không biên dịch được", source: "id: demo\n", samples: goodSamples,
			want: []int{1, 2, 3, 4, 5, 6}, message: "does not compile",
		},
		{
			name: "không có mẫu", source: good, samples: "\n",
			want: []int{2, 3, 4, 5, 6}, message: "no samples",
		},
		{
			name: "khoá lạ trong mẫu", source: good, samples: `{"line":"x","event":{"class_uid":3002,"activity_id":1},"sorce":"x"}`,
			want: []int{2, 3, 4, 5, 6}, message: `unknown field "sorce"`,
		},
		{
			name: "kỳ vọng sai", source: good, samples: strings.Replace(goodSamples, `"user.name":"an"`, `"user.name":"khac"`, 1),
			want: []int{3}, message: `user.name = "an", want "khac"`,
		},
		{
			name: "trường kỳ vọng thiếu", source: good,
			samples: strings.Replace(goodSamples, `"user.name":"an"`, `"service.name":"x"`, 1),
			want:    []int{3}, message: "service.name is missing",
		},
		{
			name:    "parser ghi status_id mà mẫu không nói",
			source:  strings.Replace(good, "      user.name: {from: user}\n", "      user.name: {from: user}\n      status_id: {const: 1}\n", 1),
			samples: goodSamples, want: []int{3}, message: "must state what it should be",
		},
		{
			name:   "kết quả ghi cứng trong khi mẫu khai khác nhau",
			source: strings.Replace(good, "      user.name: {from: user}\n", "      user.name: {from: user}\n      status_id: {const: 1}\n", 1),
			samples: strings.NewReplacer(`"user.name":"an"`, `"user.name":"an","status_id":1`,
				`"user.name":"binh"`, `"user.name":"binh","status_id":2`).Replace(goodSamples),
			want: []int{3}, message: "status_id",
		},
		{
			name: "thiếu severity_id", source: strings.Replace(good, "      severity_id: {from: kq, map: {ok: 1, bad: 2}}\n", "", 1),
			samples: strings.Replace(goodSamples, `"severity_id":2,`, "", 1), want: []int{3}, message: "severity_id is not set",
		},
		{
			name: "địa chỉ nguồn là hằng", source: strings.Replace(good, "src_endpoint.ip: {from: src, as: ip}", "src_endpoint.ip: {const: 10.0.0.1}", 1),
			samples: strings.Replace(goodSamples, "src=10.0.0.3", "src=10.0.0.1", 1),
			want:    []int{4}, message: "src_endpoint.ip",
		},
		{
			name: "mọi mẫu cùng một giờ", source: good,
			samples: strings.Replace(goodSamples, "11:00:00", "10:00:00", 1), want: []int{4}, message: "two different times",
		},
		{
			name: "khoá map không có mẫu", source: strings.Replace(good, "bad: 2}", "bad: 2, maybe: 3}", 1), samples: goodSamples,
			want: []int{4}, message: `map value "maybe" of severity_id`,
		},
		{name: "ca không có mẫu", source: strings.Replace(good, "core:", `  - name: never
    when: {field: msg, regex: '^never$'}
    class: 3002
    activity: 2
    set:
      severity_id: {const: 1}
      user.name: {const: x}
core:`, 1), samples: goodSamples, want: []int{4}, message: `no sample reaches case "never"`},
		{
			name: "nhận cả rác", source: strings.Replace(good, "core:", `  - name: catch-all
    when: {field: msg, regex: '.'}
    class: 3002
    activity: 1
    set:
      severity_id: {const: 1}
      user.name: {const: x}
core:`, 1), samples: goodSamples + `{"line":"<86>Dec  3 12:00:00 web-01 app[1]: other","event":{"class_uid":3002,"activity_id":1,"user.name":"x"}}`,
			want: []int{4}, message: "junk line",
		},
		{
			name: "bỏ qua phần lớn giá trị", source: strings.NewReplacer(
				"      src_endpoint.ip: {from: src, as: ip}\n", "", "      dst_endpoint.ip: {from: dst, as: ip}\n", "").Replace(good),
			samples: strings.NewReplacer(`"src_endpoint.ip":"10.0.0.1",`, "", `"dst_endpoint.ip":"10.0.0.2",`, "").Replace(goodSamples),
			want:    []int{5}, message: "are mapped",
		},
		{
			name: "đổi nghĩa trường của bản trước", source: strings.Replace(good, "user.name: {from: user}", "user.name: {from: kq}", 1),
			samples: strings.NewReplacer(`"user.name":"an"`, `"user.name":"ok"`, `"user.name":"binh"`, `"user.name":"bad"`).Replace(goodSamples),
			old:     goodSamples, want: []int{5, 6}, message: `old sample 1: user.name = "ok", want "an"`,
		},
		{name: "mask: mẫu nêu giá trị đã che", source: masking, samples: maskedSamples},
		{name: "mask thêm vào parser đang chạy, mẫu cũ còn ghi rõ", source: masking, samples: maskedSamples, old: goodSamples},
		{
			name: "mask không khớp mẫu nào", source: strings.Replace(good, "cases:\n", "mask: ['the=(\\d+)']\ncases:\n", 1),
			samples: goodSamples, want: []int{4}, message: "no sample reaches mask 1",
		},
		{name: "bỏ dòng có mẫu", source: dropping, samples: goodSamples + droppedSample},
		{name: "mẫu cũ có dòng bỏ, bản mới thôi bỏ", source: good, samples: goodSamples, old: goodSamples + droppedSample},
		{name: "ca bỏ dòng không có mẫu", source: dropping, samples: goodSamples, want: []int{4}, message: `no sample reaches case "health"`},
		{
			name: "mẫu nói bỏ mà parser giữ", source: good, samples: goodSamples + droppedSample,
			want: []int{3}, message: "says this line is dropped",
		},
		{
			name: "ca bỏ quá rộng", source: strings.Replace(dropping, `prefix: "healthcheck"`, `regex: '^[^l]'`, 1),
			samples: goodSamples + droppedSample, want: []int{4}, message: "was dropped",
		},
		{
			name: "bản mới bỏ dòng bản trước đọc", source: strings.Replace(dropping, `"healthcheck"`, `"login bad"`, 1),
			samples: strings.Split(goodSamples, "\n")[0] + "\n" + `{"line":"<86>Dec  3 11:00:00 web-01 app[1]: login bad x","dropped":true}`,
			old:     goodSamples, want: []int{4, 6}, message: "not read any more",
		},
		{
			name: "dòng bỏ mà có event", source: dropping,
			samples: `{"line":"x","dropped":true,"event":{"class_uid":3002,"activity_id":1}}`,
			want:    []int{2, 3, 4, 5, 6}, message: `a dropped line has no "event"`,
		},
		// Từ đây là ca "đọc được, chưa có lớp" (ADR-0050).
		{name: "ca lớp 0 có mẫu", source: readable, samples: goodSamples + readSample},
		{name: "ca lớp 0 không có mẫu", source: readable, samples: goodSamples, want: []int{4}, message: `no sample reaches case "closed"`},
		{
			name: "mẫu chờ một lớp mà parser chỉ đọc được", source: readable,
			samples: goodSamples + strings.Replace(readSample, `"class_uid":0`, `"class_uid":3002,"activity_id":1`, 1),
			want:    []int{3}, message: "class_uid = \"0\", want \"3002\"",
		},
		{
			name: "mẫu nói chưa có lớp mà parser cho một lớp", source: good,
			samples: strings.Replace(goodSamples, `"class_uid":3002,"activity_id":1,"user.name":"an",`, `"class_uid":0,"user.name":"an",`, 1),
			want:    []int{3}, message: "class_uid",
		},
		{
			name: "ca lớp 0 nhận hết ở parser đọc chữ", source: strings.Replace(readable, `prefix: "closed "`, `exists: true`, 1),
			samples: goodSamples + readSample, want: []int{4}, message: "was read as class 0",
		},
		{name: "ca lớp 0 nhận hết ở parser đọc cấu trúc", source: windowsDemo, samples: windowsSamples},
		{
			name: "dòng từng chưa có lớp nay được map", source: strings.Replace(readable, "    class: 0\n", `    class: 3002
    activity: 2
    set:
      severity_id: {const: 1}
      user.name: {const: an}
      dst_endpoint.hostname: {from: host}
      unmapped.app_name: {from: app}
      device.hostname: {from: host}
`, 1), samples: goodSamples + strings.Replace(readSample, `"class_uid":0`, `"class_uid":3002,"activity_id":2`, 1),
			old: goodSamples + readSample,
		},
		{
			name: "dòng từng chưa có lớp nay được map mà mất trường", source: strings.Replace(readable, "    class: 0\n", `    class: 3002
    activity: 2
    set:
      severity_id: {const: 1}
      user.name: {const: an}
`, 1), samples: goodSamples + `{"line":"<86>Dec  3 12:00:00 web-01 app[1]: closed x","event":{"class_uid":3002,"activity_id":2}}`,
			old:  goodSamples + readSample,
			want: []int{6}, message: "old sample 3: device.hostname is missing",
		},
		{
			name: "bản mới thôi đọc dòng từng chưa có lớp", source: good, samples: goodSamples,
			old: goodSamples + readSample, want: []int{6}, message: "old sample 3: not read any more",
		},
		{
			name: "bản mới hạ một lớp xuống chưa có lớp", source: strings.Replace(good, "    class: 3002\n    activity: 1\n    set:\n      severity_id: {from: kq, map: {ok: 1, bad: 2}}\n      user.name: {from: user}\n      src_endpoint.ip: {from: src, as: ip}\n      dst_endpoint.ip: {from: dst, as: ip}\n      dst_endpoint.hostname: {from: host}\n", "    class: 0\n", 1),
			samples: `{"line":"<86>Dec  3 10:00:00 web-01 app[1]: login ok user=an src=10.0.0.1 dst=10.0.0.2","event":{"class_uid":0}}
{"line":"<86>Dec  3 11:00:00 web-01 app[1]: login bad user=binh src=10.0.0.3 dst=10.0.0.4","event":{"class_uid":0}}`,
			old: goodSamples, want: []int{6}, message: "old sample 1: class_uid",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(t.Context(), []byte(tc.source), []byte(tc.samples), []byte(tc.old))
			if got := failed(r); !slices.Equal(got, tc.want) {
				t.Fatalf("cổng hỏng = %v, muốn %v\n%v", got, tc.want, r.Err())
			}
			var all []string
			for _, g := range r.Results {
				all = append(all, g.Problems...)
			}
			if tc.message != "" && !strings.Contains(strings.Join(all, "\n"), tc.message) {
				t.Errorf("không lời báo nào chứa %q:\n%s", tc.message, strings.Join(all, "\n"))
			}
		})
	}
}

// TestRun_OutOfTime: hết giờ thì cổng 2 hỏng, người bấm Ctrl+C thì được báo là bị ngắt; không lần nào tệp được nhận.
// Đưa vào context đã hết hạn thay vì chờ 10 giây thật: việc của cổng chỉ ăn CPU nên đồng hồ giả không giúp được.
func TestRun_OutOfTime(t *testing.T) {
	expired, cancelExpired := context.WithDeadline(t.Context(), time.Unix(0, 0))
	defer cancelExpired()
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name, want string
		ctx        context.Context
	}{
		{name: "quá giờ", want: "took more than 10s", ctx: expired},
		{name: "bị ngắt", want: "interrupted", ctx: cancelled},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Run(tc.ctx, []byte(good), []byte(goodSamples), nil)
			if got := strings.Join(r.Results[1].Problems, "\n"); !strings.Contains(got, tc.want) {
				t.Errorf("cổng 2 = %q, muốn chứa %q", got, tc.want)
			}
			if r.Err() == nil {
				t.Error("chạy không trọn mà vẫn đạt")
			}
		})
	}
}

// TestContentParsers_F21 chạy sáu cổng trên mọi parser đi kèm. Parser không có tệp mẫu, mẫu không ghi nguồn gốc (F-22),
// hay tên tệp khác id đều làm CI đỏ.
func TestContentParsers_F21(t *testing.T) {
	entries, err := content.Parsers.ReadDir("parsers")
	if err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		base := strings.TrimSuffix(e.Name(), path.Ext(e.Name()))
		t.Run(base, func(t *testing.T) {
			source, err := content.Parsers.ReadFile("parsers/" + e.Name())
			if err != nil {
				t.Fatal(err)
			}
			samples, err := content.Parsers.ReadFile("parsers/samples/" + base + ".ndjson")
			if errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("parser %s không có parsers/samples/%s.ndjson", base, base)
			}
			if err != nil {
				t.Fatal(err)
			}
			r := Run(t.Context(), source, samples, nil)
			if err := r.Err(); err != nil {
				t.Fatal(err)
			}
			if r.Name != base {
				t.Errorf("id %q khác tên tệp %q", r.Name, base)
			}
			list, err := ParseSamples(samples)
			if err != nil {
				t.Fatal(err)
			}
			for i, s := range list {
				if s.Source == "" || s.License == "" {
					t.Errorf("mẫu %d không ghi source và license (F-22)", i+1)
				}
			}
			checkDeclaredFields(t, source, list)
		})
		checked++
	}
	if checked == 0 {
		t.Fatal("không thấy parser đi kèm nào")
	}
}

// checkDeclaredFields đòi mỗi trường parser khai (Program.Fields) có ít nhất một mẫu cho ra nó. Trường không mẫu nào cho
// ra là trường luật tưởng có mà không ai chứng minh: regex sai nhóm, hay tên đích gõ nhầm sang một đích hợp lệ khác.
func checkDeclaredFields(t *testing.T, source []byte, list []Sample) {
	t.Helper()
	program, err := decl.Compile(source)
	if err != nil {
		t.Fatal(err)
	}
	produced := map[string]bool{}
	for _, s := range list {
		received := s.ReceivedAt
		payload, _ := program.Mask([]byte(s.Line))
		ev, err := program.Parse(t.Context(), parsers.Input{Payload: payload, Location: time.UTC, ReceivedAt: received})
		if err != nil {
			continue // mẫu bị bỏ; cổng 3 đã đòi mẫu khác phải đọc được
		}
		for field := range flatten(ev) {
			produced[field] = true
		}
	}
	for _, field := range program.Fields() {
		if !produced[field] {
			t.Errorf("parser khai trường %s nhưng không mẫu nào cho ra nó", field)
		}
	}
}

// TestParseSamples_Limits kiểm các trần và lỗi đọc tệp mẫu, và giá trị mặc định của received_at.
func TestParseSamples_Limits(t *testing.T) {
	line := `{"line":"x","event":{"class_uid":3002,"activity_id":1}}`
	cases := []struct {
		name string
		data string
		want string // chuỗi con của lỗi; rỗng là đọc được
	}{
		{name: "một mẫu, có dòng trống", data: "\n" + line + "\n\n"},
		{name: "tệp quá lớn", data: strings.Repeat(" ", MaxSamplesSize+1), want: "larger than"},
		{name: "quá nhiều mẫu", data: strings.Repeat(line+"\n", maxSamples+1), want: "more than"},
		{name: "dòng quá dài", data: `{"line":"` + strings.Repeat("a", maxLine+1) + `","event":{"class_uid":1,"activity_id":1}}`, want: "longer than"},
		{name: "không có line", data: `{"event":{"class_uid":1,"activity_id":1}}`, want: `missing "line"`},
		{name: "không có class_uid", data: `{"line":"x","event":{"activity_id":1}}`, want: "class_uid"},
		{name: "không có activity_id", data: `{"line":"x","event":{"class_uid":3002}}`, want: "activity_id"},
		{name: "lớp 0 không cần activity_id", data: `{"line":"x","event":{"class_uid":0}}`},
		{name: "events thay cho event", data: `{"line":"x","events":[{"class_uid":0},{"class_uid":3002,"activity_id":1}]}`},
		{name: "cả event lẫn events", data: `{"line":"x","event":{"class_uid":0},"events":[{"class_uid":0}]}`, want: "not both"},
		{name: "events rỗng", data: `{"line":"x","events":[]}`, want: "must not be empty"},
		{name: "một mục của events thiếu class_uid", data: `{"line":"x","events":[{"class_uid":0},{}]}`, want: "class_uid"},
		{name: "dòng bỏ mà vẫn nêu events", data: `{"line":"x","dropped":true,"events":[{"class_uid":0}]}`, want: "has no"},
		{name: "hai đối tượng một dòng", data: line + line, want: "one JSON object per line"},
		{name: "không phải JSON", data: "x", want: "samples line 1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseSamples([]byte(tc.data))
			if tc.want == "" {
				if err != nil || len(got) != 1 || !got[0].ReceivedAt.Equal(defaultReceived) {
					t.Fatalf("ParseSamples = %v, %v; muốn một mẫu có received_at mặc định", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("lỗi = %v, muốn chứa %q", err, tc.want)
			}
		})
	}
}

// TestIPSpans_Punctuation giữ cách tìm địa chỉ trong câu: dấu chấm và hai chấm cuối câu không thuộc địa chỉ, chuỗi
// giống hex không phải địa chỉ.
func TestIPSpans_Punctuation(t *testing.T) {
	line := "from 10.0.0.1. peer 2001:db8::1: none :: key SHA256:ab12 ver 1.2.3 port 22 map ::ffff:10.0.0.9"
	var got []string
	for _, s := range ipSpans(line) {
		got = append(got, s.addr.String())
	}
	want := []string{"10.0.0.1", "2001:db8::1", "::", "10.0.0.9"}
	if !slices.Equal(got, want) {
		t.Errorf("ipSpans = %v, muốn %v", got, want)
	}
}

// TestJunk_Deterministic: dòng rác phải giống nhau giữa các lần chạy, nếu không kết quả cổng 4 đổi theo ngày.
func TestJunk_Deterministic(t *testing.T) {
	first, second := junk(), junk()
	if len(first) != junkCount || !slices.Equal(first, second) {
		t.Fatalf("junk phải cho đúng %d dòng như nhau mỗi lần", junkCount)
	}
}

// TestCheck_NamesTheParser: Check trả id và phiên bản cả khi có cổng hỏng, để lệnh và nhật ký nói được về parser nào; lỗi
// nêu số cổng đạt.
func TestCheck_NamesTheParser(t *testing.T) {
	name, version, err := Check([]byte(good), []byte(strings.Replace(goodSamples, `"user.name":"an"`, `"user.name":"x"`, 1)), nil)
	if name != "demo" || version != "1.0.0" {
		t.Errorf("Check = %q %q, muốn demo 1.0.0", name, version)
	}
	if err == nil || !strings.Contains(err.Error(), "5 of 6 gates passed") || !strings.Contains(err.Error(), "gate 3") {
		t.Errorf("lỗi = %v", err)
	}
}

// BenchmarkRun đo một lần chạy đủ sáu cổng: `parser list` chạy nó cho từng parser.
func BenchmarkRun(b *testing.B) {
	source, err := content.Parsers.ReadFile("parsers/sshd.yaml")
	if err != nil {
		b.Fatal(err)
	}
	samples, err := content.Parsers.ReadFile("parsers/samples/sshd.ndjson")
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := Run(b.Context(), source, samples, samples).Err(); err != nil {
			b.Fatal(err)
		}
	}
}

// FuzzRun đưa tệp parser và tệp mẫu tuỳ ý vào sáu cổng: chúng đến từ người dùng, nên không được panic và phải dừng.
func FuzzRun(f *testing.F) {
	f.Add(good, goodSamples)
	f.Add("id: x\n", `{"line":"a","event":{"class_uid":0}}`)
	f.Fuzz(func(t *testing.T, source, samples string) {
		start := time.Now()
		r := Run(t.Context(), []byte(source), []byte(samples), nil)
		if took := time.Since(start); took > budget+time.Second {
			t.Fatalf("chạy %s", took)
		}
		if (r.Err() == nil) != (r.Passed() == gates) {
			t.Fatalf("Err và Passed nói khác nhau: %v, %d", r.Err(), r.Passed())
		}
	})
}
