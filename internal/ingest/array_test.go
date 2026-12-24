package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/google/go-cmp/cmp"
)

// Số của phần tử là vị trí trong mảng và nội dung là đúng đoạn byte đã gửi, kể cả khoảng trắng bên
// trong (LLD 03 mục 3.8). Mảng hỏng hay còn chữ sau "]" thì không trả phần tử nào.
func TestSplitArray_INV11(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		body  string
		limit int
		want  []string
		err   error
	}{
		{
			name: "giữ nguyên byte", body: " [ {\"a\": 1} ,\n\"x\", null,[1,[2]] ] \r\n", limit: 10,
			want: []string{`0:{"a": 1}`, `1:"x"`, `2:null`, `3:[1,[2]]`},
		},
		{name: "phần tử xuống dòng", body: "[{\n\"a\":1\n}]", limit: 10, want: []string{"0:{\n\"a\":1\n}"}},
		{
			name: "byte hỏng và khoá lặp giữ nguyên", body: "[\"a\xffb\",{\"k\":1,\"k\":2}]", limit: 10,
			want: []string{"0:\"a\xffb\"", `1:{"k":1,"k":2}`},
		},
		{name: "mảng rỗng", body: "[]", limit: 10},
		{name: "đúng trần", body: "[1,2]", limit: 2, want: []string{"0:1", "1:2"}},
		{name: "quá trần", body: "[1,2,3]", limit: 2, err: errTooManyRecords},
		{name: "đứt giữa phần tử", body: `[{"a":1},{"a":`, limit: 10, err: errBadArray},
		{name: "đứt sau dấu phẩy", body: "[1,", limit: 10, err: errBadArray},
		{name: "thiếu ngoặc đóng", body: "[1", limit: 10, err: errBadArray},
		{name: "chỉ có ngoặc mở", body: "[", limit: 10, err: errBadArray},
		{name: "thiếu dấu phẩy", body: "[1 2]", limit: 10, err: errBadArray},
		{name: "thừa dấu phẩy", body: "[1,]", limit: 10, err: errBadArray},
		{name: "đóng sai ngoặc", body: "[1}", limit: 10, err: errBadArray},
		{name: "chữ sau mảng", body: "[1] x", limit: 10, err: errBadArray},
		{name: "hai mảng", body: "[1][2]", limit: 10, err: errBadArray},
		{name: "lồng quá sâu", body: "[" + strings.Repeat("[", 20_000) + strings.Repeat("]", 20_000) + "]", limit: 10, err: errBadArray},
		{name: "4 MiB toàn ngoặc mở", body: strings.Repeat("[", maxBodyBytes), limit: 10, err: errBadArray},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := splitArray([]byte(tt.body), tt.limit)
			if !errors.Is(err, tt.err) {
				t.Fatalf("lỗi %v, muốn %v", err, tt.err)
			}
			if diff := cmp.Diff(tt.want, numbered(got)); diff != "" {
				t.Errorf("phần tử (-muốn +nhận):\n%s", diff)
			}
		})
	}
}

// Thân do người lạ gửi: với mọi chuỗi byte mở đầu bằng "[", splitArray nhận đúng những thân mà
// encoding/json nhận là một mảng, và mỗi phần tử giống hệt từng byte.
func FuzzSplitArray(f *testing.F) {
	for _, s := range []string{`[]`, `[1,2]`, ` [ {"a":[1]} , "]" ] `, `[1] x`, `[1,`, "[\"\xff\"]", `[[[[`, `[1}`} {
		f.Add([]byte(s), 3)
	}
	f.Fuzz(func(t *testing.T, body []byte, limit int) {
		if limit < 0 || !strings.HasPrefix(string(bytes.TrimLeft(body, jsonSpace)), "[") {
			t.Skip()
		}
		var want []json.RawMessage
		wantErr := json.Unmarshal(body, &want)
		got, err := splitArray(body, limit)
		switch {
		case errors.Is(err, errTooManyRecords):
			// Dừng ngay khi quá trần, chưa xét phần còn lại: mảng đúng thì phải dài hơn trần.
			if wantErr == nil && len(want) <= limit {
				t.Fatalf("báo quá trần %d với %d phần tử", limit, len(want))
			}
		case wantErr != nil:
			if err == nil {
				t.Fatalf("nhận %q, encoding/json báo %v", body, wantErr)
			}
		case err != nil:
			t.Fatalf("từ chối %q: %v", body, err)
		default:
			if len(got) != len(want) || len(got) > limit {
				t.Fatalf("%d phần tử, muốn %d (trần %d)", len(got), len(want), limit)
			}
			for i, l := range got {
				if l.no != uint64(i) || !bytes.Equal(l.data, want[i]) { //nolint:gosec // G115: i không âm
					t.Fatalf("phần tử %d = %d:%q, muốn %q", i, l.no, l.data, want[i])
				}
			}
		}
	})
}
