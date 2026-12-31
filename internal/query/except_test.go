package query_test

import (
	"slices"
	"testing"

	"github.com/google/go-cmp/cmp"

	"github.com/duongbui234/siem-go/internal/query"
)

// TestMatchesExcept: phần "bản mới thêm vào" mà dò lùi tìm (ADR-0062) là những dòng khớp câu đã gắn bảng mới và không
// khớp câu đã gắn bảng cũ. Mỗi ca đổi bảng theo một kiểu; attacks() là bốn sự kiện cố định.
func TestMatchesExcept(t *testing.T) {
	t.Parallel()
	const hit = "src_endpoint.ip=* | lookup ip_xau src_endpoint.ip as x | where x.diem=*"
	// with trả bảng ip_xau cột (ip, nguon, diem) gồm đúng các dải keys.
	with := func(version int64, keys ...string) fakeTables {
		rows := make([][]string, len(keys))
		for i, k := range keys {
			rows[i] = []string{k, "danh_sach", "1"}
		}
		return fakeTables{"ip_xau": {version: version, columns: []string{"ip", "nguon", "diem"}, rows: rows}}
	}
	tests := []struct {
		name     string
		src      string
		old, new fakeTables
		max      int
		want     []string // địa chỉ của các dòng được trả, mới trước
		cut      bool
	}{
		{
			name: "chưa dò lần nào: mọi mục đều mới", src: hit, old: with(0), new: with(1, "45.9.1.0/24", "10.1.1.1/32"),
			want: []string{"10.1.1.1", "45.9.1.2"},
		},
		{
			name: "chỉ mục mới", src: hit, old: with(1, "45.9.1.0/24"), new: with(2, "45.9.1.0/24", "9.9.9.9/32"),
			want: []string{"9.9.9.9"},
		},
		{
			name: "địa chỉ đã được một dải rộng cũ phủ thì không mới", src: hit, old: with(1, "45.0.0.0/8"),
			new: with(2, "45.0.0.0/8", "45.9.1.0/24"),
		},
		{name: "mục rời danh sách không ra gì", src: hit, old: with(1, "45.9.1.0/24", "9.9.9.9/32"), new: with(2, "45.9.1.0/24")},
		{
			name: "luật phủ định không ra gì khi danh sách chỉ lớn lên",
			src:  "src_endpoint.ip=* | lookup ip_xau src_endpoint.ip as x | where NOT x.diem=*",
			old:  with(1, "45.9.1.0/24"), new: with(2, "45.9.1.0/24", "9.9.9.9/32"),
		},
		{
			name: "bộ lọc đứng trước vẫn áp", src: "user.name=guest | lookup ip_xau src_endpoint.ip as x | where x.diem=*",
			old: with(0), new: with(1, "45.0.0.0/8"), want: []string{"45.200.0.1"},
		},
		{
			name: "chạm trần số dòng thì nói ra", src: hit, old: with(0), new: with(1, "45.0.0.0/8", "9.9.9.9/32"), max: 2,
			want: []string{"9.9.9.9"}, cut: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			planV, err := compile(t, tt.src).Bind(tt.new)
			if err != nil {
				t.Fatal(err)
			}
			planW, err := compile(t, tt.src).Bind(tt.old)
			if err != nil {
				t.Fatal(err)
			}
			maxRows := tt.max
			if maxRows == 0 {
				maxRows = 100
			}
			var got []string
			cut, err := query.MatchesExcept(t.Context(), &memStore{rows: attacks(), limit: true}, planV, planW, hour,
				query.AllSources(), []query.Field{query.FieldSrcIP}, maxRows,
				func(r *query.Row) { got = append(got, r.Values[query.FieldSrcIP]) })
			if err != nil {
				t.Fatalf("MatchesExcept: %v", err)
			}
			if diff := cmp.Diff(tt.want, got); diff != "" {
				t.Errorf("địa chỉ (-muốn +có):\n%s", diff)
			}
			if cut != tt.cut {
				t.Errorf("cut = %v, muốn %v", cut, tt.cut)
			}
		})
	}
}

// TestMatchesExcept_Unbound: câu nào chưa gắn bảng thì báo lỗi, không đọc kho: coi "chưa gắn" là "không khớp" sẽ biến
// mọi mục cũ thành mới.
func TestMatchesExcept_Unbound(t *testing.T) {
	t.Parallel()
	const src = "src_endpoint.ip=* | lookup ip_xau src_endpoint.ip as x | where x.diem=*"
	ready := bound(t, src)
	for name, plans := range map[string][2]*query.Plan{
		"bản mới chưa gắn": {compile(t, src), ready},
		"bản cũ chưa gắn":  {ready, compile(t, src)},
	} {
		store := &memStore{rows: slices.Clone(attacks())}
		_, err := query.MatchesExcept(t.Context(), store, plans[0], plans[1], hour, query.AllSources(), nil, 10, func(*query.Row) {})
		if err == nil || store.calls != 0 {
			t.Errorf("%s: lỗi %v sau %d lần đọc kho, muốn có lỗi và không đọc", name, err, store.calls)
		}
	}
}
