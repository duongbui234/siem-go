//go:build integration

package app

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/duongbui234/siem-go/internal/api"
)

// Seam: parserAdmin (api.ParserStore thật) trên PostgreSQL của lab bằng role siem_api, đọc lại bảng và kiểm toán bằng
// tài khoản quản trị.

// TestParserAdmin_SiemAPI_T13: trang thêm và sửa parser bằng quyền của siem_api, chỉ qua đủ sáu cổng, mỗi lần ghi một
// dòng kiểm toán, normalizer đọc được bản đang chạy, và siem_api không sửa được bản cũ.
func TestParserAdmin_SiemAPI_T13(t *testing.T) {
	t.Parallel()
	_, sources, conn := sourceWorld(t)
	store := parserAdmin(sources)
	ctx := t.Context()
	by := api.Caller{Actor: "qt-1"}

	src, samples := shippedFiles("sshd")
	src = bytes.Replace(src, []byte("id: sshd\n"), []byte("id: sshd-web\n"), 1)

	var refusal *api.ParserError
	if _, err := store.Add(ctx, by, src, []byte("{}\n")); !errors.As(err, &refusal) || refusal.Conflict {
		t.Fatalf("mẫu hỏng: %v", err)
	}
	added, err := store.Add(ctx, by, src, samples)
	if err != nil || added.Name != "sshd-web" || added.Revision != 1 {
		t.Fatalf("thêm = %+v, %v", added, err)
	}
	if _, err := store.Update(ctx, by, "sshd-web", src, samples); !errors.As(err, &refusal) || !refusal.Conflict {
		t.Errorf("lưu lại đúng nội dung cũ: %v", err)
	}
	next := append(slices.Clone(src), "# bản sau\n"...)
	if _, err := store.Update(ctx, by, "khac", next, samples); !errors.As(err, &refusal) {
		t.Errorf("id không khớp đường: %v", err)
	}
	updated, err := store.Update(ctx, by, "sshd-web", next, samples)
	if err != nil || updated.Revision != 2 {
		t.Fatalf("sửa = %+v, %v", updated, err)
	}

	list, err := store.Parsers(ctx)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(p api.ParserInfo) bool { return p.Name == "sshd-web" })
	if i < 0 || list[i].Passed() != 6 || list[i].Shipped {
		t.Errorf("danh sách: %+v", list)
	}
	if running, err := store.store(sources.db).Source(ctx, "sshd-web"); err != nil || running != string(next) {
		t.Errorf("tệp đang chạy khác tệp vừa lưu: %v", err)
	}

	lines, _ := auditLines(t, conn)
	var actions []string
	for _, l := range lines {
		if l.Actor == "qt-1" {
			actions = append(actions, l.Action+" "+l.Object)
		}
	}
	if want := []string{"parser.add sshd-web", "parser.update sshd-web"}; !slices.Equal(actions, want) {
		t.Errorf("kiểm toán = %q, muốn %q", actions, want)
	}

	var pgErr *pgconn.PgError
	if _, err := sources.db.Exec(ctx, "UPDATE siem.parser_versions SET source = '' WHERE name = 'sshd-web'"); !errors.As(err, &pgErr) ||
		pgErr.Code != "42501" {
		t.Errorf("siem_api sửa được bản cũ: %v", err)
	}
}
