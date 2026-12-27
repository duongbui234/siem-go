//go:build integration

package archive_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
)

// Bài xác nhận chỗ bản lưu bị phá (ADR-0045, LLD 05 mục 3.12): xem rồi thì sự cố đóng, chỗ phá sau vẫn kêu.

// unacked đọc những chỗ lệch chưa ai xác nhận, bằng hàm mà siemctl dùng.
func (b *bench) unacked(t *testing.T) []archive.Finding {
	t.Helper()
	all, err := archive.ReadFindings(t.Context(), b.admin)
	if err != nil {
		t.Fatal(err)
	}
	return slices.DeleteFunc(all, func(f archive.Finding) bool { return !f.AckedAt.IsZero() })
}

// ack xác nhận đúng các chỗ trong fs bằng tài khoản quản trị, và đòi mọi chỗ đều được ghi.
func (b *bench) ack(t *testing.T, fs []archive.Finding) {
	t.Helper()
	if n, err := archive.Ack(t.Context(), b.admin, fs); err != nil || n != int64(len(fs)) {
		t.Fatalf("xác nhận %d chỗ: %d, %v", len(fs), n, err)
	}
}

// alarm chạy một lượt soát và đòi các sự cố của nó đúng là keys.
func (b *bench) alarm(t *testing.T, when string, keys ...string) {
	t.Helper()
	_, problems := b.audit(t)
	var got []string
	for _, p := range problems {
		got = append(got, p.Key)
	}
	if !slices.Equal(got, keys) {
		t.Fatalf("%s: sự cố %v, muốn %v", when, got, keys)
	}
}

// destroy xoá hẳn mọi phiên bản của một tên, bằng khoá chủ.
func (b *bench) destroy(t *testing.T, key string) {
	t.Helper()
	owner := s3test.NewOwner(t, b.bucket)
	for _, v := range b.versions(t) {
		if v.Key == key {
			if err := owner.Destroy(t.Context(), key, v.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// TestArchiveAck_NewDamageReopens_T34: xác nhận xong thì sự cố đóng và đứng yên; mỗi kiểu phá mới sau đó lại mở sự cố, kể cả trên
// đúng tệp đã xác nhận. Đây là chỗ TD-44 im lặng.
func TestArchiveAck_NewDamageReopens_T34(t *testing.T) {
	t.Parallel()
	b := exported(t, 2)
	files, thief := b.recorded(t), s3test.NewVandal(t, b.bucket)
	first, second := files[0].Key, files[1].Key
	for _, step := range []struct {
		name string
		do   func() error
		want string
	}{
		{"đè tệp", func() error { return thief.Overwrite(t.Context(), first, "rác") }, "archive-tampered"},
		{"đè lần nữa đúng tệp đó", func() error { return thief.Overwrite(t.Context(), first, "rác") }, "archive-tampered"},
		{"ẩn đúng tệp đó", func() error { return thief.Hide(t.Context(), first) }, "archive-tampered"},
		{"đè tệp khác", func() error { return thief.Overwrite(t.Context(), second, "rác") }, "archive-tampered"},
		{"xoá hẳn tệp đã xác nhận", func() error { b.destroy(t, first); return nil }, "archive-missing"},
		{"xoá hẳn bản kê của tệp đã mất", func() error { b.destroy(t, archive.ManifestKey(first)); return nil }, "archive-missing"},
		{"xoá hẳn bản kê của tệp còn", func() error { b.destroy(t, archive.ManifestKey(second)); return nil }, "archive-missing"},
		{"rồi xoá hẳn chính tệp đó", func() error { b.destroy(t, second); return nil }, "archive-missing"},
	} {
		if err := step.do(); err != nil {
			t.Fatalf("%s: %v", step.name, err)
		}
		b.alarm(t, step.name, step.want)
		b.alarm(t, step.name+", chưa xác nhận", step.want)
		found := b.unacked(t)
		if len(found) != 1 {
			t.Fatalf("%s: %d chỗ chưa xác nhận %+v, muốn đúng 1", step.name, len(found), found)
		}
		b.ack(t, found)
		b.alarm(t, step.name+", đã xác nhận")
	}
}

// TestArchiveAck_LogsOnlyNewDamage: một chỗ lệch thành một dòng ERROR ở lượt đầu thấy nó, không phải mỗi ngày một dòng suốt 12 tháng.
func TestArchiveAck_LogsOnlyNewDamage(t *testing.T) {
	t.Parallel()
	b := exported(t, 1)
	if err := s3test.NewVandal(t, b.bucket).Overwrite(t.Context(), b.recorded(t)[0].Key, "rác"); err != nil {
		t.Fatal(err)
	}
	b.alarm(t, "lượt một", "archive-tampered")
	b.alarm(t, "lượt hai", "archive-tampered")
	if n := strings.Count(b.log.String(), "an archived file is not as it was written"); n != 1 {
		t.Errorf("%d dòng ERROR, muốn 1", n)
	}
}

// TestArchiveAck_AppCannotAck_T46: tài khoản của jobs không sửa được acked_at, không chèn được dòng đã xác nhận sẵn. Xoá thì được,
// và lượt soát kế ghi lại chỗ đó là chưa ai xem.
func TestArchiveAck_AppCannotAck_T46(t *testing.T) {
	t.Parallel()
	b := exported(t, 1)
	if err := s3test.NewVandal(t, b.bucket).Overwrite(t.Context(), b.recorded(t)[0].Key, "rác"); err != nil {
		t.Fatal(err)
	}
	b.alarm(t, "đè", "archive-tampered")
	found := b.unacked(t)
	if _, err := archive.Ack(t.Context(), b.app, found); err == nil || !strings.Contains(err.Error(), "42501") {
		t.Errorf("siem_app xác nhận: %v, muốn bị từ chối quyền", err)
	}
	for _, sql := range []string{
		"UPDATE siem.archive_findings SET version_id = 'x'",
		"INSERT INTO siem.archive_findings (file_key, kind, version_id, why, acked_at) VALUES ('k', 'missing', '', 'w', now())",
		"INSERT INTO siem.archive_findings (file_key, kind, version_id, why, found_at) VALUES ('k', 'missing', '', 'w', now())",
	} {
		if _, err := b.app.Exec(t.Context(), sql); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("siem_app: %s: %v, muốn bị từ chối quyền", sql, err)
		}
	}
	b.ack(t, found)
	b.alarm(t, "đã xác nhận")
	if _, err := b.app.Exec(t.Context(), "DELETE FROM siem.archive_findings"); err != nil {
		t.Fatalf("lượt soát phải xoá được dòng: %v", err)
	}
	b.alarm(t, "jobs xoá dòng đã xác nhận", "archive-tampered")
}

// TestArchiveAck_OnlyWhatWasShown: chỗ lệch được ghi vào giữa lúc người vận hành đọc danh sách và lúc gõ thì không bị đóng theo.
func TestArchiveAck_OnlyWhatWasShown(t *testing.T) {
	t.Parallel()
	b := exported(t, 2)
	files, thief := b.recorded(t), s3test.NewVandal(t, b.bucket)
	if err := thief.Overwrite(t.Context(), files[0].Key, "rác"); err != nil {
		t.Fatal(err)
	}
	b.alarm(t, "chỗ đầu", "archive-tampered")
	shown := b.unacked(t)
	if err := thief.Overwrite(t.Context(), files[1].Key, "rác"); err != nil {
		t.Fatal(err)
	}
	b.alarm(t, "chỗ thứ hai", "archive-tampered")
	b.ack(t, shown)
	if left := b.unacked(t); len(left) != 1 || left[0].Key != files[1].Key {
		t.Errorf("còn chưa xác nhận %+v, muốn đúng %s", left, files[1].Key)
	}
	b.alarm(t, "sau khi xác nhận chỗ đầu", "archive-tampered")
}

// TestArchiveAck_SettledDamageCloses: chủ kho gỡ phiên bản đè lên thì tệp hết lệch; sự cố đóng mà không cần ai xác nhận, và dòng của nó
// biến khỏi bảng.
func TestArchiveAck_SettledDamageCloses(t *testing.T) {
	t.Parallel()
	b := exported(t, 1)
	f := b.recorded(t)[0]
	if err := s3test.NewVandal(t, b.bucket).Overwrite(t.Context(), f.Key, "rác"); err != nil {
		t.Fatal(err)
	}
	b.alarm(t, "đè", "archive-tampered")
	if err := s3test.NewOwner(t, b.bucket).Destroy(t.Context(), f.Key, b.unacked(t)[0].Version); err != nil {
		t.Fatal(err)
	}
	b.alarm(t, "đã gỡ")
	if left, err := archive.ReadFindings(t.Context(), b.admin); err != nil || len(left) != 0 {
		t.Errorf("bảng còn %+v, %v; muốn trống", left, err)
	}
}
