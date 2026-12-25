//go:build integration

package archive_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
)

// Bài soát bản lưu (LLD 05 mục 3.12, T-34). Kẻ tấn công cầm đúng khoá của jobs, qua một client S3 trần.

// audit chạy một lượt soát và đòi nó tốt.
func (b *bench) audit(t *testing.T) (archive.Audit, []lease.Problem) {
	t.Helper()
	out, err := b.arc.AuditJob().Run(t.Context(), nil)
	if err != nil {
		t.Fatalf("lượt soát: %v", err)
	}
	rep, ok := out.Report.(archive.Audit)
	if !ok {
		t.Fatalf("báo cáo kiểu %T", out.Report)
	}
	return rep, out.Problems
}

// recorded đọc mọi tệp đã ghi nhận, bằng hàm mà siemctl dùng.
func (b *bench) recorded(t *testing.T) []archive.RecordedFile {
	t.Helper()
	files, err := archive.Recorded(t.Context(), b.admin, time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// exported dựng một bản lưu có n tệp 10 dòng ở partition 0.
func exported(t *testing.T, n int64) *bench {
	t.Helper()
	b := newBench(t)
	b.arc.SetMaxRows(10)
	b.fill(t, topicID, 0, span(0, 10*n))
	b.verified(t, topicID, 0, 0, 10*n, time.Now())
	if rep, _ := b.report(t); rep.Files != int(n) {
		t.Fatalf("%d tệp, muốn %d", rep.Files, n)
	}
	return b
}

// TestArchive_OriginalSurvives_T34: ai cầm khoá của jobs đè hay xoá một tệp, hay bản kê của nó, thì lượt soát kế mở sự cố
// gấp nêu đúng tệp, và bản gốc vẫn tải về được, khớp băm, giải mã được. Xoá đúng phiên bản gốc thì kho từ chối.
func TestArchive_OriginalSurvives_T34(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		attack func(ctx context.Context, thief s3test.Vandal, f archive.RecordedFile) error
		why    string
	}{
		{"đè tệp", func(ctx context.Context, thief s3test.Vandal, f archive.RecordedFile) error {
			return thief.Overwrite(ctx, f.Key, "rác")
		}, "bị đè"},
		{"xoá tệp", func(ctx context.Context, thief s3test.Vandal, f archive.RecordedFile) error {
			return thief.Hide(ctx, f.Key)
		}, "bị ẩn"},
		{"đè bản kê", func(ctx context.Context, thief s3test.Vandal, f archive.RecordedFile) error {
			return thief.Overwrite(ctx, archive.ManifestKey(f.Key), "{}")
		}, "bản kê bị đè"},
		{"xoá bản kê", func(ctx context.Context, thief s3test.Vandal, f archive.RecordedFile) error {
			return thief.Hide(ctx, archive.ManifestKey(f.Key))
		}, "bản kê bị đè hay bị ẩn"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			b := exported(t, 3)
			if rep, problems := b.audit(t); rep.Files != 3 || rep.Missing+rep.Tampered+rep.Orphans != 0 || len(problems) != 0 {
				t.Fatalf("trước khi phá: %+v, %v", rep, problems)
			}
			victim := b.recorded(t)[1]
			thief := s3test.NewVandal(t, b.bucket)
			if err := tt.attack(t.Context(), thief, victim); err != nil {
				t.Fatalf("khoá của jobs phải làm được việc này, nếu không bài không thử gì: %v", err)
			}
			if err := thief.Destroy(t.Context(), victim.Key, victim.VersionID); !s3test.Denied(err) {
				t.Errorf("xoá đúng phiên bản gốc: %v, muốn kho từ chối", err)
			}

			rep, problems := b.audit(t)
			if rep.Tampered != 1 || rep.Missing != 0 || len(problems) != 1 || problems[0].Key != "archive-tampered" || !problems[0].Urgent {
				t.Errorf("soát: %+v, sự cố %+v; muốn đúng một tệp bị phá, sự cố gấp", rep, problems)
			}
			if len(rep.Findings) != 1 || !strings.Contains(rep.Findings[0].Why, tt.why) || !strings.HasPrefix(rep.Findings[0].Key, strings.TrimSuffix(victim.Key, ".parquet.age")) {
				t.Errorf("chỗ lệch %+v, muốn nêu %s vì %q", rep.Findings, victim.Key, tt.why)
			}
			// Bản gốc còn nguyên, và verify nói đúng cả hai điều: còn nguyên, và đang bị che.
			if err := archive.Verify(t.Context(), b.store, victim); !errors.Is(err, archive.ErrShadowed) || errors.Is(err, archive.ErrDamaged) {
				t.Errorf("verify: %v, muốn ErrShadowed", err)
			}
		})
	}
}

// TestArchive_HiddenFileOpensIssue_T34: tệp hay bản kê mất hẳn, bằng khoá chủ gỡ được governance, thì là sự cố "đã mất" chứ
// không phải "bị đè", và verify nói cùng điều đó.
func TestArchive_HiddenFileOpensIssue_T34(t *testing.T) {
	t.Parallel()
	b := exported(t, 4)
	files, owner := b.recorded(t), s3test.NewOwner(t, b.bucket)
	// destroy xoá hẳn mọi phiên bản của một tên.
	destroy := func(key string) {
		for _, v := range b.versions(t) {
			if v.Key == key {
				if err := owner.Destroy(t.Context(), key, v.ID); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	destroy(files[0].Key)
	destroy(archive.ManifestKey(files[1].Key))
	// Rồi để lại một dấu xoá ở chỗ bản kê vừa mất: tên vẫn còn trong danh sách, mà không còn gì để đọc.
	if err := s3test.NewVandal(t, b.bucket).Hide(t.Context(), archive.ManifestKey(files[1].Key)); err != nil {
		t.Fatal(err)
	}
	// Bản gốc bị thay: tên còn, phiên bản đã ghi thì không.
	destroy(files[2].Key)
	if _, err := b.store.Client.Put(t.Context(), files[2].Key, strings.NewReader("khác"), 5); err != nil {
		t.Fatal(err)
	}

	rep, problems := b.audit(t)
	if rep.Missing != 3 || rep.Tampered != 0 || len(problems) != 1 || problems[0].Key != "archive-missing" || !problems[0].Urgent {
		t.Errorf("soát: %+v, sự cố %+v; muốn 3 tệp đã mất", rep, problems)
	}
	for i, f := range files {
		if err := archive.Verify(t.Context(), b.store, f); errors.Is(err, archive.ErrDamaged) != (i < 3) || i == 3 && err != nil {
			t.Errorf("verify %s: %v", f.Key, err)
		}
	}
}

// TestArchive_ManifestSentTwice: mạng đứt lúc kho vừa nhận xong thì thư viện S3 gửi lại, và bản kê có hai phiên bản giống hệt nhau. Không ai
// phá gì, nên không được có sự cố: phiên bản thừa nằm đó đủ 12 tháng, và một sự cố giả suốt 12 tháng che mất sự cố thật.
func TestArchive_ManifestSentTwice(t *testing.T) {
	t.Parallel()
	b := exported(t, 2)
	f := b.recorded(t)[0]
	name := archive.ManifestKey(f.Key)
	var id string
	for _, v := range b.versions(t) {
		if v.Key == name {
			id = v.ID
		}
	}
	body, err := b.store.Client.Get(t.Context(), name, id)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(body)
	if err := errors.Join(err, body.Close()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.store.Client.Put(t.Context(), name, bytes.NewReader(raw), int64(len(raw))); err != nil {
		t.Fatal(err)
	}
	if rep, problems := b.audit(t); rep.Tampered+rep.Missing != 0 || rep.Orphans != 1 || len(problems) != 0 {
		t.Errorf("soát: %+v, sự cố %v; muốn một phiên bản mồ côi và không sự cố", rep, problems)
	}
	if err := archive.Verify(t.Context(), b.store, f); err != nil {
		t.Errorf("verify: %v", err)
	}
}

// flipped là kho đối tượng trả sai đúng một bit của mọi tệp dữ liệu: ổ đĩa của nhà cho thuê hỏng, còn mã phiên bản và cỡ thì
// vẫn đúng.
type flipped struct{ archive.Store }

// Get cài archive.Store.
func (f flipped) Get(ctx context.Context, key, version string) (io.ReadCloser, error) {
	body, err := f.Store.Get(ctx, key, version)
	if err != nil || !strings.HasSuffix(key, ".age") {
		return body, err
	}
	return struct {
		io.Reader
		io.Closer
	}{&flipReader{r: body, at: 1000}, body}, nil
}

// flipReader đảo một bit ở byte thứ at.
type flipReader struct {
	r  io.Reader
	at int
}

// Read cài io.Reader.
func (f *flipReader) Read(p []byte) (int, error) {
	n, err := f.r.Read(p)
	if f.at >= 0 && f.at < n {
		p[f.at] ^= 1
	}
	f.at -= n
	return n, err
}

// TestArchive_FlipOneByte_T34: sai một bit thì verify đỏ, và lúc xuất thì việc băm lại sau khi tải về bắt được: không bản kê
// nào được ghi cho một tệp hỏng.
func TestArchive_FlipOneByte_T34(t *testing.T) {
	t.Parallel()
	b := exported(t, 1)
	f := b.recorded(t)[0]
	if err := archive.Verify(t.Context(), b.store, f); err != nil {
		t.Fatalf("tệp lành: %v", err)
	}
	if err := archive.Verify(t.Context(), flipped{b.store}, f); !errors.Is(err, archive.ErrDamaged) {
		t.Errorf("sai một bit: %v, muốn ErrDamaged", err)
	}
	b.fill(t, topicID, 0, span(10, 20))
	b.verified(t, topicID, 0, 0, 20, time.Now())
	b.withStore(t, flipped{b.store})
	if _, err := b.pass(t); !errors.Is(err, archive.ErrDamaged) {
		t.Errorf("xuất qua một kho giữ sai byte: %v, muốn ErrDamaged", err)
	}
	for _, v := range b.versions(t) {
		if strings.HasSuffix(v.Key, "-10-20.json") {
			t.Error("đã ghi bản kê cho một tệp hỏng")
		}
	}
}

// TestArchive_OrphansAreCounted: hai lần xuất chết sau khi gửi tệp để lại hai phiên bản không ai trỏ tới. Soát đếm chúng và
// không coi là sự cố.
func TestArchive_OrphansAreCounted(t *testing.T) {
	t.Parallel()
	b := newBench(t)
	b.fill(t, topicID, 0, span(0, 10))
	b.verified(t, topicID, 0, 0, 10, time.Now())
	b.store.before = func(op, key string) error {
		if op == "put" && strings.HasSuffix(key, ".json") {
			return errDead
		}
		return nil
	}
	for range 2 {
		if _, err := b.pass(t); !errors.Is(err, errDead) {
			t.Fatalf("lượt bị giết: %v", err)
		}
	}
	b.store.before = nil
	b.report(t)
	if rep, problems := b.audit(t); rep.Files != 1 || rep.Orphans != 2 || rep.Missing+rep.Tampered != 0 || len(problems) != 0 {
		t.Errorf("soát: %+v, sự cố %v; muốn 2 phiên bản mồ côi, không sự cố", rep, problems)
	}
}

// TestArchive_AuditOfPartialList: danh sách đứt giữa chừng thì lượt soát lỗi, chứ không kết luận những tệp chưa thấy là đã mất.
func TestArchive_AuditOfPartialList(t *testing.T) {
	t.Parallel()
	b := exported(t, 3)
	b.withStore(t, cutList{b.store})
	if out, err := b.arc.AuditJob().Run(t.Context(), nil); !errors.Is(err, errDead) || len(out.Problems) != 0 {
		t.Errorf("soát với danh sách dở: %+v, %v", out, err)
	}
}

// cutList là kho mà việc liệt kê đứt sau hai dòng.
type cutList struct{ archive.Store }

// Versions cài archive.Store.
func (c cutList) Versions(ctx context.Context, prefix string) iter.Seq2[s3x.Version, error] {
	return func(yield func(s3x.Version, error) bool) {
		n := 0
		for v, err := range c.Store.Versions(ctx, prefix) {
			if n++; n > 2 {
				yield(s3x.Version{}, errDead)
				return
			}
			if !yield(v, err) {
				return
			}
		}
	}
}
