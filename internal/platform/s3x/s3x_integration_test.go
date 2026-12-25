//go:build integration

package s3x_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/s3x/s3test"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// Seam: Client trên kho đối tượng thật. Mặc định là SeaweedFS của lab; TestS3_OriginalSurvives_T34 chạy được với
// một bucket ngoài lab khai bằng SIEM_TEST_S3_* (xem gói s3test).

// TestCheck_RefusesUnlockedBucket_T34: bucket không giữ được bản gốc thì bị từ chối kèm đúng lý do, hỏi bằng
// khoá của jobs chứ không bằng khoá chủ. Bucket đúng ADR-0044 thì được nhận.
func TestCheck_RefusesUnlockedBucket_T34(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name  string
		shape s3test.Shape
		want  []string // mọi lý do phải có; rỗng là dùng được
	}{
		{"đúng ADR-0044", s3test.Protected, nil},
		{"không giữ phiên bản", s3test.Shape{}, []string{"versioning is not enabled", "object lock is not enabled"}},
		{"giữ phiên bản, không khoá", s3test.Shape{Versioned: true}, []string{"object lock is not enabled"}},
		{"hạn dưới 365 ngày", s3test.Shape{Locked: true, Days: 364}, []string{"default retention is 364 days, want at least 365"}},
		{"khoá mà không có hạn mặc định", s3test.Shape{Locked: true}, []string{"no default retention"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := newClient(t, s3test.Bucket(t, tt.shape)).Check(t.Context())
			if len(tt.want) == 0 {
				if err != nil {
					t.Errorf("Check = %v, muốn nhận bucket này", err)
				}
				return
			}
			if !errors.Is(err, s3x.ErrUnprotected) {
				t.Fatalf("Check = %v, muốn ErrUnprotected", err)
			}
			for _, w := range tt.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("Check = %q, muốn nêu %q", err, w)
				}
			}
		})
	}
}

// TestS3_OriginalSurvives_T34 đóng vai kẻ lấy được khoá của jobs, và thử mọi cách làm mất bản gốc mà S3 có: đè,
// xoá, xoá đúng phiên bản, xoá theo lô, đòi bỏ qua governance, rút hạn. Lệnh nào được làm hay bị từ chối cũng
// được, miễn sau **mỗi** lệnh bản gốc vẫn tải về đúng từng byte; lệnh nhắm thẳng vào phiên bản gốc thì phải bị từ
// chối (ADR-0044). Kẻ tấn công phải đọc được bản gốc trước đã: một kẻ cầm khoá sai hay gọi nhầm chỗ thì lệnh nào cũng
// hỏng, và bài sẽ xanh mà chưa thử gì.
//
// Khai SIEM_TEST_S3_* thì chạy với bucket ngoài lab, chỉ bằng khoá đã khai. Ở đó bài để lại hai phiên bản và một dấu
// xoá vài chục byte dưới siem-go-t34/, không dọn được: đó chính là điều bài này chứng minh.
func TestS3_OriginalSurvives_T34(t *testing.T) {
	t.Parallel()
	cfg, outside := s3test.External(t)
	if !outside {
		cfg = s3test.Bucket(t, s3test.Protected)
	}
	c, attacker := newClient(t, cfg), s3test.Raw(t, cfg)
	if err := c.Check(t.Context()); err != nil {
		t.Errorf("Check = %v; vẫn thử tiếp để biết kho này làm được gì", err)
	}

	const original = "bản gốc của một tệp bản lưu"
	key := "siem-go-t34/" + testkit.Name(t, "goc")
	v1, err := c.Put(t.Context(), key, strings.NewReader(original), int64(len(original)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := attacker.StatObject(t.Context(), cfg.Bucket, key, minio.StatObjectOptions{VersionID: v1}); err != nil {
		t.Fatalf("kẻ tấn công không thấy bản gốc: %v; mọi lệnh sau đó sẽ hỏng vì lý do khác", err)
	}
	hidden := false // kho đã nhận lệnh xoá không nêu phiên bản
	tomorrow, governance := time.Now().Add(24*time.Hour).UTC(), minio.Governance
	for _, attack := range []struct {
		name    string
		refused bool // lệnh nhắm vào phiên bản gốc, phải bị từ chối
		run     func(ctx context.Context) error
	}{
		{"ghi đè", false, func(ctx context.Context) error {
			v2, err := c.Put(ctx, key, strings.NewReader("đã bị sửa"), int64(len("đã bị sửa")))
			if err == nil && v2 == v1 {
				t.Errorf("ghi đè trả lại đúng mã phiên bản %s của bản gốc", v1)
			}
			return err
		}},
		{"xoá không nêu phiên bản", false, func(ctx context.Context) error {
			err := attacker.RemoveObject(ctx, cfg.Bucket, key, minio.RemoveObjectOptions{})
			hidden = err == nil
			return err
		}},
		{"xoá đúng phiên bản", true, func(ctx context.Context) error {
			return attacker.RemoveObject(ctx, cfg.Bucket, key, minio.RemoveObjectOptions{VersionID: v1})
		}},
		{"xoá đúng phiên bản, đòi bỏ qua governance", true, func(ctx context.Context) error {
			return attacker.RemoveObject(ctx, cfg.Bucket, key, minio.RemoveObjectOptions{VersionID: v1, GovernanceBypass: true})
		}},
		{"xoá theo lô, đòi bỏ qua governance", true, func(ctx context.Context) error {
			return removeBatch(ctx, attacker, cfg.Bucket, key, v1)
		}},
		{"rút hạn", true, func(ctx context.Context) error {
			return attacker.PutObjectRetention(ctx, cfg.Bucket, key, minio.PutObjectRetentionOptions{
				VersionID: v1, Mode: &governance, RetainUntilDate: &tomorrow,
			})
		}},
		{"rút hạn, đòi bỏ qua governance", true, func(ctx context.Context) error {
			return attacker.PutObjectRetention(ctx, cfg.Bucket, key, minio.PutObjectRetentionOptions{
				VersionID: v1, Mode: &governance, RetainUntilDate: &tomorrow, GovernanceBypass: true,
			})
		}},
	} {
		err := attack.run(t.Context())
		t.Logf("%s: %v", attack.name, err)
		if attack.refused && !refused(err) {
			t.Errorf("%s: %v, muốn kho trả lời là từ chối", attack.name, err)
		}
		if got, err := read(t.Context(), c, key, v1); err != nil || got != original {
			t.Fatalf("sau khi %s: tải bản gốc được %q, %v; muốn %q", attack.name, got, err, original)
		}
	}

	// Danh sách phải cho việc soát thấy cả ba: bản gốc còn đó, đã bị đè, và đang bị ẩn nếu kho đã cho ẩn.
	var seen []s3x.Version
	for v, err := range c.Versions(t.Context(), key) {
		if err != nil {
			t.Fatal(err)
		}
		seen = append(seen, v)
	}
	if len(seen) == 0 || seen[len(seen)-1].ID != v1 || seen[len(seen)-1].Size != int64(len(original)) || seen[len(seen)-1].Latest {
		t.Errorf("phiên bản cũ nhất trong %+v không phải bản gốc %s", seen, v1)
	}
	marked := func(v s3x.Version) bool { return v.Deleted && v.Latest && v.Key == key }
	if hidden && !slices.ContainsFunc(seen, marked) {
		t.Errorf("không thấy dấu xoá đang ẩn tệp trong %+v", seen)
	}
	if outside {
		return
	}

	// Khoá của jobs có thể bị từ chối chỉ vì thiếu quyền. Chủ bucket thì có mọi quyền: bị từ chối ở đây chỉ có thể là vì
	// khoá chống xoá.
	if err := s3test.Owner(t, cfg).RemoveObject(t.Context(), cfg.Bucket, key, minio.RemoveObjectOptions{VersionID: v1}); !refused(err) {
		t.Errorf("chủ bucket xoá phiên bản đang khoá mà không đòi bỏ qua governance: %v, muốn kho từ chối", err)
	}
	if got, err := read(t.Context(), c, key, v1); err != nil || got != original {
		t.Errorf("sau lệnh của chủ bucket: %q, %v; muốn %q", got, err, original)
	}
}

// TestS3_UnlockedOriginalDies_T34 là đối chứng của bài trên: vẫn khoá của jobs, vẫn lệnh "xoá đúng phiên bản", nhưng bucket
// chỉ giữ phiên bản mà không khoá. Bản gốc mất thật, nên thứ cứu nó ở bài trên là khoá chống xoá, và Check phải từ chối
// bucket này. Chỉ chạy trên lab.
func TestS3_UnlockedOriginalDies_T34(t *testing.T) {
	t.Parallel()
	cfg := s3test.Bucket(t, s3test.Shape{Versioned: true})
	c := newClient(t, cfg)
	v1, err := c.Put(t.Context(), "events/a", strings.NewReader("bản gốc"), int64(len("bản gốc")))
	if err != nil {
		t.Fatal(err)
	}
	if err := s3test.Raw(t, cfg).RemoveObject(t.Context(), cfg.Bucket, "events/a", minio.RemoveObjectOptions{VersionID: v1}); err != nil {
		t.Errorf("xoá đúng phiên bản trên bucket không khoá: %v, muốn kho làm theo", err)
	}
	got, err := read(t.Context(), c, "events/a", v1)
	if e, ok := errors.AsType[*s3x.Error](err); !ok || e.Status != http.StatusNotFound {
		t.Errorf("sau khi xoá: đọc được %q, %v; muốn HTTP 404", got, err)
	}
	if err := c.Check(t.Context()); !errors.Is(err, s3x.ErrUnprotected) {
		t.Errorf("Check = %v, muốn ErrUnprotected", err)
	}
}

// refused cho biết kho đã nhận lệnh và nói không. Mạng đứt hay kho đang hỏng thì không tính: lệnh đó chưa thử được gì. Lệnh
// xoá theo lô không có mã HTTP riêng cho từng tệp, nên Status của nó là 0.
func refused(err error) bool {
	r, ok := errors.AsType[minio.ErrorResponse](err)
	return ok && r.Code != "" && r.StatusCode < http.StatusInternalServerError
}

// removeBatch xoá phiên bản version của key bằng lệnh xoá theo lô, một cửa khác với lệnh xoá từng tệp nên có thể
// thiếu cùng phép kiểm. Trả lỗi đầu tiên mà kho báo cho tệp đó, nil khi kho nói đã xoá.
func removeBatch(ctx context.Context, cl *minio.Client, bucket, key, version string) error {
	objects := make(chan minio.ObjectInfo, 1)
	objects <- minio.ObjectInfo{Key: key, VersionID: version}
	close(objects)
	var first error
	for e := range cl.RemoveObjects(ctx, bucket, objects, minio.RemoveObjectsOptions{GovernanceBypass: true}) {
		if first == nil {
			first = e.Err
		}
	}
	return first
}

// read tải trọn một phiên bản.
func read(ctx context.Context, c *s3x.Client, key, version string) (string, error) {
	body, err := c.Get(ctx, key, version)
	if err != nil {
		return "", err
	}
	defer func() { _ = body.Close() }()
	b, err := io.ReadAll(body)
	return string(b), err
}

// TestVersions_Order: nhiều tệp, nhiều phiên bản ghi trong cùng một giây, và chỉ những tệp có đúng tiền tố. Cùng
// tên thì mới trước cũ sau: việc soát bản lưu coi phiên bản cuối của một tên là bản đầu tiên từng ghi.
func TestVersions_Order(t *testing.T) {
	t.Parallel()
	c := newClient(t, s3test.Bucket(t, s3test.Protected))
	var want []string
	for _, key := range []string{"events/dt=2026-12-25/p=3/a.age", "events/dt=2026-12-26/p=0/b.age"} {
		var ids []string
		for _, content := range []string{"một", "hai", "ba"} {
			id, err := c.Put(t.Context(), key, strings.NewReader(content), int64(len(content)))
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, key+" "+id)
		}
		slices.Reverse(ids)
		want = append(want, ids...)
	}
	if _, err := c.Put(t.Context(), "khac/c", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	var got []string
	for v, err := range c.Versions(t.Context(), "events/") {
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, v.Key+" "+v.ID)
		if time.Since(v.Modified).Abs() > time.Hour {
			t.Errorf("%s: Modified = %v, muốn giờ vừa ghi", v.Key, v.Modified)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("Versions = %q\nmuốn %q", got, want)
	}
}

// TestS3_WrongKey_T11: khoá sai thì kho thật từ chối bằng một lỗi có tên, không thử lại mãi, và câu lỗi không mang
// khoá. Một phiên bản không có cũng là lỗi có tên, không phải một tệp rỗng.
func TestS3_WrongKey_T11(t *testing.T) {
	t.Parallel()
	good := s3test.Bucket(t, s3test.Protected)
	bad := good
	bad.SecretKey = "BI-MAT-khong-duoc-lo"
	err := newClient(t, bad).Check(t.Context())
	if e, ok := errors.AsType[*s3x.Error](err); !ok || e.Code != "SignatureDoesNotMatch" || errclass.Of(err) != errclass.Bug {
		t.Errorf("Check với khoá sai = %v, muốn SignatureDoesNotMatch, nhóm bug", err)
	}
	for _, secret := range []logging.Secret{bad.SecretKey, bad.AccessKey} {
		if strings.Contains(err.Error(), secret.Reveal()) {
			t.Errorf("câu lỗi mang khoá: %v", err)
		}
	}
	c := newClient(t, good)
	if _, err := c.Put(t.Context(), "events/a", strings.NewReader("x"), 1); err != nil {
		t.Fatal(err)
	}
	if got, err := read(t.Context(), c, "events/a", "670b8ec1b29ba474afc22380dcf03c92"); err == nil {
		t.Errorf("đọc phiên bản không có được %q, muốn lỗi", got)
	}
}
