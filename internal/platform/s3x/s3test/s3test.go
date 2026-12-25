// Package s3test dựng bucket thử trên SeaweedFS của lab cho test integration (`make lab-up`), và cho bài thử
// một client S3 trần để đóng vai kẻ tấn công: xoá, đè, rút hạn, những việc mà s3x cố ý không cho làm. Nằm
// trong cây s3x vì chỉ cây này được import minio-go. Chỉ import từ tệp _test.go (depguard).
//
// Bài nào chạy được với một bucket ngoài lab thì hỏi External: khai SIEM_TEST_S3_ENDPOINT, _REGION, _BUCKET,
// _ACCESS_KEY, _SECRET_KEY, và _CA_FILE nếu cần.
package s3test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"

	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

const (
	endpoint = "localhost:8334" // bảng cổng lab, plan.md mục 7
	region   = "lab"
	// prefix đứng trước tên mọi bucket thử: khoá jobs của lab chỉ chạm được bucket có tên bắt đầu như vậy.
	prefix = "siem-go-archive-test-"
	// setupTimeout là hạn cho việc dựng và dọn một bucket.
	setupTimeout = 30 * time.Second

	labHint = "kho đối tượng của lab chưa chạy hoặc sai địa chỉ: chạy `make lab-up`"
)

// Hai trong ba khoá của deploy/lab/seaweedfs/s3.json: giá trị công khai, có trong
// config/known-public-secrets.txt.
const (
	ownerKey    = logging.Secret("lab-owner")
	ownerSecret = logging.Secret("lab-only-s3-owner")
	jobsKey     = logging.Secret("lab-jobs")
	jobsSecret  = logging.Secret("lab-only-s3-jobs")
)

// Shape là cách dựng một bucket thử. Giá trị không là bucket trần: không phiên bản, không khoá.
type Shape struct {
	Versioned bool
	Locked    bool // kéo theo Versioned: S3 không cho khoá mà không giữ phiên bản
	Days      uint // hạn khoá mặc định, kiểu governance; 0 là không đặt hạn
}

// Protected là bucket đúng như ADR-0044 đòi.
var Protected = Shape{Locked: true, Days: s3x.MinLockDays}

// Bucket tạo bucket tên ngẫu nhiên bằng khoá chủ và trả cấu hình để mở nó bằng khoá của jobs. Bucket cùng mọi
// phiên bản trong nó bị xoá khi test xong, bằng quyền gỡ governance mà chỉ chủ có. Lab chưa chạy thì t.Fatalf.
func Bucket(t testing.TB, shape Shape) s3x.Config {
	t.Helper()
	// Tên bucket S3 không nhận dấu gạch dưới mà testkit.Name đặt.
	cfg := labConfig(t, strings.ReplaceAll(testkit.Name(t, prefix), "_", ""), jobsKey, jobsSecret)
	owner := Owner(t, cfg)
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	if err := owner.MakeBucket(ctx, cfg.Bucket, minio.MakeBucketOptions{ObjectLocking: shape.Locked}); err != nil {
		t.Fatalf("s3test.Bucket: tạo %s: %v (%s)", cfg.Bucket, err, labHint)
	}
	t.Cleanup(func() { drop(t, owner, cfg.Bucket) })
	if shape.Versioned && !shape.Locked {
		if err := owner.EnableVersioning(ctx, cfg.Bucket); err != nil {
			t.Fatalf("s3test.Bucket: bật phiên bản cho %s: %v", cfg.Bucket, err)
		}
	}
	if shape.Days > 0 {
		mode, unit := minio.Governance, minio.Days
		if err := owner.SetObjectLockConfig(ctx, cfg.Bucket, &mode, &shape.Days, &unit); err != nil {
			t.Fatalf("s3test.Bucket: đặt hạn khoá cho %s: %v", cfg.Bucket, err)
		}
	}
	return cfg
}

// drop xoá mọi phiên bản rồi xoá bucket. Bài thử đã xong nên hỏng thì chỉ ghi lại, không làm bài đỏ.
func drop(t testing.TB, owner *minio.Client, bucket string) {
	ctx, cancel := context.WithTimeout(context.Background(), setupTimeout)
	defer cancel()
	for o := range owner.ListObjectsIter(ctx, bucket, minio.ListObjectsOptions{Recursive: true, WithVersions: true}) {
		if o.Err != nil {
			t.Logf("s3test: liệt kê %s để dọn: %v", bucket, o.Err)
			break
		}
		opts := minio.RemoveObjectOptions{VersionID: o.VersionID, GovernanceBypass: true}
		if err := owner.RemoveObject(ctx, bucket, o.Key, opts); err != nil {
			t.Logf("s3test: xoá %s trong %s: %v", o.Key, bucket, err)
		}
	}
	if err := owner.RemoveBucket(ctx, bucket); err != nil {
		t.Logf("s3test: xoá bucket %s: %v", bucket, err)
	}
}

// External trả bucket ngoài lab khai bằng SIEM_TEST_S3_*, và false khi SIEM_TEST_S3_BUCKET trống. Khai dở thì
// t.Fatalf nêu biến còn thiếu, để một lượt chạy thiếu khoá không lặng lẽ thử nhầm lab.
func External(t testing.TB) (s3x.Config, bool) {
	t.Helper()
	env := func(name string) string { return os.Getenv("SIEM_TEST_S3_" + name) }
	if env("BUCKET") == "" {
		return s3x.Config{}, false
	}
	var missing []string
	for _, name := range []string{"ENDPOINT", "REGION", "ACCESS_KEY", "SECRET_KEY"} {
		if env(name) == "" {
			missing = append(missing, "SIEM_TEST_S3_"+name)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("s3test.External: đã khai SIEM_TEST_S3_BUCKET mà thiếu %s", strings.Join(missing, ", "))
	}
	return s3x.Config{
		Endpoint: env("ENDPOINT"), Region: env("REGION"), Bucket: env("BUCKET"),
		AccessKey: logging.Secret(env("ACCESS_KEY")), SecretKey: logging.Secret(env("SECRET_KEY")),
		CAFile: env("CA_FILE"),
	}, true
}

// Owner trả client trần cầm khoá chủ của lab, nối tới cùng chỗ với cfg.
func Owner(t testing.TB, cfg s3x.Config) *minio.Client {
	t.Helper()
	cfg.AccessKey, cfg.SecretKey = ownerKey, ownerSecret
	return Raw(t, cfg)
}

// Raw trả client trần cầm đúng khoá trong cfg: thứ mà kẻ lấy được khoá đó có trong tay. Đóng kết nối rảnh khi
// test xong.
func Raw(t testing.TB, cfg s3x.Config) *minio.Client {
	t.Helper()
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			t.Fatalf("s3test.Raw: đọc CA: %v (%s)", err, labHint)
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		tlsConfig.RootCAs.AppendCertsFromPEM(pem)
	}
	transport := &http.Transport{TLSClientConfig: tlsConfig, DisableCompression: true}
	t.Cleanup(transport.CloseIdleConnections)
	cl, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:  credentials.NewStaticV4(cfg.AccessKey.Reveal(), cfg.SecretKey.Reveal(), ""),
		Secure: true, Region: cfg.Region, Transport: transport, BucketLookup: minio.BucketLookupPath,
	})
	if err != nil {
		t.Fatalf("s3test.Raw: %v", err)
	}
	return cl
}

// Vandal làm đúng những việc mà s3x cố ý không có: đè, ẩn, xoá hẳn. Cho bài thử ngoài cây s3x, nơi không được import
// minio-go.
type Vandal struct {
	api    *minio.Client
	bucket string
}

// NewVandal trả Vandal cầm đúng khoá trong cfg; dùng cấu hình mà Bucket trả thì đó là khoá của jobs.
func NewVandal(t testing.TB, cfg s3x.Config) Vandal {
	t.Helper()
	return Vandal{api: Raw(t, cfg), bucket: cfg.Bucket}
}

// NewOwner như NewVandal, với khoá chủ của lab: xoá được cả phiên bản đang bị khoá.
func NewOwner(t testing.TB, cfg s3x.Config) Vandal {
	t.Helper()
	return Vandal{api: Owner(t, cfg), bucket: cfg.Bucket}
}

// MakeBucket tạo bucket của cfg, giữ phiên bản hay không. Cho bài dựng kho riêng của nó thay vì dùng kho của lab; chỉ khoá chủ
// làm được.
func (v Vandal) MakeBucket(ctx context.Context, versioned bool) error {
	if err := v.api.MakeBucket(ctx, v.bucket, minio.MakeBucketOptions{}); err != nil || !versioned {
		return err
	}
	return v.api.EnableVersioning(ctx, v.bucket)
}

// MakeLocked tạo bucket của cfg đúng như ADR-0044 đòi: khoá chống xoá governance, hạn mặc định 365 ngày.
func (v Vandal) MakeLocked(ctx context.Context) error {
	if err := v.api.MakeBucket(ctx, v.bucket, minio.MakeBucketOptions{ObjectLocking: true}); err != nil {
		return err
	}
	mode, unit, days := minio.Governance, minio.Days, uint(s3x.MinLockDays)
	return v.api.SetObjectLockConfig(ctx, v.bucket, &mode, &days, &unit)
}

// Overwrite ghi content thành phiên bản mới của key.
func (v Vandal) Overwrite(ctx context.Context, key, content string) error {
	_, err := v.api.PutObject(ctx, v.bucket, key, strings.NewReader(content), int64(len(content)), minio.PutObjectOptions{})
	return err
}

// Hide xoá key mà không nêu phiên bản: kho đặt một dấu xoá lên trên.
func (v Vandal) Hide(ctx context.Context, key string) error {
	return v.api.RemoveObject(ctx, v.bucket, key, minio.RemoveObjectOptions{})
}

// Destroy xoá hẳn một phiên bản, đòi bỏ qua governance.
func (v Vandal) Destroy(ctx context.Context, key, version string) error {
	return v.api.RemoveObject(ctx, v.bucket, key, minio.RemoveObjectOptions{VersionID: version, GovernanceBypass: true})
}

// Denied cho biết err là câu "không được phép" của kho, chứ không phải không hỏi được.
func Denied(err error) bool { return minio.ToErrorResponse(err).Code == "AccessDenied" }

// labConfig trả cấu hình nối tới SeaweedFS của lab. CA nằm trong deploy/lab/certs của cây mã đang chạy;
// SIEM_TEST_LAB_CA chỉ chỗ khác, cho bản sao của cây không mang theo thư mục bị gitignore đó.
func labConfig(t testing.TB, bucket string, key, secret logging.Secret) s3x.Config {
	t.Helper()
	ca := os.Getenv("SIEM_TEST_LAB_CA")
	if ca == "" {
		ca = filepath.Join(moduleRoot(t), "deploy", "lab", "certs", "ca.crt")
	}
	return s3x.Config{
		Endpoint: endpoint, Region: region, Bucket: bucket, AccessKey: key, SecretKey: secret, CAFile: ca,
	}
}

// moduleRoot trả thư mục có go.mod: `go test` chạy mỗi gói trong thư mục của chính nó.
func moduleRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("s3test: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("s3test: không thấy go.mod ở thư mục cha nào")
		}
		dir = parent
	}
}
