// Package s3x là phần S3 mà bản lưu dùng (LLD 05 mục 3.10): kiểm bucket có giữ được lời hứa T-34 không,
// gửi một tệp, tải đúng một phiên bản, liệt kê các phiên bản. Đây là gói duy nhất import minio-go
// (depguard), và chỉ dùng phần S3 mà mọi nhà đều có, để đổi nhà cho thuê không phải đổi mã.
//
// Không có hàm xoá. jobs không cần xoá gì, và không có hàm thì không gọi nhầm được: hết hạn thì quy tắc
// của bucket xoá (ADR-0044).
package s3x

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"iter"
	"os"
	"strings"
	"time"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
	"github.com/minio/minio-go/v7/pkg/s3utils"

	"github.com/duongbui234/siem-go/internal/platform/logging"
)

// MinLockDays là hạn khoá mặc định ngắn nhất mà Check nhận: bản lưu giữ 12 tháng (ADR-0026, 0044).
const MinLockDays = 365

// noLockCode là mã S3 trả khi hỏi cấu hình khoá của một bucket chưa từng bật khoá chống xoá.
const noLockCode = "ObjectLockConfigurationNotFoundError"

// ErrUnprotected là một bucket nối được nhưng không giữ được lời hứa T-34: thiếu phiên bản, thiếu khoá
// chống xoá, hay hạn khoá quá ngắn. Thử lại không giúp gì, phải có người sửa bucket.
var ErrUnprotected = errors.New("bucket does not protect what is written to it")

// Config là một bucket và khoá truy cập vào nó. Mọi trường bắt buộc, trừ CAFile.
type Config struct {
	// Endpoint là host hoặc host:port, không có scheme: kết nối luôn là TLS.
	Endpoint string
	Region   string
	Bucket   string
	// AccessKey và SecretKey là một cặp. AccessKey không bí mật bằng, nhưng cũng không được vào log hay
	// câu lỗi (T-11), nên cùng kiểu.
	AccessKey logging.Secret
	SecretKey logging.Secret
	// CAFile là tệp PEM của CA ký chứng chỉ máy chủ. Trống thì tin các CA của hệ điều hành; đặt thì CHỈ tin
	// CA trong tệp. Dùng cho lab, nơi chứng chỉ do CA tự ký cấp.
	CAFile string
}

// Client nói chuyện với một bucket. Dùng đồng thời từ nhiều goroutine được. Không có Close: kết nối rảnh tự
// đóng sau một phút.
//
// Mọi lời gọi cần ctx có hạn. Kho từ chối kết nối hay đang hỏng thì thư viện bỏ cuộc sau khoảng 5 giây, nhưng kho nhận
// kết nối rồi im lặng thì mỗi lần thử chờ một phút, và nó thử 10 lần. Lúc đang gửi hay đang tải thân thì không có hạn
// nào cả.
type Client struct {
	api    minio.Core
	bucket string
}

// New dựng client cho bucket trong cfg; chưa mở kết nối nào, nên khoá sai chỉ lộ ra ở lời gọi đầu tiên. Lỗi
// là lỗi cấu hình: thiếu trường, địa chỉ có scheme hay đường dẫn, tên bucket sai dạng, tệp CA không đọc được.
//
// Trường trống bị từ chối ở đây thay vì để thư viện lo, vì thư viện hiểu chúng theo nghĩa khác: khoá trống là
// gửi yêu cầu không ký, vùng trống là đi hỏi máy chủ vùng của bucket.
func New(cfg Config) (*Client, error) {
	for _, f := range []struct{ name, value string }{
		{"endpoint", cfg.Endpoint},
		{"region", cfg.Region},
		{"bucket", cfg.Bucket},
		{"access key", cfg.AccessKey.Reveal()},
		{"secret key", cfg.SecretKey.Reveal()},
	} {
		if f.value == "" {
			return nil, fmt.Errorf("object store: %s is not set", f.name)
		}
	}
	if strings.Contains(cfg.Endpoint, "://") {
		return nil, errors.New("object store: endpoint must be host or host:port without a scheme, the connection always uses TLS")
	}
	if err := s3utils.CheckValidBucketNameStrict(cfg.Bucket); err != nil {
		return nil, fmt.Errorf("object store: bucket %q: %w", cfg.Bucket, err)
	}
	transport, err := minio.DefaultTransport(true) // TLS từ 1.2, và không tự giải nén thân phản hồi
	if err != nil {
		return nil, fmt.Errorf("object store: %w", err)
	}
	if cfg.CAFile != "" {
		if transport.TLSClientConfig.RootCAs, err = loadCA(cfg.CAFile); err != nil {
			return nil, fmt.Errorf("object store: %w", err)
		}
	}
	api, err := minio.New(cfg.Endpoint, &minio.Options{
		Creds:     credentials.NewStaticV4(cfg.AccessKey.Reveal(), cfg.SecretKey.Reveal(), ""),
		Secure:    true,
		Region:    cfg.Region,
		Transport: transport,
		// Tên bucket nằm trong đường dẫn, không nằm trong tên máy: chứng chỉ của lab chỉ có một tên máy, và
		// pgBackRest cũng dùng kiểu này.
		BucketLookup: minio.BucketLookupPath,
	})
	if err != nil {
		return nil, fmt.Errorf("object store: %w", err)
	}
	return &Client{api: minio.Core{Client: api}, bucket: cfg.Bucket}, nil
}

// loadCA đọc tệp PEM thành một tập CA riêng, bắt đầu từ rỗng chứ không từ tập của hệ điều hành: đã chỉ đích
// danh một CA thì chứng chỉ do CA khác ký là sai, kể cả CA công khai. Tệp không có chứng chỉ nào là lỗi, vì
// tập rỗng thì mọi kết nối đều hỏng với một câu lỗi không nói được vì sao.
func loadCA(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path) //nolint:gosec // G304: đường dẫn do người vận hành khai trong cấu hình
	if err != nil {
		return nil, fmt.Errorf("read CA file: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("CA file %s has no certificate", path)
	}
	return pool, nil
}

// Check hỏi bucket hai điều mà lời hứa T-34 dựa vào: có giữ mọi phiên bản không, và khoá chống xoá có hạn mặc
// định ít nhất MinLockDays ngày không. Thiếu gì thì trả ErrUnprotected nêu đủ mọi chỗ thiếu; không hỏi được
// thì trả *Error. Cả hai đều nghĩa là không được xuất gì vào đây, nhưng chỉ lỗi đầu cần người sửa bucket.
//
// Khoá governance hay compliance đều nhận: compliance chặt hơn, và ai đã chọn nó thì đã biết mình chọn gì.
// Chặn tới khi có câu trả lời, hết lượt thử lại, hoặc ctx huỷ. An toàn khi gọi lại bao nhiêu lần cũng được.
func (c *Client) Check(ctx context.Context) error {
	versioning, err := c.api.GetBucketVersioning(ctx, c.bucket)
	if err != nil {
		return newError("read versioning of bucket "+c.bucket, err)
	}
	enabled, mode, validity, unit, err := c.api.GetObjectLockConfig(ctx, c.bucket)
	if err != nil && minio.ToErrorResponse(err).Code != noLockCode {
		return newError("read object lock of bucket "+c.bucket, err)
	}
	lock := lockRule{on: err == nil && enabled == minio.Enabled}
	if mode != nil && validity != nil && unit != nil {
		lock.mode, lock.days = *mode, *validity
		if *unit == minio.Years {
			lock.days *= 365
		}
	}
	if weak := weaknesses(versioning.Status, lock); len(weak) > 0 {
		return fmt.Errorf("bucket %s: %w: %s", c.bucket, ErrUnprotected, strings.Join(weak, "; "))
	}
	return nil
}

// lockRule là cấu hình khoá chống xoá của một bucket, đã đổi hạn ra ngày.
type lockRule struct {
	on   bool                // bucket có bật khoá
	mode minio.RetentionMode // rỗng khi không có hạn mặc định
	days uint
}

// weaknesses trả mọi lý do một bucket không giữ được bản gốc, rỗng khi giữ được. Check gọi nó sau khi đã hỏi
// xong; tách riêng để bảng ca thử không cần máy chủ nào.
//
// Khoá có bật mà thiếu hạn mặc định thì vẫn là không khoá gì: từng tệp chỉ bị khoá khi có hạn, mà siem-go
// không tự đặt hạn cho tệp.
func weaknesses(versioning string, lock lockRule) []string {
	var weak []string
	if versioning != minio.Enabled {
		weak = append(weak, "versioning is not enabled, so overwriting a file destroys it")
	}
	switch {
	case !lock.on:
		weak = append(weak, "object lock is not enabled, so a stored version can be deleted")
	case !lock.mode.IsValid():
		weak = append(weak, "object lock has no default retention, so new files are not locked")
	case lock.days < MinLockDays:
		weak = append(weak, fmt.Sprintf("default retention is %d days, want at least %d", lock.days, MinLockDays))
	}
	return weak
}

// Put gửi size byte của f, từ chỗ f đang đứng tới hết, thành một phiên bản mới của key và trả mã phiên bản
// đó. Không bao giờ thay phiên bản cũ. Nhận io.ReadSeeker chứ không io.Reader vì mạng đứt giữa chừng là phải
// gửi lại từ đầu: tua được thì đọc lại từ đĩa, còn luồng chỉ đọc được một lần thì phải giữ cả tệp trong bộ nhớ,
// hoặc bỏ cuộc ngay lần đứt đầu tiên. f không bị đóng.
//
// size khác phần còn lại của f thì từ chối trước khi gửi: lỗi hay gặp nhất là ghi xong tệp tạm mà quên tua về
// đầu, và bỏ qua nó thì lên kho là một tệp rỗng.
//
// Cả tệp đi trong một yêu cầu, không chia phần, dù chia thì gửi lại đỡ tốn hơn: chết giữa lúc gửi nhiều phần
// là để lại những phần không ai thấy mà vẫn tính tiền, và khoá của jobs không dọn được. Trần của S3 cho một
// yêu cầu là 5 GiB, còn một tệp bản lưu khoảng 50 MB. Content-MD5 đi kèm vì bucket có khoá chống xoá đòi một
// mã kiểm, và đây là kiểu có từ đầu của S3; muốn vậy f được đọc hai lần. f có thêm ReadAt, như *os.File, thì thư
// viện đọc tới đâu gửi tới đó; không có thì nó giữ cả size byte trong bộ nhớ.
//
// Mạng đứt sau khi kho đã nhận xong thì lần gửi lại tạo thêm một phiên bản; mã trả về là của phiên bản cuối,
// phiên bản kia mồ côi (LLD 05 mục 12, G). Kho nhận mà không trả mã phiên bản thì trả ErrUnprotected: không
// có mã thì không bao giờ đọc lại được đúng bản này. Chặn tới khi kho nhận xong, hết lượt thử lại, hoặc ctx
// huỷ.
func (c *Client) Put(ctx context.Context, key string, f io.ReadSeeker, size int64) (version string, err error) {
	op := fmt.Sprintf("put %q", key)
	left, err := remaining(f)
	if err != nil {
		return "", fmt.Errorf("object store: %s: read the source: %w", op, err)
	}
	if left != size {
		return "", fmt.Errorf("object store: %s: %d bytes left to read, want %d", op, left, size)
	}
	info, err := c.api.Client.PutObject(ctx, c.bucket, key, f, size, minio.PutObjectOptions{
		SendContentMd5:   true,
		DisableMultipart: true,
	})
	if err != nil {
		return "", newError(op, err)
	}
	// S3 ghi "null" cho bản không có phiên bản.
	if info.VersionID == "" || info.VersionID == "null" {
		return "", fmt.Errorf("object store: %s: stored without a version: %w", op, ErrUnprotected)
	}
	return info.VersionID, nil
}

// remaining trả số byte từ chỗ f đang đứng tới hết, và để f đứng nguyên chỗ cũ.
func remaining(f io.Seeker) (int64, error) {
	at, err := f.Seek(0, io.SeekCurrent)
	if err != nil {
		return 0, err
	}
	end, err := f.Seek(0, io.SeekEnd)
	if err != nil {
		return 0, err
	}
	_, err = f.Seek(at, io.SeekStart)
	return end - at, err
}

// Get mở đúng một phiên bản của key để đọc; người gọi phải Close. version trống là lỗi: bỏ trống nghĩa là
// "bản mới nhất", tức đúng bản mà kẻ cầm khoá của jobs vừa ghi đè lên, nên không được để một mã bị quên biến
// thành bản đó.
//
// Kho từ chối thì lỗi ra ngay ở đây, không đợi lần Read đầu. ctx phủ cả lúc đọc: huỷ thì Read trả lỗi. Kết
// nối đứt giữa chừng thì Read trả io.ErrUnexpectedEOF chứ không phải io.EOF, nên tệp cụt không giống tệp đủ.
// Nội dung vẫn chưa đáng tin cho tới khi khớp băm đã ghi (biên B8).
func (c *Client) Get(ctx context.Context, key, version string) (io.ReadCloser, error) {
	op := fmt.Sprintf("get %q version %q", key, version)
	if version == "" {
		return nil, fmt.Errorf("object store: %s: a version is required", op)
	}
	body, _, _, err := c.api.GetObject(ctx, c.bucket, key, minio.GetObjectOptions{VersionID: version})
	if err != nil {
		return nil, newError(op, err)
	}
	return body, nil
}

// Version là một phiên bản của một tệp, hoặc một dấu xoá.
type Version struct {
	Key      string
	ID       string
	Size     int64     // 0 với dấu xoá
	Modified time.Time // lúc kho nhận; nhiều nhà chỉ giữ tới giây
	Latest   bool      // bản mà người đọc không nêu phiên bản sẽ thấy
	Deleted  bool      // dấu xoá: tệp đang bị ẩn, các phiên bản dưới nó vẫn còn
}

// Versions liệt kê mọi phiên bản và dấu xoá của các tệp có tên bắt đầu bằng prefix: tên theo thứ tự chữ, cùng
// tên thì mới trước cũ sau. Xếp "bản đầu tiên" theo thứ tự này chứ đừng theo Modified, vì hai bản ghi trong
// cùng một giây có cùng Modified. Mỗi lần hỏi kho lấy tối đa 1.000 dòng, chỉ hỏi tiếp khi người gọi đọc hết;
// break lúc nào cũng được.
//
// Lỗi được đưa ra một lần, với Version rỗng, rồi vòng kết thúc. Vòng kết thúc mà không có lỗi nghĩa là đã
// thấy hết: việc soát bản lưu coi tệp không thấy là tệp bị mất, nên một danh sách dở phải là lỗi.
func (c *Client) Versions(ctx context.Context, prefix string) iter.Seq2[Version, error] {
	return func(yield func(Version, error) bool) {
		op := fmt.Sprintf("list versions under %q", prefix)
		opts := minio.ListObjectsOptions{Prefix: prefix, Recursive: true, WithVersions: true}
		for o := range c.api.ListObjectsIter(ctx, c.bucket, opts) {
			if o.Err != nil {
				yield(Version{}, newError(op, o.Err))
				return
			}
			v := Version{
				Key: o.Key, ID: o.VersionID, Size: o.Size, Modified: o.LastModified,
				Latest: o.IsLatest, Deleted: o.IsDeleteMarker,
			}
			if !yield(v, nil) {
				return
			}
		}
		// ctx huỷ giữa hai trang thì minio-go kết thúc vòng mà không nói gì, trông như đã hết danh sách.
		if err := ctx.Err(); err != nil {
			yield(Version{}, newError(op, err))
		}
	}
}
