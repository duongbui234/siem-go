package recovery

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
	"github.com/duongbui234/siem-go/internal/platform/secretbox"
)

// Tệp này là phiếu khôi phục (LLD 05 mục 3.15): tờ giấy đủ để dựng lại bản cài khi cả máy đã mất, và cách chứng minh tờ giấy đó đúng.

// Places là phần không bí mật của phiếu: bản cài nào, bản lưu và bản sao lưu nằm ở đâu.
type Places struct {
	Install        uuid.UUID
	Endpoint       string
	Region         string
	EventsBucket   string
	PostgresBucket string
	// CAFile là CA của kho đối tượng; chỉ lab và bài thử có, nên không in lên phiếu.
	CAFile string
}

// Keys là bốn mục bí mật của phiếu, mục 3 tới 6. Có đủ là đọc được mọi thứ trong hai bucket, và mở được mọi bí mật mà bản sao lưu PostgreSQL mang theo.
type Keys struct {
	AccessKey, SecretKey logging.Secret // mục 3: khoá chỉ đọc vào cả hai bucket
	Identity             logging.Secret // mục 4: khoá đọc sự kiện
	CipherPass           logging.Secret // mục 5: khoá đọc bản sao lưu PostgreSQL
	InstallKey           logging.Secret // mục 6: khoá của bản cài, mở các bí mật nằm trong PostgreSQL
}

// Kit là cả tờ phiếu.
type Kit struct {
	Places
	Keys
	Version string // bản siem-go đang chạy
}

// Missing trả tên những cấu hình còn trống, đúng chỗ người vận hành phải điền. Phiếu thiếu một mục thì không dựng lại được gì, nên không
// được in ra như thể đủ.
func (k Kit) Missing() []string {
	var out []string
	for _, f := range []struct{ name, value string }{
		{"archive.endpoint", k.Endpoint},
		{"archive.region", k.Region},
		{"archive.bucket", k.EventsBucket},
		{confBucket + " (pgbackrest.conf)", k.PostgresBucket},
		{"SIEM_RECOVERY_ACCESS_KEY", k.AccessKey.Reveal()},
		{"SIEM_RECOVERY_SECRET_KEY", k.SecretKey.Reveal()},
		{"SIEM_RECOVERY_IDENTITY", k.Identity.Reveal()},
		{confCipher + " (pgbackrest.conf)", k.CipherPass.Reveal()},
		{"SIEM_INSTALL_KEY", k.InstallKey.Reveal()},
	} {
		if f.value == "" {
			out = append(out, f.name)
		}
	}
	return out
}

// Store là cấu hình để vào bucket sự kiện bằng khoá chỉ đọc của phiếu.
func (k Kit) Store() s3x.Config {
	return s3x.Config{Endpoint: k.Endpoint, Region: k.Region, Bucket: k.EventsBucket, AccessKey: k.AccessKey, SecretKey: k.SecretKey, CAFile: k.CAFile}
}

// PgConf là cấu hình để pgBackRest đọc bản sao lưu bằng khoá của phiếu.
func (k Kit) PgConf() PgConf {
	return PgConf{
		Endpoint: k.Endpoint, Region: k.Region, Bucket: k.PostgresBucket, AccessKey: k.AccessKey, SecretKey: k.SecretKey, CipherPass: k.CipherPass, CAFile: k.CAFile,
	}
}

// Print in phiếu ra w. Đây là chỗ DUY NHẤT trong siem-go in khoá ra; người gọi phải chắc w là màn hình của người đang ngồi đó, không
// phải một tệp hay một ống dẫn (T-11).
func (k Kit) Print(w io.Writer, now time.Time) error {
	_, err := fmt.Fprintf(w, `PHIẾU KHÔI PHỤC siem-go · %s · mã bản cài %s

  1  chỗ lưu                %s
     vùng                   %s
  2  bucket sự kiện         %s
     bucket PostgreSQL      %s
  3  khoá tải về, mã        %s
     khoá tải về, bí mật    %s
  4  khoá đọc sự kiện       %s
  5  khoá đọc PostgreSQL    %s
  6  khoá bản cài           %s
  7  bản siem-go            %s

In ra giấy hoặc cất vào trình quản lý mật khẩu. Không để trên máy này: mất máy mà mất cả phiếu thì bản lưu thành rác.
Ai có tờ này đọc được mọi log và cảnh báo đã lưu.
Cất xong thì chạy: siemctl backup kit check
`,
		now.Format("02/01/2006"), k.Install, k.Endpoint, k.Region, k.EventsBucket, k.PostgresBucket,
		k.AccessKey.Reveal(), k.SecretKey.Reveal(), k.Identity.Reveal(), k.CipherPass.Reveal(), k.InstallKey.Reveal(), k.Version)
	return err
}

// PgConf là phần riêng của một bản cài trong cấu hình pgBackRest (secret.conf).
type PgConf struct {
	Endpoint, Region, Bucket string
	AccessKey, SecretKey     logging.Secret
	CipherPass               logging.Secret
	CAFile                   string // đường dẫn trong container; rỗng thì tin CA của hệ điều hành
}

// Khoá cấu hình của pgBackRest mà phiếu cần đọc lại.
const (
	confBucket = "repo1-s3-bucket"
	confCipher = "repo1-cipher-pass"
)

// Text viết ra dạng mà pgBackRest đọc.
func (c PgConf) Text() string {
	var b strings.Builder
	b.WriteString("[global]\n")
	for _, kv := range [][2]string{
		{"repo1-s3-endpoint", c.Endpoint},
		{"repo1-s3-region", c.Region},
		{confBucket, c.Bucket},
		{"repo1-s3-key", c.AccessKey.Reveal()},
		{"repo1-s3-key-secret", c.SecretKey.Reveal()},
		{confCipher, c.CipherPass.Reveal()},
		{"repo1-storage-ca-file", c.CAFile},
	} {
		if kv[1] != "" {
			b.WriteString(kv[0] + "=" + kv[1] + "\n")
		}
	}
	return b.String()
}

// ReadPgConf lấy tên bucket và khoá mã hoá ra khỏi một secret.conf. Khoá vắng thì trường tương ứng rỗng.
func ReadPgConf(text string) (bucket string, cipher logging.Secret) {
	for line := range strings.Lines(text) {
		name, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(name) {
		case confBucket:
			bucket = strings.TrimSpace(value)
		case confCipher:
			cipher = logging.Secret(strings.TrimSpace(value))
		}
	}
	return bucket, cipher
}

// KitError là kết luận "mục này của phiếu sai". Nó không bao giờ mang giá trị đã gõ.
type KitError struct {
	Item int // số mục trên phiếu
	Err  error
}

// Error nêu số mục và lý do.
func (e *KitError) Error() string {
	return fmt.Sprintf("item %d of the kit does not work: %v", e.Item, e.Err)
}

// Unwrap trả lý do.
func (e *KitError) Unwrap() error { return e.Err }

// ErrNothingToTry là lỗi khi chưa có gì trên kho để thử khoá: chưa sao lưu lần nào, hay chưa xuất tệp nào. Không phải lỗi của phiếu,
// nhưng cũng không phải "đạt".
var ErrNothingToTry = errors.New("there is nothing in the store yet to try this key on")

// CheckKit chứng minh các khoá trong typed dùng được, chỉ bằng chính chúng: mở keyCheck, dấu của khoá bản cài trong PostgreSQL; tải tệp sự kiện mới nhất về và giải mã nó tới byte cuối, rồi
// đọc danh sách bản sao lưu PostgreSQL. Không lấy khoá nào từ máy này: khoá trên máy đúng không nói gì về tờ giấy.
//
// Sai thì trả *KitError nêu đúng mục. newSandbox dựng chỗ chạy pgBackRest từ cấu hình của nó; chỗ đó được dọn trước khi hàm về.
func CheckKit(ctx context.Context, where Places, typed Keys, keyCheck []byte, newSandbox func(PgConf) Sandbox) error {
	kit := Kit{Places: where, Keys: typed}
	installKey, err := secretbox.ParseKey(typed.InstallKey)
	if err == nil {
		err = install.VerifyKey(keyCheck, where.Install, installKey)
	}
	if err != nil {
		return &KitError{Item: 6, Err: err}
	}
	key, err := archive.ParseIdentity(typed.Identity.Reveal())
	if err != nil {
		return &KitError{Item: 4, Err: err}
	}
	store, err := s3x.New(kit.Store())
	if err != nil {
		return &KitError{Item: 3, Err: err}
	}
	lctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	f, ok, err := archive.Latest(lctx, store, time.Now())
	if err != nil {
		if e, refused := errors.AsType[*s3x.Error](err); refused && e.Status == 403 {
			return &KitError{Item: 3, Err: err}
		}
		return err // kho không trả lời, hay bản kê hỏng: chưa nói gì về phiếu
	}
	if !ok {
		return &KitError{Item: 4, Err: ErrNothingToTry}
	}
	if err := archive.Open(ctx, store, f, key, io.Discard); err != nil {
		if errors.Is(err, archive.ErrWrongKey) {
			return &KitError{Item: 4, Err: err}
		}
		return err
	}
	return checkCipher(ctx, newSandbox(kit.PgConf()))
}

// checkCipher đọc danh sách bản sao lưu bằng cấu hình của box. Danh sách đó đã mã hoá, nên đọc được là khoá đúng.
func checkCipher(ctx context.Context, box Sandbox) (err error) {
	defer func() {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		err = errors.Join(err, box.Clean(cctx))
	}()
	backups, err := box.Backups(ctx)
	repo, ok := errors.AsType[*RepoError](err)
	switch {
	case ok && repo.Undecryptable():
		return &KitError{Item: 5, Err: errors.New("the postgres backup cannot be decrypted with this key")}
	case ok && repo.Refused():
		return &KitError{Item: 3, Err: errors.New("the store does not let this key read the postgres bucket")}
	case err != nil:
		return err
	case len(backups) == 0:
		return &KitError{Item: 5, Err: ErrNothingToTry}
	}
	return nil
}

// KitJobName là dòng của việc kiểm phiếu trong siem.job_state.
const KitJobName = "kit-check"

// kitEvery là hạn phải kiểm lại phiếu: giấy thất lạc, trình quản lý mật khẩu đổi, và không gì khác nhắc.
const kitEvery = 90 * 24 * time.Hour

// kitItems là số mục có khoá cuối cùng trên phiếu của bản này. Phiếu kiểm đạt với ít mục hơn là phiếu in từ trước khi mục mới ra đời: nó đúng, nhưng không còn đủ.
const kitItems = 6

// kitReport là thứ một lần kiểm đạt để lại.
type kitReport struct {
	Items int `json:"items"`
}

// RecordKit ghi một lần kiểm phiếu; runErr khác nil là không đạt.
func RecordKit(ctx context.Context, db lease.DB, runErr error) error {
	return lease.Record(ctx, db, KitJobName, kitEvery, lease.Outcome{Report: kitReport{Items: kitItems}}, runErr)
}

// KitProblems đổi câu nhắc về phiếu thành một sự cố nhẹ, mở cho tới khi phiếu được kiểm (ADR-0044). Chỉ gọi khi đã bật sao lưu: chưa sao lưu thì chưa có gì để dựng lại.
func KitProblems(s lease.Status) []lease.Problem {
	notice := KitNotice(s)
	if notice == "" {
		return nil
	}
	return []lease.Problem{{Key: "kit-unchecked", Text: notice}}
}

// KitNotice trả câu nhắc về phiếu, rỗng khi phiếu đủ mục và đã kiểm trong 90 ngày. Nó phải là dòng đầu tiên người vận hành thấy: mọi bản sao lưu đều vô
// dụng nếu tờ giấy sai.
func KitNotice(s lease.Status) string {
	switch {
	case s.LastOK.IsZero():
		return "PHIẾU KHÔI PHỤC CHƯA ĐƯỢC KIỂM lần nào: mất máy lúc này thì chưa chắc dựng lại được. Chạy siemctl backup kit, cất phiếu, rồi siemctl backup kit check"
	case !complete(s):
		return "PHIẾU KHÔI PHỤC ĐÃ CŨ: nó được in trước khi có khoá bản cài (mục 6). Chạy siemctl backup kit, cất phiếu mới, huỷ phiếu cũ, rồi siemctl backup kit check"
	case s.Age > kitEvery:
		return fmt.Sprintf("PHIẾU KHÔI PHỤC đã %d ngày chưa kiểm lại; chạy siemctl backup kit check", int(s.Age.Hours()/24))
	default:
		return ""
	}
}

// complete báo lần kiểm đạt gần nhất có gồm mọi mục của phiếu bây giờ không.
func complete(s lease.Status) bool {
	rep, ok := lease.ReportOf[kitReport](s)
	return ok && rep.Items >= kitItems
}
