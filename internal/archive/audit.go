package archive

import (
	"context"
	"errors"
	"fmt"
	"iter"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/logging"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// Tệp này soát bản lưu mỗi ngày (LLD 05 mục 3.12, T-34). Khoá của jobs đè hay ẩn được một tệp, nên không chặn được; thứ
// giữ được là bản gốc vẫn còn, và có người biết trong một ngày.

// AuditJobName là tên việc soát trong siem.job_state.
const AuditJobName = "archive-audit"

const (
	auditEvery = 24 * time.Hour
	auditRetry = time.Hour
	// auditFor là phần được soát. Ngắn hơn hạn khoá của bucket (365 ngày) một ngày: quá hạn thì chính bucket xoá tệp, và đó
	// không phải là mất.
	auditFor = 364 * 24 * time.Hour
	// auditTimeout là hạn liệt kê cả bản lưu: một năm là khoảng 420.000 tên, 420 lần hỏi.
	auditTimeout = 30 * time.Minute
	// loggedFindings là số chỗ lệch mới được ghi tên vào log ở một lượt; danh sách đủ nằm trong siem.archive_findings.
	loggedFindings = 20
)

// AuditJob trả việc soát để đưa cho vòng việc nền.
func (a *Archiver) AuditJob() lease.Job {
	return lease.Job{Name: AuditJobName, Period: auditEvery, Retry: auditRetry, Run: a.audit}
}

// Audit là kết quả một lượt soát. Các con số được lưu trong job_state để siemctl in, và đếm cả chỗ đã có người xác nhận.
type Audit struct {
	Files int `json:"files"` // số tệp đã ghi nhận được soát
	// Orphans là số phiên bản không bản kê nào trỏ tới, do một lần xuất chết giữa chừng để lại. Không phải sự cố.
	Orphans  int       `json:"orphans"`
	Missing  int       `json:"missing"`  // tệp mà phiên bản đã ghi không còn, và bản kê không còn; mất cả hai thì đếm hai
	Tampered int       `json:"tampered"` // tệp hay bản kê bị đè hay bị ẩn; bản gốc vẫn tải về được
	Findings []Finding `json:"-"`        // mọi chỗ trong hai loại trên; lượt soát ghi chúng vào siem.archive_findings
}

// ReadAudit lấy kết quả soát tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có lượt nào.
func ReadAudit(s lease.Status) (rep Audit, ok bool) {
	return lease.ReportOf[Audit](s)
}

// audit là một lượt soát. Đọc PostgreSQL trước rồi mới liệt kê kho đối tượng, nên tệp nào trong đó cũng phải có mặt trong danh
// sách; tệp đang được xuất đúng lúc này thì chưa có trong đó và không bị xét.
//
// Chỗ lệch nào người quản trị đã xác nhận thì không mở sự cố nữa (ADR-0045). Chỉ chỗ mới thấy lần đầu mới vào log.
func (a *Archiver) audit(ctx context.Context, held *lease.Held) (lease.Outcome, error) {
	files, err := Recorded(ctx, a.cfg.DB, time.Now().Add(-auditFor))
	if err != nil {
		return lease.Outcome{}, err
	}
	rep, err := Compare(ctx, a.cfg.Store, files)
	if err != nil {
		return lease.Outcome{}, err
	}
	var (
		added []Finding
		left  unseen
	)
	if err := held.Tx(ctx, func(tx pgx.Tx) (err error) {
		added, left, err = saveFindings(ctx, tx, rep.Findings)
		return err
	}); err != nil {
		return lease.Outcome{}, err
	}
	for _, f := range added[:min(len(added), loggedFindings)] {
		a.cfg.Log.ErrorContext(ctx, "an archived file is not as it was written", logging.KeyFile, f.Key, logging.KeyReason, f.Why)
	}
	return lease.Outcome{Report: rep, Problems: left.problems()}, nil
}

// Compare liệt kê mọi phiên bản trên kho đối tượng và so với những tệp đã ghi nhận. Danh sách đứt giữa chừng là lỗi, không phải kết
// luận.
//
// Nó không tải tệp dữ liệu nào: nội dung của một phiên bản không đổi được, chỉ có thể có thêm phiên bản mới. Kho giữ sai byte thì
// `siemctl archive verify` và bài khôi phục hằng tuần thấy. Chỉ bản kê có hơn một phiên bản mới được tải về, để biết đó là cùng một bản
// kê gửi hai lần hay là bị đè.
func Compare(ctx context.Context, store Store, files []RecordedFile) (Audit, error) {
	// state là những gì đã thấy của một tệp đã ghi nhận.
	type state struct {
		version        string // phiên bản đã ghi
		file, manifest bool   // đã thấy tệp, đã thấy bản kê
	}
	known := make(map[string]*state, len(files))
	for _, f := range files {
		known[f.Key] = &state{version: f.VersionID}
	}
	rep := Audit{Files: len(files)}
	// found ghi một chỗ lệch. Khoá của nó phải khác nhau giữa các chỗ khác nhau: xác nhận chỗ này không được giấu chỗ kia.
	found := func(key string, kind Kind, version, why string) {
		if kind == Missing {
			rep.Missing++
		} else {
			rep.Tampered++
		}
		rep.Findings = append(rep.Findings, Finding{Key: key, Kind: kind, Version: version, Why: why})
	}

	ctx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()
	for versions, err := range byKey(store.Versions(ctx, Prefix)) {
		if err != nil {
			return Audit{}, err // danh sách dở mà coi là đủ thì mọi tệp chưa thấy thành "đã mất"
		}
		key := versions[0].Key
		if strings.HasSuffix(key, manifestSuffix) {
			f := known[fileOf(key)]
			if f == nil || !slices.ContainsFunc(versions, func(v s3x.Version) bool { return !v.Deleted }) {
				continue // chỉ còn dấu xoá thì bản kê đã mất, và vòng cuối nói điều đó
			}
			f.manifest = true
			same, err := sameContent(ctx, store, versions)
			if err != nil {
				return Audit{}, err
			}
			if same {
				rep.Orphans += len(versions) - 1
			} else {
				found(key, Tampered, versions[0].ID, "bản kê bị đè hay bị ẩn; phiên bản đầu tiên của nó là bản đúng")
			}
			continue
		}
		f := known[key]
		if f == nil {
			continue
		}
		f.file = true
		at := indexOf(versions, f.version)
		if at < 0 {
			found(key, Missing, "", "phiên bản đã ghi không còn trên kho")
			continue
		}
		rep.Orphans += len(versions) - 1 - at
		if at > 0 {
			why := "bị đè bằng một phiên bản mới hơn"
			if versions[0].Deleted {
				why = "bị ẩn bằng một dấu xoá"
			}
			found(key, Tampered, versions[0].ID, why+"; phiên bản đã ghi vẫn còn")
		}
	}
	for _, f := range files { // theo thứ tự ghi nhận, không theo thứ tự ngẫu nhiên của map
		// Hai câu hỏi riêng, dưới hai tên: tệp mất đã có người xác nhận mà bản kê mất sau đó thì vẫn phải kêu, và ngược lại.
		seen := known[f.Key]
		if !seen.file {
			found(f.Key, Missing, "", "không còn trên kho")
		}
		if !seen.manifest {
			found(manifestKey(f.Key), Missing, "", "bản kê không còn trên kho")
		}
	}
	return rep, nil
}

// problems đổi số chỗ chưa ai xác nhận thành sự cố; cả hai loại đều gấp.
func (left unseen) problems() []lease.Problem {
	var out []lease.Problem
	for _, p := range []struct {
		key, text string
		n         int
	}{
		{"archive-missing", "%d tệp của bản lưu đã mất khỏi kho đối tượng", left.missing},
		{"archive-tampered", "%d tệp của bản lưu đã bị đè hay bị ẩn; bản gốc vẫn tải về được theo phiên bản đã ghi", left.tampered},
	} {
		if p.n > 0 {
			out = append(out, lease.Problem{Key: p.key, Urgent: true, Text: fmt.Sprintf(p.text, p.n) + ". Xem siemctl archive status; xem rồi thì gõ siemctl archive ack"})
		}
	}
	return out
}

// maxCopies là số phiên bản nhiều nhất mà sameContent còn chịu tải về để so.
const maxCopies = 8

// sameContent cho biết mọi phiên bản của một tên có cùng nội dung không. Một phiên bản thì không phải hỏi gì. Mạng đứt đúng lúc kho vừa
// nhận xong thì thư viện S3 gửi lại, và cùng một bản kê có hai phiên bản: không ai phá gì, mà phiên bản thừa nằm đó đủ 12 tháng vì đã bị
// khoá. Có dấu xoá, hay có quá nhiều phiên bản, thì trả false.
func sameContent(ctx context.Context, store Store, versions []s3x.Version) (bool, error) {
	if len(versions) == 1 {
		return !versions[0].Deleted, nil
	}
	if len(versions) > maxCopies || slices.ContainsFunc(versions, func(v s3x.Version) bool { return v.Deleted }) {
		return false, nil
	}
	var first Digest
	for i, v := range versions {
		dctx, cancel := context.WithTimeout(ctx, transferTime(v.Size))
		got, err := digestOf(dctx, store, v.Key, v.ID)
		cancel()
		if err != nil {
			return false, err
		}
		if i == 0 {
			first = got
		} else if got != first {
			return false, nil
		}
	}
	return true, nil
}

// indexOf trả chỗ của phiên bản id trong versions, 0 là mới nhất; -1 khi không có.
func indexOf(versions []s3x.Version, id string) int {
	for i, v := range versions {
		if v.ID == id && !v.Deleted {
			return i
		}
	}
	return -1
}

// byKey gom một dãy phiên bản thành từng nhóm cùng tên, giữ nguyên thứ tự: tên theo thứ tự chữ, trong nhóm thì mới trước cũ
// sau. Chỉ giữ một nhóm trong bộ nhớ, và dùng lại slice đó cho nhóm sau. Lỗi được đưa ra một lần rồi vòng kết thúc; nhóm
// đang gom dở lúc đó bị bỏ, vì có thể còn phiên bản chưa thấy.
func byKey(seq iter.Seq2[s3x.Version, error]) iter.Seq2[[]s3x.Version, error] {
	return func(yield func([]s3x.Version, error) bool) {
		var group []s3x.Version
		for v, err := range seq {
			if err != nil {
				yield(nil, err)
				return
			}
			if len(group) > 0 && group[0].Key != v.Key {
				if !yield(group, nil) {
					return
				}
				group = group[:0]
			}
			group = append(group, v)
		}
		if len(group) > 0 {
			yield(group, nil)
		}
	}
}

// ErrShadowed là lỗi khi bản gốc còn nguyên mà một phiên bản mới hơn, hay một dấu xoá, đang che nó: ai đọc tệp mà không nêu phiên bản thì
// thấy thứ khác. Khôi phục thì không bị ảnh hưởng.
var ErrShadowed = errors.New("a newer version hides the recorded one, which is intact")

// Verify tải đúng phiên bản đã ghi của f, băm nó và so với băm đã ghi; so bản kê đầu tiên với cùng dòng đó; rồi xem có phiên bản nào che
// hai tệp đó không. Không giải mã nên không cần khoá đọc. nil là khớp. Lỗi bọc ErrDamaged hay ErrShadowed là một kết luận về tệp; lỗi
// khác là chưa kiểm được.
func Verify(ctx context.Context, store Store, f RecordedFile) error {
	ctx, cancel := context.WithTimeout(ctx, 2*transferTime(f.Bytes))
	defer cancel()
	got, err := digestOf(ctx, store, f.Key, f.VersionID)
	switch {
	case gone(err):
		return fmt.Errorf("%s: the recorded version is gone: %w", f.Key, ErrDamaged)
	case err != nil:
		return err
	case got != f.SHA256Stored:
		return fmt.Errorf("%s: stored hash is %s, recorded %s: %w", f.Key, got, f.SHA256Stored, ErrDamaged)
	}
	name := manifestKey(f.Key)
	manifests, err := versionsOf(ctx, store, name)
	if err != nil {
		return err
	}
	first := "" // phiên bản đầu tiên, tức phiên bản cuối cùng trong danh sách
	for _, v := range manifests {
		if !v.Deleted {
			first = v.ID
		}
	}
	if first == "" {
		return fmt.Errorf("%s: its manifest is gone: %w", f.Key, ErrDamaged)
	}
	m, err := readManifest(ctx, store, name, first)
	if err != nil {
		return err
	}
	if m == nil || m.VersionID != f.VersionID || m.SHA256Stored != f.SHA256Stored {
		return fmt.Errorf("%s: its manifest does not match what postgres recorded: %w", f.Key, ErrDamaged)
	}

	files, err := versionsOf(ctx, store, f.Key)
	if err != nil {
		return err
	}
	if indexOf(files, f.VersionID) != 0 {
		return fmt.Errorf("%s: %w", f.Key, ErrShadowed)
	}
	if same, err := sameContent(ctx, store, manifests); err != nil {
		return err
	} else if !same {
		return fmt.Errorf("%s: %w", name, ErrShadowed)
	}
	return nil
}

// versionsOf liệt kê mọi phiên bản và dấu xoá của đúng một tên, mới trước cũ sau.
func versionsOf(ctx context.Context, store Store, key string) ([]s3x.Version, error) {
	var out []s3x.Version
	for v, err := range store.Versions(ctx, key) {
		if err != nil {
			return nil, err
		}
		if v.Key == key {
			out = append(out, v)
		}
	}
	return out, nil
}

// gone cho biết lỗi là câu trả lời "không có phiên bản đó" của kho, chứ không phải không hỏi được.
func gone(err error) bool {
	e, ok := errors.AsType[*s3x.Error](err)
	return ok && e.Class() != errclass.Transient && e.Status == 404
}
