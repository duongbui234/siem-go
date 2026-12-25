package archive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"time"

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
	// shownFindings là số tệp lệch ghi tên trong báo cáo.
	shownFindings = 20
)

// AuditJob trả việc soát để đưa cho vòng việc nền.
func (a *Archiver) AuditJob() lease.Job {
	return lease.Job{Name: AuditJobName, Period: auditEvery, Retry: auditRetry, Run: a.audit}
}

// Audit là kết quả một lượt soát, lưu trong job_state để siemctl in.
type Audit struct {
	Files int `json:"files"` // số tệp đã ghi nhận được soát
	// Orphans là số phiên bản không bản kê nào trỏ tới, do một lần xuất chết giữa chừng để lại. Không phải sự cố.
	Orphans  int       `json:"orphans"`
	Missing  int       `json:"missing"`            // tệp mà phiên bản đã ghi, hay bản kê, không còn
	Tampered int       `json:"tampered"`           // tệp bị đè hay bị ẩn; bản gốc vẫn tải về được
	Findings []Finding `json:"findings,omitempty"` // tối đa shownFindings tệp đầu trong hai loại trên
}

// Finding là một tệp lệch.
type Finding struct {
	Key string `json:"key"`
	Why string `json:"why"`
}

// ReadAudit lấy kết quả soát tốt gần nhất ra khỏi trạng thái việc; ok = false khi chưa có lượt nào.
func ReadAudit(s lease.Status) (rep Audit, ok bool) {
	if s.LastOK.IsZero() || len(s.Report) == 0 || json.Unmarshal(s.Report, &rep) != nil {
		return Audit{}, false
	}
	return rep, true
}

// audit là một lượt soát. Đọc PostgreSQL trước rồi mới liệt kê kho đối tượng, nên tệp nào trong đó cũng phải có mặt trong danh
// sách; tệp đang được xuất đúng lúc này thì chưa có trong đó và không bị xét.
func (a *Archiver) audit(ctx context.Context, _ *lease.Held) (lease.Outcome, error) {
	files, err := Recorded(ctx, a.cfg.DB, time.Now().Add(-auditFor))
	if err != nil {
		return lease.Outcome{}, err
	}
	rep, err := Compare(ctx, a.cfg.Store, files)
	if err != nil {
		return lease.Outcome{}, err
	}
	for _, f := range rep.Findings {
		a.cfg.Log.ErrorContext(ctx, "an archived file is not as it was written", logging.KeyFile, f.Key, logging.KeyReason, f.Why)
	}
	return lease.Outcome{Report: rep, Problems: rep.problems()}, nil
}

// Compare liệt kê mọi phiên bản trên kho đối tượng và so với những tệp đã ghi nhận. Danh sách đứt giữa chừng là lỗi, không phải kết
// luận.
//
// Nó không tải tệp nào: nội dung của một phiên bản không đổi được, chỉ có thể có thêm phiên bản mới. Kho giữ sai byte thì
// `siemctl archive verify` và bài khôi phục hằng tuần thấy.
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
	found := func(key, why string) {
		if len(rep.Findings) < shownFindings {
			rep.Findings = append(rep.Findings, Finding{Key: key, Why: why})
		}
	}

	ctx, cancel := context.WithTimeout(ctx, auditTimeout)
	defer cancel()
	for versions, err := range byKey(store.Versions(ctx, Prefix)) {
		if err != nil {
			return Audit{}, err // danh sách dở mà coi là đủ thì mọi tệp chưa thấy thành "đã mất"
		}
		key := versions[0].Key
		if strings.HasSuffix(key, manifestSuffix) {
			if f := known[fileOf(key)]; f != nil {
				f.manifest = true
				if len(versions) > 1 {
					rep.Tampered++
					found(key, "bản kê bị đè hay bị ẩn; phiên bản đầu tiên của nó là bản đúng")
				}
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
			rep.Missing++
			found(key, "phiên bản đã ghi không còn trên kho")
			continue
		}
		rep.Orphans += len(versions) - 1 - at
		if at > 0 {
			rep.Tampered++
			why := "bị đè bằng một phiên bản mới hơn"
			if versions[0].Deleted {
				why = "bị ẩn bằng một dấu xoá"
			}
			found(key, why+"; phiên bản đã ghi vẫn còn")
		}
	}
	for _, f := range files { // theo thứ tự ghi nhận, không theo thứ tự ngẫu nhiên của map
		switch seen := known[f.Key]; {
		case !seen.file:
			rep.Missing++
			found(f.Key, "không còn trên kho")
		case !seen.manifest:
			rep.Missing++
			found(f.Key, "bản kê của nó không còn trên kho")
		}
	}
	return rep, nil
}

// problems đổi kết quả soát thành sự cố; cả hai loại đều gấp.
func (rep Audit) problems() []lease.Problem {
	var out []lease.Problem
	for _, p := range []struct {
		key, text string
		n         int
	}{
		{"archive-missing", "%d tệp của bản lưu đã mất khỏi kho đối tượng", rep.Missing},
		{"archive-tampered", "%d tệp của bản lưu đã bị đè hay bị ẩn; bản gốc vẫn tải về được theo phiên bản đã ghi", rep.Tampered},
	} {
		if p.n > 0 {
			out = append(out, lease.Problem{Key: p.key, Urgent: true, Text: fmt.Sprintf(p.text, p.n) + ". Xem siemctl archive status"})
		}
	}
	return out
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

// Verify tải đúng phiên bản đã ghi của f, băm nó và so với băm đã ghi; rồi so bản kê đầu tiên với cùng dòng đó. Không giải
// mã nên không cần khoá đọc. nil là khớp. Lỗi bọc ErrDamaged là một kết luận về tệp; lỗi khác là chưa kiểm được.
func Verify(ctx context.Context, store Store, f RecordedFile) error {
	ctx, cancel := context.WithTimeout(ctx, 2*transferTime(f.Bytes))
	defer cancel()
	got, err := digestOf(ctx, store, f.Key, f.VersionID)
	switch {
	case gone(err):
		return fmt.Errorf("%s: phiên bản đã ghi không còn trên kho: %w", f.Key, ErrDamaged)
	case err != nil:
		return err
	case got != f.SHA256Stored:
		return fmt.Errorf("%s: băm là %s, đã ghi %s: %w", f.Key, got, f.SHA256Stored, ErrDamaged)
	}
	name := manifestKey(f.Key)
	first := ""
	for v, err := range store.Versions(ctx, name) {
		if err != nil {
			return err
		}
		if v.Key == name && !v.Deleted {
			first = v.ID
		}
	}
	if first == "" {
		return fmt.Errorf("%s: bản kê không còn trên kho: %w", f.Key, ErrDamaged)
	}
	m, err := readManifest(ctx, store, name, first)
	if err != nil {
		return err
	}
	if m == nil || m.VersionID != f.VersionID || m.SHA256Stored != f.SHA256Stored {
		return fmt.Errorf("%s: bản kê không khớp thứ đã ghi trong PostgreSQL: %w", f.Key, ErrDamaged)
	}
	return nil
}

// gone cho biết lỗi là câu trả lời "không có phiên bản đó" của kho, chứ không phải không hỏi được.
func gone(err error) bool {
	e, ok := errors.AsType[*s3x.Error](err)
	return ok && e.Class() != errclass.Transient && e.Status == 404
}
