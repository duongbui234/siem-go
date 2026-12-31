package app

import (
	"context"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/duongbui234/siem-go/internal/api"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/auth"
	"github.com/duongbui234/siem-go/internal/detect"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/platform/install"
	"github.com/duongbui234/siem-go/internal/reconcile"
	"github.com/duongbui234/siem-go/internal/recovery"
	"github.com/duongbui234/siem-go/internal/source"
)

// Số của trang /health (LLD 09 mục 3.10). api không import lease, monitor hay reconcile (F-01), nên phần đọc và đổi kiểu
// nằm ở đây. Chỉ đọc PostgreSQL, bằng siem_api: trang này phải lên được khi kho và Kafka chết.

var _ api.HealthStore = healthReader{}

// healthReader cài api.HealthStore trên pool siem_api. oidc là bản cài đăng nhập qua nhà cung cấp: lúc đó trang kể thêm
// khoá của người chưa nối. events là cấu hình đã khai kho đối tượng cho bản lưu sự kiện. Dùng đồng thời được.
type healthReader struct {
	db     *pgxpool.Pool
	oidc   bool
	events bool
}

// backup đọc hai nơi chép ra ngoài máy: của PostgreSQL thì hỏi nó, của sự kiện thì theo cấu hình.
func (h healthReader) backup(ctx context.Context) (install.BackupPlaces, error) {
	database, err := recovery.Archiving(ctx, h.db)
	return install.BackupPlaces{Database: database, Events: h.events}, err
}

// Todo cài api.HealthStore: những số mà trang việc cần làm xét.
func (h healthReader) Todo(ctx context.Context) (api.TodoFacts, error) {
	var none api.TodoFacts
	backup, err := h.backup(ctx)
	if err != nil {
		return none, err
	}
	sources, err := h.sources(ctx)
	if err != nil {
		return none, err
	}
	lists, err := lookup.NewStore(h.db, nil).FeedStates(ctx)
	if err != nil {
		return none, err
	}
	idle, fromLibrary, err := detect.CountRules(ctx, h.db, api.SigmaPrefix)
	if err != nil {
		return none, err
	}
	out := api.TodoFacts{Backup: backup, Sources: sources, IdleRules: idle, FromLibrary: fromLibrary}
	for _, l := range lists {
		if l.Enabled {
			out.Lists++
		}
	}
	return out, nil
}

// Health cài api.HealthStore. Vài câu đọc rời nhau, không chung giao dịch: trang chỉ hiển thị, lệch nhau một nhịp thì
// lần tải sau đúng. Một câu hỏng thì cả trang hỏng, vì trang thiếu phần mà không nói sẽ trông như khoẻ.
func (h healthReader) Health(ctx context.Context) (api.HealthSnapshot, error) {
	var none api.HealthSnapshot
	jobs, err := lease.ReadAll(ctx, h.db)
	if err != nil {
		return none, err
	}
	issues, err := monitor.Open(ctx, h.db)
	if err != nil {
		return none, err
	}
	sources, err := h.sources(ctx)
	if err != nil {
		return none, err
	}
	rules, err := detect.ReadHealth(ctx, h.db)
	if err != nil {
		return none, err
	}
	certs, err := monitor.ReadCerts(ctx, h.db)
	if err != nil {
		return none, err
	}
	backup, err := h.backup(ctx)
	if err != nil {
		return none, err
	}
	out := api.HealthSnapshot{
		Backup:  backup,
		At:      time.Now(),
		Certs:   healthCerts(certs),
		Watch:   healthJob(monitor.JobName, jobs),
		Store:   healthJob(monitor.DiskJobName, jobs),
		Broker:  healthJob(monitor.StoreJobName, jobs),
		Queue:   healthJob(monitor.QueueJobName, jobs),
		Sources: sources, Rules: rules,
	}
	out.Reconcile = healthJob(reconcile.JobName, jobs)
	out.AuditExport = healthJob(audit.ExportJobName, jobs)
	out.RetroJob = healthJob(detect.RetroJobName, jobs)
	if report, ok := lease.ReportOf[detect.RetroReport](jobs[detect.RetroJobName]); ok {
		out.Retro = healthRetro(report)
	}
	out.FirstSeenJob = healthJob(detect.FirstSeenJobName, jobs)
	if r, ok := lease.ReportOf[detect.FirstSeenReport](jobs[detect.FirstSeenJobName]); ok {
		out.FirstSeen = &api.HealthFirstSeen{
			Mark: r.Mark, Started: r.Started, BackfillBefore: r.BackfillBefore, BackfillDone: r.BackfillDone, Full: r.Full,
		}
	}
	if c, ok := lease.ReportOf[audit.ExportReport](jobs[audit.ExportJobName]); ok {
		out.AuditCopy = &api.HealthAuditCopy{Seq: c.Seq, Waiting: c.Waiting, Oldest: c.Oldest, Stopped: c.Stopped, Place: string(c.Place)}
	}
	if h.oidc {
		keys, err := auth.NewStore(h.db).UnlinkedKeys(ctx)
		if err != nil {
			return none, err
		}
		for _, k := range keys {
			out.UnlinkedKeys = append(out.UnlinkedKeys, api.HealthKey{Owner: k.Owner, Name: k.Name, Expires: k.ExpiresAt})
		}
	}
	for _, i := range issues {
		out.Issues = append(out.Issues, api.HealthIssue{Key: i.Key, Summary: i.Summary, Urgent: i.Urgent, OpenedAt: i.OpenedAt})
	}
	for _, name := range slices.Sorted(maps.Keys(jobs)) {
		out.Jobs = append(out.Jobs, healthJob(name, jobs))
	}
	if queues, ok := lease.ReportOf[map[string]monitor.QueueReport](jobs[monitor.QueueJobName]); ok {
		for _, name := range slices.Sorted(maps.Keys(queues)) {
			q := queues[name]
			out.Queues = append(out.Queues, api.HealthQueue{
				Name: name, Measured: q.Measured, Ratio: q.Ratio, Stopped: q.Stopped, StopIn: q.StopIn,
			})
		}
	}
	if through, ok := lease.ReportOf[monitor.StoreReport](jobs[monitor.StoreJobName]); ok {
		out.Through = through.Through
	}
	if d, ok := lease.ReportOf[monitor.DiskReport](jobs[monitor.DiskJobName]); ok && d.Size+d.Free > 0 {
		out.Disk = &api.HealthDisk{Size: d.Size, Free: d.Free, Days: d.Days, PerDay: d.PerDay, KafkaFree: d.KafkaFree}
	}
	if report, ok := reconcile.ReadReport(jobs[reconcile.JobName]); ok {
		verified, err := h.verified(ctx, report.TopicID)
		if err != nil {
			return none, err
		}
		out.Reconciled = &api.HealthReconcile{
			Missing: report.Missing, Excused: report.Excused, CheckedTo: report.CheckedTo, Verified: verified,
		}
	}
	return out, nil
}

// verified trả giờ mà mọi partition của topic đang dùng đã khớp tới, zero khi có partition chưa đuổi kịp hay chưa đối
// soát gì. Phần của topic đã bỏ không tính.
func (h healthReader) verified(ctx context.Context, topic uuid.UUID) (time.Time, error) {
	all, err := reconcile.ReadVerified(ctx, h.db)
	if err != nil {
		return time.Time{}, err
	}
	var (
		oldest time.Time
		seen   bool
	)
	for _, v := range all {
		if v.TopicID != topic {
			continue
		}
		if !seen || v.At.Before(oldest) {
			oldest, seen = v.At, true
		}
	}
	return oldest, nil
}

// sources trả mọi nguồn cùng lần gửi cuối và quãng im dài nhất mà source-check đã ghi.
func (h healthReader) sources(ctx context.Context) ([]api.HealthSource, error) {
	watched, err := source.NewStore(h.db, nil).Watched(ctx)
	if err != nil {
		return nil, err
	}
	in := make([]monitor.Source, len(watched))
	for i, w := range watched {
		in[i] = monitor.Source(w)
	}
	seen, err := monitor.ReadSources(ctx, h.db, in)
	if err != nil {
		return nil, err
	}
	out := make([]api.HealthSource, len(seen))
	for i, s := range seen {
		out[i] = api.HealthSource{ID: s.ID, LastSeen: s.Last, Longest: s.Longest}
		// Nguồn không còn danh tính nào dùng được thì đã cho nghỉ: im là đúng, không đặt ngưỡng.
		if s.Active && s.SilentAfter != nil {
			out[i].SilentAfter = *s.SilentAfter
		}
	}
	return out, nil
}

// healthCerts gộp các dòng của cùng một cổng thành một ô: hạn sớm nhất, tuổi của lượt ghi mới nhất, và chỗ hỏng của
// từng tiến trình. rows đã xếp theo cổng, như monitor.ReadCerts trả.
func healthCerts(rows []monitor.CertState) []api.HealthCert {
	var out []api.HealthCert
	for _, r := range rows {
		if len(out) == 0 || out[len(out)-1].Port != string(r.Port) {
			out = append(out, api.HealthCert{Port: string(r.Port), NotAfter: r.NotAfter, Left: r.Left, Age: r.Age})
		}
		c := &out[len(out)-1]
		if r.NotAfter.Before(c.NotAfter) {
			c.NotAfter, c.Left = r.NotAfter, r.Left
		}
		c.Age = min(c.Age, r.Age)
		if r.Problem != "" {
			if c.Problem != "" {
				c.Problem += "; "
			}
			c.Problem += r.Instance + ": " + r.Problem
		}
	}
	return out
}

// healthRetro đổi báo cáo của việc dò lùi thành kiểu của api.
func healthRetro(report detect.RetroReport) []api.HealthRetro {
	out := make([]api.HealthRetro, len(report.Lists))
	for i, p := range report.Lists {
		out[i] = api.HealthRetro{Table: p.Table, Waiting: p.Waiting}
		if rule, day, ok := p.At(); ok {
			out[i].Rule, out[i].Rules, out[i].Day, out[i].Days = rule, p.Rules, day, detect.RetroDays
		}
	}
	return out
}

// healthJob đổi trạng thái việc name thành kiểu của api; việc chưa từng đăng ký thì mọi trường là zero, tức "chưa có".
func healthJob(name string, jobs map[string]lease.Status) api.HealthJob {
	s := jobs[name]
	return api.HealthJob{
		Name: name, Period: s.Period, Age: s.Age, LastOK: s.LastOK, LastError: s.LastError, Running: s.Running, Crashes: s.Crashes,
	}
}
