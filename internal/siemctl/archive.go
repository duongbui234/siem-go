package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"golang.org/x/sync/errgroup"

	"github.com/duongbui234/siem-go/internal/archive"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/s3x"
)

// `siemctl archive ...`: bản lưu sự kiện ngoài máy (LLD 05 mục 3.10).

const (
	// bucketTimeout là hạn của lần hỏi bucket. Client tự thử lại vài giây khi kho không trả lời; quá hạn này thì
	// người đang ngồi chờ cần một câu trả lời hơn là thêm một lần thử.
	bucketTimeout = 30 * time.Second
	// storeTimeout là hạn của phần chỉ đọc hay ghi vài dòng trong PostgreSQL.
	storeTimeout = 30 * time.Second
)

// runArchive chạy `siemctl archive status|verify|ack`; args là phần đứng sau "archive".
func runArchive(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	if len(args) > 0 {
		switch args[0] {
		case "status":
			return runArchiveStatus(ctx, args[1:], env, out, errOut)
		case "verify":
			return runArchiveVerify(ctx, args[1:], env, out, errOut)
		case "ack":
			return runArchiveAck(ctx, args[1:], env, in, out, errOut)
		}
	}
	return &UsageError{Err: errors.New(usage)}
}

// openArchive nạp cấu hình từ tệp path và env rồi dựng client bằng đúng khoá của jobs. store là nil khi bản lưu chưa bật. Lỗi
// là *UsageError; chưa nối đi đâu.
func openArchive(ctx context.Context, path string, env []string, errOut io.Writer) (config.Archive, *s3x.Client, error) {
	shared, err := config.Load(env, path)
	if err != nil {
		return config.Archive{}, nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	a := shared.Archive
	on, err := a.Enabled()
	if err != nil {
		return a, nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	warnUnknownEnv(ctx, slog.New(slog.NewTextHandler(errOut, nil)), env)
	if !on {
		return a, nil, nil
	}
	store, err := s3x.New(s3x.Config{
		Endpoint: a.Endpoint, Region: a.Region, Bucket: a.Bucket,
		AccessKey: a.AccessKey, SecretKey: a.SecretKey, CAFile: a.CAFile,
	})
	if err != nil {
		return a, nil, &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	return a, store, nil
}

// runArchiveStatus chạy `siemctl archive status`. Kết luận ra out bằng một dòng, lý
// do từ chối là lỗi trả về, để script chỉ cần nhìn mã thoát: 0 khi dùng được hay chưa bật, 1 khi bucket không
// dùng được hoặc không hỏi được nó, 2 khi khai dở mục archive.*.
//
// Lệnh hỏi thẳng kho bằng đúng khoá mà jobs sẽ dùng: dùng khoá khác thì câu "dùng được" không nói gì về jobs. Nó chỉ
// đọc cấu hình bucket, không thử ghi: tệp thử sẽ bị khoá đủ 12 tháng.
//
// Dòng đầu nói về bucket. Có tài khoản quản trị PostgreSQL thì các dòng sau nói đã xuất tới đâu, trễ bao lâu; không có thì
// nói vậy ở errOut, vì phần bucket vẫn đứng riêng được.
func runArchiveStatus(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl archive status")
	path := flags.String("config", "", "path to the YAML config file")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	a, store, err := openArchive(ctx, *path, env, errOut)
	if err != nil {
		return err
	}
	if store == nil {
		_, err := fmt.Fprintln(out, "Bản lưu: chưa bật. Khai mục archive.* trong cấu hình để bật.")
		return err
	}
	bctx, cancel := context.WithTimeout(ctx, bucketTimeout)
	defer cancel()
	checkErr := store.Check(bctx)
	switch {
	case checkErr == nil:
		_, err = fmt.Fprintf(out, "Bản lưu: bucket %s ở %s dùng được: giữ mọi phiên bản, khoá chống xoá ít nhất %d ngày.\n",
			a.Bucket, a.Endpoint, s3x.MinLockDays)
	case errors.Is(checkErr, s3x.ErrUnprotected):
		_, err = fmt.Fprintf(out, "Bản lưu: bucket %s ở %s KHÔNG dùng được.\n", a.Bucket, a.Endpoint)
	default:
		_, err = fmt.Fprintf(out, "Bản lưu: chưa kiểm được bucket %s ở %s.\n", a.Bucket, a.Endpoint)
	}
	// Hạn riêng: kho đối tượng im lặng thì đã dùng hết hạn trên, và đó đúng là lúc cần biết bản lưu đã trễ bao lâu.
	pctx, done := context.WithTimeout(ctx, storeTimeout)
	defer done()
	return errors.Join(checkErr, err, archiveProgress(pctx, env, out, errOut))
}

// archiveProgress in bản lưu đã tới đâu, đọc từ PostgreSQL. ctx phải có hạn.
func archiveProgress(ctx context.Context, env []string, out, errOut io.Writer) error {
	if envVars(env)[config.EnvPostgresAdminDSN] == "" {
		_, err := fmt.Fprintf(errOut, "Chưa đặt %s nên không biết đã xuất tới đâu.\n", config.EnvPostgresAdminDSN)
		return err
	}
	conn, closeConn, err := adminConn(ctx, env, io.Discard) // biến lạ đã được cảnh báo ở trên
	if err != nil {
		return err
	}
	defer closeConn()
	s, err := lease.ReadStatus(ctx, conn, archive.JobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	audited, err := lease.ReadStatus(ctx, conn, archive.AuditJobName)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	findings, err := archive.ReadFindings(ctx, conn)
	if err != nil {
		return err
	}
	total, err := archive.ReadTotals(ctx, conn)
	if err != nil {
		return err
	}
	behind, err := archive.Behind(ctx, conn)
	if err != nil {
		return err
	}
	now := time.Now()
	rep, _ := archive.ReadReport(s)
	awake, err := archive.Awake(ctx, conn, rep, now)
	if err != nil {
		return err
	}
	return errors.Join(printArchive(out, s, total, behind, now, awake), printAudit(out, audited, findings))
}

// printArchive in phần tiến độ của `siemctl archive status`: đã xuất tới giờ nào, cả bản lưu có gì, còn bao nhiêu chưa
// xuất, dải nào đang vướng, và lượt cuối. Độ trễ tính tới now chứ không tới lượt cuối: kho đối tượng chết từ hôm qua thì
// phải thấy một ngày. awake là thời gian siem-go chạy trong lúc trễ; chỉ nó quyết có phải sự cố không.
func printArchive(out io.Writer, s lease.Status, total archive.Totals, behind int64, now time.Time, awake time.Duration) error {
	p := &printer{w: out}
	rep, _ := archive.ReadReport(s)
	if rep.ExportedTo.IsZero() {
		p.printf("Đã xuất tới: chưa biết, chưa lượt nào xuất hết phần đã đối soát\n")
	} else {
		p.printf("Đã xuất tới: %s, trễ %s\n", rep.ExportedTo.UTC().Format(time.RFC3339), max(0, now.Sub(rep.ExportedTo)).Truncate(time.Second))
	}
	p.printf("Trong bản lưu: %d tệp, %d sự kiện, %.1f MB; còn %d sự kiện đã đối soát chưa xuất\n",
		total.Files, total.Rows, float64(total.Bytes)/1e6, behind)
	if rep.MaxBytes > 0 {
		p.printf("Dung lượng: đã dùng %.1f trên %.0f MB, tính mọi phiên bản trong bucket\n", float64(rep.Stored)/1e6, float64(rep.MaxBytes)/1e6)
	}
	for _, h := range rep.Held {
		note := ""
		if h.OldTopic {
			note = "; của topic cũ đã bị xoá, không đối soát lại được nữa"
		}
		p.printf("  partition %d chưa xuất %s: kho thiếu %d sự kiện chưa rõ lý do%s\n", h.Partition, h.Range, h.Missing, note)
	}
	for _, problem := range archive.Problems(rep, now, awake) {
		p.printf("  SỰ CỐ: %s\n", problem.Text)
	}
	p.printf("Xuất: %s\n", describeJob(s))
	return p.err
}

// printAudit in kết quả lượt soát gần nhất: bao nhiêu tệp, rồi các chỗ lệch. Con số tới từ lượt soát, còn danh sách đọc thẳng từ bảng:
// vừa ack xong thì status phải thấy ngay.
func printAudit(out io.Writer, s lease.Status, findings []archive.Finding) error {
	p := &printer{w: out}
	p.printf("Soát: %s\n", describeJob(s))
	if rep, ok := archive.ReadAudit(s); ok {
		p.printf("  %d tệp, %d đã mất, %d bị đè hay bị ẩn, %d phiên bản mồ côi (vô hại)\n", rep.Files, rep.Missing, rep.Tampered, rep.Orphans)
	}
	if len(findings) == 0 {
		return p.err
	}
	if n := len(unacked(findings)); n > 0 {
		p.printf("%d chỗ lệch, %d chưa ai xác nhận; xem rồi thì gõ: siemctl archive ack\n", len(findings), n)
	} else {
		p.printf("%d chỗ lệch, đều đã có người xác nhận\n", len(findings))
	}
	p.findings(findings)
	return p.err
}

// shownFindings là số chỗ lệch được in tên; nhiều hơn thì chỉ nói còn bao nhiêu.
const shownFindings = 20

// findings in các chỗ lệch, mỗi chỗ một dòng. Tên và lý do do jobs ghi, nên đi qua visible: chiếm được jobs không được điều khiển
// terminal của người đang điều tra chính nó.
func (p *printer) findings(fs []archive.Finding) {
	for _, f := range fs[:min(len(fs), shownFindings)] {
		seen := ""
		if !f.AckedAt.IsZero() {
			seen = " (đã xem)"
		}
		p.printf("  %s: %s%s\n", visible(f.Key), visible(f.Why), seen)
	}
	if more := len(fs) - shownFindings; more > 0 {
		p.printf("  và %d chỗ nữa\n", more)
	}
}

// unacked trả phần chưa ai xác nhận của fs, theo thứ tự cũ; không đụng fs.
func unacked(fs []archive.Finding) []archive.Finding {
	var out []archive.Finding
	for _, f := range fs {
		if f.AckedAt.IsZero() {
			out = append(out, f)
		}
	}
	return out
}

// runArchiveAck chạy `siemctl archive ack`: in những chỗ bản lưu bị phá mà chưa ai xác nhận, đòi gõ lại con số, ghi lại rằng đã xem, rồi
// nhờ jobs soát lại ngay (ADR-0045). Chỉ đóng đúng những chỗ đã đọc lên lúc in danh sách. Chỉ cần PostgreSQL, bằng tài khoản quản trị.
//
// Soát lại ngay vì chờ lượt định kỳ thì sự cố cũ còn mở tới 24 giờ, và một chỗ phá mới trong lúc đó chỉ nối vào sự cố cũ, không có tin.
// Không soát lại được thì trả lỗi, mã 1, nhưng lời xác nhận đã được ghi.
//
// Không có cờ để trả lời thay: xác nhận nghĩa là có một người đã đọc danh sách.
func runArchiveAck(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	if err := parseFlags(newFlags("siemctl archive ack"), args, 0); err != nil {
		return err
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	all, err := archive.ReadFindings(ctx, conn)
	if err != nil {
		return err
	}
	p, seen := &printer{w: out}, unacked(all)
	if len(seen) == 0 {
		p.printf("Không có chỗ lệch nào chưa xác nhận.\n")
		return p.err
	}
	p.printf("%d chỗ lệch chưa ai xác nhận:\n", len(seen))
	p.findings(seen)
	if p.err != nil {
		return p.err // danh sách không tới được người đọc thì không hỏi gì
	}
	if !in.Terminal {
		return &UsageError{Err: fmt.Errorf("the number of findings must be typed at a terminal: %w", errNotConfirmed)}
	}
	_, _ = fmt.Fprint(errOut, "Gõ lại số chỗ lệch để xác nhận: ")
	answer, err := in.line(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotConfirmed, err)
	}
	if answer != strconv.Itoa(len(seen)) {
		return fmt.Errorf("answer %q is not %d: %w", visible(answer), len(seen), errNotConfirmed)
	}
	var n int64
	err = audited(ctx, conn, env, "archive.ack", "", func(tx pgx.Tx, e *audit.Entry) (err error) {
		if n, err = archive.Ack(ctx, tx, seen); err != nil {
			return err
		}
		if n == 0 {
			return audit.ErrNoChange // người khác vừa xác nhận đúng những chỗ này
		}
		e.Detail = map[string]int64{"findings": n}
		return nil
	})
	if err != nil {
		return err
	}
	p.printf("Đã xác nhận %d chỗ.\n", n)
	_, _ = fmt.Fprintln(errOut, "Đang nhờ jobs soát lại…")
	if _, err := lease.Do(ctx, conn, archive.AuditJobName, struct{}{}); err != nil {
		return errors.Join(p.err, fmt.Errorf("the findings are acknowledged, but the archive was not audited again, so new damage may be unseen until the next audit: %w", err))
	}
	if all, err = archive.ReadFindings(ctx, conn); err != nil {
		return errors.Join(p.err, err)
	}
	if fresh := unacked(all); len(fresh) > 0 {
		p.printf("Soát xong: %d chỗ lệch MỚI, chưa ai xác nhận:\n", len(fresh))
		p.findings(fresh)
		return p.err
	}
	p.printf("Soát xong: không có chỗ lệch nào mới.\n")
	return p.err
}

// runArchiveVerify chạy `siemctl archive verify`: tải đúng phiên bản đã ghi của một tệp, hay của tất cả, băm lại và so. Không
// giải mã nên không cần khoá đọc. Tệp nào lệch thì in ra một dòng; mã thoát là 1 khi có tệp lệch hay có tệp chưa kiểm được,
// vì "không kiểm được" không phải là "đạt".
//
// Kiểm tất cả là tải cả bản lưu về, nên chỉ làm khi được nói rõ bằng -all.
func runArchiveVerify(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl archive verify")
	path := flags.String("config", "", "path to the YAML config file")
	all := flags.Bool("all", false, "download and check every archived file")
	if err := parseFlags(flags, args, 1); err != nil {
		return err
	}
	if (flags.NArg() == 1) == *all {
		return &UsageError{Err: fmt.Errorf("give exactly one file name or -all; %s", usage)}
	}
	_, store, err := openArchive(ctx, *path, env, errOut)
	if err != nil {
		return err
	}
	if store == nil {
		return &UsageError{Err: errors.New("the archive is not configured (archive.*)")}
	}
	conn, closeConn, err := adminConn(ctx, env, io.Discard) // biến lạ đã được cảnh báo ở trên
	if err != nil {
		return err
	}
	defer closeConn()
	files, err := archive.Recorded(ctx, conn, time.Time{})
	if err != nil {
		return err
	}
	if !*all {
		files = slices.DeleteFunc(files, func(f archive.RecordedFile) bool { return f.Key != flags.Arg(0) })
		if len(files) == 0 {
			return fmt.Errorf("no archived file is recorded under the name %q", flags.Arg(0))
		}
	}
	return verifyFiles(ctx, store, files, out)
}

// verifyAtOnce là số tệp tải cùng lúc.
const verifyAtOnce = 4

// verifyFiles kiểm các tệp, vài tệp cùng lúc, và in kết quả. Tệp lệch không làm dừng các tệp sau; không hỏi được kho thì
// dừng, vì tệp sau cũng sẽ như vậy.
func verifyFiles(ctx context.Context, store archive.Store, files []archive.RecordedFile, out io.Writer) error {
	var (
		mu             sync.Mutex // bảo vệ ba biến dưới
		p              = &printer{w: out}
		checked, broke int
	)
	g, ctx := errgroup.WithContext(ctx)
	g.SetLimit(verifyAtOnce)
	for _, f := range files {
		if ctx.Err() != nil {
			break
		}
		g.Go(func() error {
			err := archive.Verify(ctx, store, f)
			if err != nil && !errors.Is(err, archive.ErrDamaged) && !errors.Is(err, archive.ErrShadowed) {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			checked++
			if err != nil {
				broke++
				p.printf("LỆCH %v\n", err)
			}
			return nil
		})
	}
	err := g.Wait()
	p.printf("Đã kiểm %d trên %d tệp, %d lệch.\n", checked, len(files), broke)
	if err != nil {
		return errors.Join(p.err, fmt.Errorf("could not check every file: %w", err))
	}
	if broke > 0 {
		return errors.Join(p.err, fmt.Errorf("%d archived file(s) do not match what was recorded", broke))
	}
	return p.err
}
