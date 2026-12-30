package siemctl

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/duongbui234/siem-go/internal/monitor"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// healthWithin là quãng mà cột log hỏng nhìn lại.
const healthWithin = 24 * time.Hour

// brokenKinds nói loại hỏng cho người đọc; khoá là cột parse_error của kho.
var brokenKinds = map[string]string{
	"syntax": "parser không đọc được", "no_parser": "không có parser", "timeout": "parser quá lâu", "too_big": "quá to", "split_limit": "tách quá trần", "unknown_source": "nguồn chưa khai", "envelope": "phần vỏ hỏng",
}

// sourceHealth chạy `siemctl source health [-config path]`: mỗi nguồn im bao lâu, ngưỡng bao nhiêu, gửi hỏng bao nhiêu, bao nhiêu dòng đọc được mà chưa có lớp OCSF, và định dạng của nó có đổi không. Hỏi PostgreSQL bằng tài khoản quản trị và ClickHouse bằng tài khoản chỉ đọc.
func sourceHealth(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl source health")
	path := flags.String("config", "", "path to the YAML config file")
	if err := parseFlags(flags, args, 0); err != nil {
		return err
	}
	cfg, err := loadReaderConfig(env, *path)
	if err != nil {
		return &UsageError{Err: err}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	watched, err := source.NewStore(conn, nil).Watched(ctx)
	if err != nil {
		return err
	}
	declared := make([]monitor.Source, len(watched))
	for i, s := range watched {
		declared[i] = monitor.Source(s)
	}
	sources, err := monitor.ReadSources(ctx, conn, declared)
	if err != nil {
		return err
	}
	client, err := chquery.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	broken, err := storage.NewEvents(client).SourceErrors(ctx, healthWithin)
	if err != nil {
		return err
	}
	formats, err := monitor.ReadFormats(ctx, conn)
	if err != nil {
		return err
	}
	return printSourceHealth(out, sources, broken, formats, time.Now())
}

// printSourceHealth in bảng, rồi lệnh đổi ngưỡng cho nguồn nào đang bị canh quá chặt. Lỗi trả về là lỗi ghi ra out.
func printSourceHealth(out io.Writer, sources []monitor.SourceHealth, broken map[string]storage.SourceErrors, formats map[string]monitor.FormatStatus, now time.Time) error {
	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(w, "NGUỒN\tLẦN CUỐI\tIM DÀI NHẤT 7 NGÀY\tNGƯỠNG\tHỎNG 24 GIỜ\tCHƯA CÓ LỚP 24 GIỜ\tĐỊNH DẠNG")
	for _, s := range sources {
		last, longest, after := "chưa gửi lần nào", "-", "không canh"
		if s.Last != nil {
			last, longest = ago(now.Sub(*s.Last)), ago(s.Longest)
		}
		switch {
		case !s.Active:
			after = "đã thu hồi"
		case s.SilentAfter != nil:
			after = ago(*s.SilentAfter)
		}
		b := broken[s.ID]
		bad := fmt.Sprintf("%d/%d", b.Broken, b.Events)
		if b.Broken > 0 {
			kind := brokenKinds[b.Kind]
			if kind == "" {
				kind = cell(b.Kind)
			}
			bad += " (" + share(b.Broken, b.Events) + ", " + kind + ")"
		}
		// Chưa có lớp không phải lỗi (ADR-0050): cột riêng, không có loại.
		unclassed := fmt.Sprintf("%d/%d", b.NoClass, b.Events)
		if b.NoClass > 0 {
			unclassed += " (" + share(b.NoClass, b.Events) + ")"
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", s.ID, last, longest, after, bad, unclassed, cell(cmp.Or(formats[s.ID].Label, "-")))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, s := range sources {
		if d := s.Suggest(); d > 0 && s.Active {
			if _, err := fmt.Fprintf(out, "Gợi ý: siemctl source update %s -silent-after %s, vì nó từng im %s\n", s.ID, monitor.Span(d), ago(s.Longest)); err != nil {
				return err
			}
		}
	}
	return nil
}

// share viết part trên whole theo phần trăm, một chữ số lẻ, dấu phẩy thập phân. Người gọi bảo đảm whole khác 0.
func share(part, whole uint64) string {
	return strings.Replace(fmt.Sprintf("%.1f%%", 100*float64(part)/float64(whole)), ".", ",", 1)
}

// ago viết một khoảng thời gian bằng một đơn vị, tròn xuống: bảng này để liếc, không để tính.
func ago(d time.Duration) string {
	switch {
	case d < time.Minute:
		return fmt.Sprintf("%d giây", max(0, int(d.Seconds())))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d phút", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%d giờ", int(d.Hours()))
	}
	return fmt.Sprintf("%d ngày", int(d.Hours()/24))
}
