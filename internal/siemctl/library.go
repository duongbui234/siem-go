package siemctl

import (
	"cmp"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/sigma"
)

// loadLibrary dịch kho Sigma đi kèm binary.
func loadLibrary() (*sigma.Catalog, error) {
	sources, err := sigma.Builtin()
	if err != nil {
		return nil, fmt.Errorf("sigma log sources: %w", err)
	}
	return sigma.Load(content.Sigma, sources)
}

// reportLibrary chạy `siemctl content report` (make content-report): dịch cả kho đi kèm và in theo từng loại log số dịch
// được trên tổng, lý do bỏ, tổng trên mọi tệp, số luật tên trường chưa kiểm, và số luật đã kêu trên mẫu thật (từ
// verified.yaml). Không nối vào kho nào, không cần mạng.
func reportLibrary(out io.Writer) error {
	catalog, err := loadLibrary()
	if err != nil {
		return err
	}
	return printLibraryReport(out, catalog.Report())
}

// printLibraryReport in báo cáo r. Chữ lấy từ tệp luật đi qua cell, để không ký tự nào điều khiển được terminal (T-42).
func printLibraryReport(out io.Writer, r sigma.Report) error {
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "SigmaHQ %s (%s)\n\n", cell(r.Release), cell(r.Commit))
	_, _ = fmt.Fprintln(w, "LOẠI LOG\tDỊCH ĐƯỢC\tLÝ DO BỎ")
	for _, s := range r.Sources {
		_, _ = fmt.Fprintf(w, "%s\t%d trên %d\t%s\n", cell(s.LogSource), s.Translated, s.Total, reasonList(s.Reasons, " "))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	skipped := r.Files - r.Translated
	_, _ = fmt.Fprintf(out, "\ndịch được %d trên %d luật thuộc loại log đã có parser (%s)\n", r.KnownTranslated, r.Known,
		percent(r.KnownTranslated, r.Known))
	_, _ = fmt.Fprintf(out, "cả kho: %d tệp luật, dịch được %d, bỏ %d\n", r.Files, r.Translated, skipped)
	_, _ = fmt.Fprintf(w, "  %s\n", strings.ReplaceAll(reasonList(r.Reasons, "\n  "), "=", "\t"))
	if err := w.Flush(); err != nil {
		return err
	}
	_, _ = fmt.Fprintf(out, "%d luật dịch được có tên trường máy không kiểm được (kênh Windows qua thẳng): tên sai thì "+
		"luật không bao giờ kêu\n", r.Passthrough)
	if r.Tried == 0 {
		_, err := fmt.Fprintln(out, "kêu đúng trên mẫu thật của SigmaHQ: chưa đo (make sigma-verify-update)")
		return err
	}
	_, err := fmt.Fprintf(out, "kêu đúng trên mẫu thật của SigmaHQ: %d trên %d luật đã dịch có mẫu (%s)\n", r.Verified, r.Tried,
		percent(r.Verified, r.Tried))
	return err
}

// reasonList viết các lý do bỏ dạng "mã=số", nhiều nhất đứng đầu, cách nhau bằng sep.
func reasonList(reasons map[sigma.Reason]int, sep string) string {
	keys := slices.Collect(maps.Keys(reasons))
	slices.SortFunc(keys, func(a, b sigma.Reason) int {
		return cmp.Or(cmp.Compare(reasons[b], reasons[a]), cmp.Compare(a, b))
	})
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = string(k) + "=" + strconv.Itoa(reasons[k])
	}
	return strings.Join(parts, sep)
}

// percent viết n trên total thành phần trăm một chữ số sau dấu phẩy, làm tròn xuống để không bao giờ báo đạt ngưỡng khi
// chưa đạt. total bằng 0 là "0%".
func percent(n, total int) string {
	if total == 0 {
		return "0%"
	}
	tenths := n * 1000 / total
	return strconv.Itoa(tenths/10) + "." + strconv.Itoa(tenths%10) + "%"
}
