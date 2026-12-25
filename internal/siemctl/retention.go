package siemctl

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/duongbui234/siem-go/internal/lease"
	"github.com/duongbui234/siem-go/internal/retention"
	"github.com/duongbui234/siem-go/internal/source"
	"github.com/duongbui234/siem-go/internal/storage"
	"github.com/duongbui234/siem-go/internal/storage/chquery"
)

// `siemctl retention show|set`: xem và đổi hạn giữ log (LLD 05 mục 3.13).

// errNotConfirmed là lệnh rút ngắn mà không có lời xác nhận đúng; chưa ghi gì.
var errNotConfirmed = errors.New("not confirmed, nothing was changed")

// retentionSet là một lệnh `siemctl retention set` đã phân tích xong, chưa chạm kho.
type retentionSet struct {
	class, days int
	confirm     *int // số ngày gõ sau -confirm; nil là không gõ cờ
}

// parseRetentionSet đọc phần đứng sau `siemctl retention set`. Mọi lỗi là dùng sai, trả trước khi mở kết
// nối nào, kể cả lớp hay số ngày mà bảng sẽ từ chối. -confirm khác số ngày thì từ chối ngay dù đang kéo
// dài: hai con số người gõ không khớp nhau, và không biết con nào đúng.
func parseRetentionSet(args []string) (retentionSet, error) {
	if len(args) < 2 {
		return retentionSet{}, fmt.Errorf("retention set needs a class and a number of days; %s", usage)
	}
	var cmd retentionSet
	var err error
	if cmd.class, err = strconv.Atoi(args[0]); err != nil {
		return retentionSet{}, fmt.Errorf("invalid class %q; %s", args[0], usage)
	}
	if cmd.days, err = strconv.Atoi(args[1]); err != nil {
		return retentionSet{}, fmt.Errorf("invalid number of days %q; %s", args[1], usage)
	}
	flags := flag.NewFlagSet("siemctl retention set", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	confirm := flags.Int("confirm", 0, "the new number of days again, required to shorten without a terminal")
	if err := flags.Parse(args[2:]); err != nil {
		return retentionSet{}, fmt.Errorf("%w; %s", err, usage)
	}
	if flags.NArg() > 0 {
		return retentionSet{}, fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)
	}
	// Visit chỉ đi qua cờ người dùng đã gõ, nên phân biệt được "-confirm 0" với không gõ gì.
	flags.Visit(func(*flag.Flag) { cmd.confirm = confirm })
	if err := source.CheckRetention(cmd.class, cmd.days); err != nil {
		return retentionSet{}, err
	}
	if cmd.confirm != nil && *cmd.confirm != cmd.days {
		return retentionSet{}, fmt.Errorf("-confirm %d does not match %d days: %w", *cmd.confirm, cmd.days, errNotConfirmed)
	}
	return cmd, nil
}

// runRetention chạy `siemctl retention ...`: args là phần đứng sau "retention". Bảng của show ra out; câu
// hỏi và lời báo của set ra errOut.
func runRetention(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	switch {
	case len(args) > 0 && args[0] == "set":
		cmd, err := parseRetentionSet(args[1:])
		if err != nil {
			return &UsageError{Err: err}
		}
		return cmd.run(ctx, env, in, errOut)
	case len(args) > 0 && args[0] == "show":
		return showRetention(ctx, args[1:], env, out, errOut)
	}
	return &UsageError{Err: errors.New(usage)}
}

// run đổi hạn của lớp. Rút ngắn là ca duy nhất làm mất log sớm hơn người ta nghĩ, nên là ca duy nhất
// phải xác nhận; kéo dài và khai lớp mới thì ghi luôn. Số cũ mà người vận hành đã xem đi cùng lệnh ghi:
// ai đó đổi nó trong lúc đang hỏi thì SetRetention từ chối.
func (c retentionSet) run(ctx context.Context, env []string, in Stdin, errOut io.Writer) error {
	store, closeStore, err := adminStore(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeStore()
	declared, err := store.Retention(ctx)
	if err != nil {
		return err
	}
	old := declared[c.class].Days // 0 khi lớp chưa khai
	switch {
	case old == c.days:
		_, _ = fmt.Fprintf(errOut, "Lớp %d đang giữ %d ngày rồi, không đổi gì.\n", c.class, old)
		return nil
	case old == 0:
		_, _ = fmt.Fprintf(errOut, "Khai lớp %d, giữ %d ngày.\n", c.class, c.days)
	case old < c.days:
		_, _ = fmt.Fprintf(errOut, "Kéo lớp %d từ %d lên %d ngày. Chỉ áp cho log nhận từ bây giờ; log cũ giữ hạn cũ.\n", c.class, old, c.days)
	default:
		_, _ = fmt.Fprintf(errOut, "Rút lớp %d từ %d xuống %d ngày. Chỉ áp cho log nhận từ bây giờ; log cũ giữ hạn cũ.\n", c.class, old, c.days)
		if err := c.confirmed(ctx, in, errOut); err != nil {
			return err
		}
	}
	if err := store.SetRetention(ctx, c.class, old, c.days); err != nil {
		if errors.Is(err, source.ErrCommitUnknown) {
			_, _ = fmt.Fprintln(errOut, "warning: the connection was lost while saving: run `siemctl retention show` to see which value is stored")
		}
		return asUsage(err)
	}
	_, _ = fmt.Fprintln(errOut, "Đã ghi. Các tiến trình nhận hạn mới trong 10 giây.")
	return nil
}

// confirmed trả nil khi người vận hành đã gõ lại đúng số ngày, ở -confirm (parseRetentionSet đã so) hay
// ở câu hỏi này. Không có terminal mà thiếu -confirm thì từ chối thay vì hỏi: script không trả lời được,
// và một ống dẫn vô tình có dòng "30" không phải là một người đã đọc câu cảnh báo.
func (c retentionSet) confirmed(ctx context.Context, in Stdin, errOut io.Writer) error {
	if c.confirm != nil {
		return nil
	}
	if !in.Terminal {
		return &UsageError{Err: fmt.Errorf("shortening retention without a terminal needs -confirm %d: %w", c.days, errNotConfirmed)}
	}
	_, _ = fmt.Fprint(errOut, "Gõ lại số ngày để xác nhận: ")
	answer, err := in.line(ctx)
	if err != nil {
		return fmt.Errorf("%w: %w", errNotConfirmed, err)
	}
	if answer != strconv.Itoa(c.days) {
		return fmt.Errorf("answer %q is not %d: %w", visible(answer), c.days, errNotConfirmed)
	}
	return nil
}

// showRetention chạy `siemctl retention show`: số đã khai từ PostgreSQL, đặt cạnh điều kho đang làm thật
// (hạn của dòng mới nhất, TTL của bảng), rồi những chỗ lệch và lần kiểm hằng ngày gần nhất của jobs. args
// là phần đứng sau "show". Cần tài khoản quản trị PostgreSQL và tài khoản đọc
// ClickHouse.
func showRetention(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("siemctl retention show", flag.ContinueOnError)
	flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
	path := flags.String("config", "", "path to the YAML config file")
	if err := flags.Parse(args); err != nil {
		return &UsageError{Err: fmt.Errorf("%w; %s", err, usage)}
	}
	if flags.NArg() > 0 {
		return &UsageError{Err: fmt.Errorf("unexpected argument %q; %s", flags.Arg(0), usage)}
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
	declared, err := source.NewStore(conn, nil).Retention(ctx)
	if err != nil {
		return err
	}
	client, err := chquery.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer func() { _ = client.Close() }()
	kept, err := storage.NewEvents(client).Kept(ctx)
	if err != nil {
		return err
	}
	job, err := lease.ReadStatus(ctx, conn, retention.CheckJob)
	if err != nil && !errors.Is(err, lease.ErrUnknownJob) {
		return err
	}
	return printRetention(out, declared, kept, job)
}

// printRetention in một dòng cho mỗi lớp đã khai hoặc có log, mỗi chỗ lệch một dòng, rồi trạng thái của
// việc retention-check. Chỗ lệch tính ngay từ hai cột vừa đọc chứ không lấy của lần kiểm trước, để người
// vừa sửa xong thấy được là đã hết. Lỗi trả về là lỗi ghi ra out.
func printRetention(out io.Writer, declared map[int]retention.Declared, kept retention.Kept, job lease.Status) error {
	ttl := "có"
	switch kept.TTL {
	case retention.ExpiresTTL:
	case "":
		ttl = "KHÔNG CÓ"
	default:
		ttl = "KHÁC: " + kept.TTL
	}
	classes := slices.Collect(maps.Keys(declared))
	for class := range kept.Newest {
		if _, ok := declared[class]; !ok {
			classes = append(classes, class)
		}
	}
	slices.Sort(classes)

	w := tabwriter.NewWriter(out, 0, 0, 3, ' ', 0)
	_, _ = fmt.Fprintln(w, "LỚP\tKHAI\tLOG MỚI NHẤT GIỮ\tTTL CỦA BẢNG")
	for _, class := range classes {
		want, newest := "chưa khai", "chưa có log"
		if d, ok := declared[class]; ok {
			want = fmt.Sprintf("%d ngày", d.Days)
		}
		if row, ok := kept.Newest[class]; ok {
			newest = fmt.Sprintf("%d ngày", row.Days())
		}
		_, _ = fmt.Fprintf(w, "%d\t%s\t%s\t%s\n", class, want, newest, ttl)
	}
	_, _ = fmt.Fprintln(w)
	for _, d := range retention.Check(declared, kept) {
		_, _ = fmt.Fprintf(w, "LỆCH: %s\n", d.Text)
	}
	_, _ = fmt.Fprintf(w, "Kiểm hằng ngày: %s\n", describeJob(job))
	return w.Flush()
}

// describeJob nói một câu về lần chạy gần nhất của một việc nền. Status zero là việc chưa bản jobs nào
// đăng ký.
func describeJob(s lease.Status) string {
	var b strings.Builder
	switch {
	case s.LastOK.IsZero():
		b.WriteString("chưa chạy lần nào")
	case len(s.Problems) == 0:
		fmt.Fprintf(&b, "lần cuối %s, không thấy sự cố", s.LastOK.UTC().Format(time.RFC3339))
	default:
		fmt.Fprintf(&b, "lần cuối %s, thấy %d sự cố", s.LastOK.UTC().Format(time.RFC3339), len(s.Problems))
	}
	if s.LastError != "" {
		fmt.Fprintf(&b, "; lần chạy sau đó lỗi: %s", s.LastError)
	}
	return b.String()
}
