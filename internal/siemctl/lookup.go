package siemctl

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/lookup"
)

// actionLookupLoad là tên việc nạp bảng tra trong nhật ký kiểm toán (LLD 12 mục 3.10, T-13).
const actionLookupLoad = "lookup.load"

// lookupWait là thời gian `lookup load` mặc định chờ jobs đưa bản mới vào dùng.
const lookupWait = 30 * time.Second

// lookupPoll là khoảng giữa hai lần hỏi trạng thái trong lúc chờ.
const lookupPoll = 500 * time.Millisecond

// runLookup chạy `siemctl lookup list|load|show`. load nhận đường dẫn tệp CSV hay "-" để đọc stdin: siemctl của bản cài
// chạy trong container, không thấy tệp trên máy chủ. load ghi bằng tài khoản quản trị và để lại một dòng kiểm toán
// trong cùng giao dịch. Dữ liệu ra out, lời báo ra errOut.
func runLookup(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	if len(args) == 0 {
		return &UsageError{Err: errors.New(usage)}
	}
	definitions, err := lookup.Shipped(shipped.Lookups)
	if err != nil {
		return err
	}
	verb, rest := args[0], args[1:]
	switch {
	case verb == "list" && len(rest) == 0:
		return listLookups(ctx, env, definitions, out, errOut)
	case verb == "show" && len(rest) == 1:
		return showLookup(ctx, env, definitions, rest[0], out, errOut)
	case verb == "load" && len(rest) >= 2:
		return loadLookup(ctx, env, definitions, rest, in, errOut)
	}
	return &UsageError{Err: errors.New(usage)}
}

// loadRequest là một lệnh `lookup load` đã đọc xong đối số.
type loadRequest struct {
	name, path string
	kind       lookup.Kind // rỗng khi người gõ không nói
	allowEmpty bool
	wait       time.Duration // chờ jobs tối đa chừng này; 0: không chờ
}

// parseLoad đọc "<name> <file> [-kind k] [-allow-empty] [-wait 30s]". Tên và tệp đứng trước cờ, như các lệnh khác của siemctl.
func parseLoad(args []string) (loadRequest, error) {
	req := loadRequest{name: args[0], path: args[1]}
	flags := newFlags("siemctl lookup load")
	kind := flags.String("kind", "", "kind of keys of a new table: ip, domain, hash or text")
	flags.BoolVar(&req.allowEmpty, "allow-empty", false, "publish a version with no rows")
	flags.DurationVar(&req.wait, "wait", lookupWait, "how long to wait for jobs to put the version into use")
	if err := parseFlags(flags, args[2:], 0); err != nil {
		return req, err
	}
	if !lookup.ValidName(req.name) {
		return req, &UsageError{Err: fmt.Errorf("table name %q: start with a-z and use only a-z, 0-9 and _", req.name)}
	}
	if lookup.ReservedName(req.name) {
		return req, &UsageError{Err: fmt.Errorf("table name %q: %w", req.name, lookup.ErrReservedName)}
	}
	if *kind != "" {
		k, err := lookup.ParseKind(*kind)
		if err != nil {
			return req, &UsageError{Err: err}
		}
		req.kind = k
	}
	return req, nil
}

// loadLookup đọc tệp, dựng một bản, ghi nó ở trạng thái chờ rồi đợi jobs cho nó chạy. Tệp được đọc và kiểm xong trước khi mở giao dịch ghi, nên tệp hỏng
// không khoá gì. Nạp lại đúng nội dung đang chạy thì không đổi gì và không thêm dòng kiểm toán.
func loadLookup(ctx context.Context, env []string, definitions []lookup.Definition, args []string, in Stdin, errOut io.Writer) error {
	req, err := parseLoad(args)
	if err != nil {
		return err
	}
	// Bảng của danh sách tải do jobs ghép lại, nên bản nạp tay sẽ bị đè ở lượt sau mà không ai thấy (ADR-0056).
	feeds, err := lookup.Feeds(shipped.Feeds)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(feeds, func(f lookup.Feed) bool { return f.Table == req.name }) {
		return &UsageError{Err: fmt.Errorf("table %q is filled by the download lists; turn one on with siemctl feed enable, "+
			"and put your own addresses in a table of your own", req.name)}
	}
	file, closeFile, err := openLookupFile(req.path, in)
	if err != nil {
		return &UsageError{Err: err}
	}
	defer closeFile()

	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	kind, _, known, err := lookup.NewStore(conn, definitions).Shape(ctx, req.name)
	if err != nil {
		return err
	}
	switch {
	case !known && req.kind == "":
		return &UsageError{Err: fmt.Errorf("there is no table %q; to create it, add -kind ip, domain, hash or text", req.name)}
	case !known:
		kind = req.kind
	case req.kind != "" && req.kind != kind:
		return &UsageError{Err: fmt.Errorf("table %q holds %s keys, not %s", req.name, kind, req.kind)}
	}
	table, err := lookup.ReadCSV(file, req.name, kind)
	if err != nil {
		return &UsageError{Err: err}
	}
	// Một tệp rỗng đè lên danh sách đang dùng là mất phòng thủ mà không ai thấy, nên phải nói rõ là cố ý.
	if table.Len() == 0 && !req.allowEmpty {
		return &UsageError{Err: errors.New("the file has no rows; if you mean to empty the table, add -allow-empty")}
	}
	return publishLookup(ctx, conn, env, definitions, table, req.wait, errOut)
}

// publishLookup ghi bản cùng dòng kiểm toán, ghi số dòng và băm để sau này đối được bản đang chạy với tệp đã duyệt.
func publishLookup(ctx context.Context, conn *pgx.Conn, env []string, definitions []lookup.Definition, table *lookup.Table,
	wait time.Duration, errOut io.Writer,
) error {
	var published lookup.Published
	unchanged := false
	err := audited(ctx, conn, env, actionLookupLoad, table.Name(), func(tx pgx.Tx, e *audit.Entry) error {
		var err error
		published, err = lookup.NewStore(tx, definitions).Publish(ctx, table)
		if errors.Is(err, lookup.ErrUnchanged) {
			unchanged = true
			return audit.ErrNoChange
		}
		sum := table.Sum()
		e.Detail = map[string]any{
			"version": published.Version, "rows": published.Rows, "kind": string(published.Kind),
			"columns": strings.Join(published.Columns, ","), "sha256": hex.EncodeToString(sum[:]),
		}
		return err
	})
	switch {
	case errors.Is(err, lookup.ErrShape), errors.Is(err, lookup.ErrTooMany):
		return &UsageError{Err: err}
	case err != nil:
		return err
	case unchanged:
		_, _ = fmt.Fprintln(errOut, "lookup unchanged")
		return nil
	}
	if len(published.Removed) > 0 {
		_, _ = fmt.Fprintf(errOut, "note: the version before had columns this one does not: %s. Rules that read them stop matching.\n",
			strings.Join(published.Removed, ", "))
	}
	return awaitLookup(ctx, lookup.NewStore(conn, definitions), published, wait, errOut)
}

// awaitLookup đợi tới wait cho jobs đưa bản vừa nạp vào kho sự kiện và cho nó chạy, rồi nói kết quả. Bản đã ghi bền
// trong PostgreSQL, nên hết giờ không phải lỗi của lệnh: lời báo nói rõ bản chưa chạy và bản cũ còn được dùng.
func awaitLookup(ctx context.Context, store *lookup.Store, published lookup.Published, wait time.Duration, errOut io.Writer) error {
	deadline := time.Now().Add(wait)
	for {
		state, err := store.State(ctx, published.Name, published.Version)
		if err != nil {
			return err
		}
		switch {
		case state == "ready":
			_, _ = fmt.Fprintf(errOut, "lookup %s is version %d with %d rows\n", published.Name, published.Version, published.Rows)
			return nil
		case state == "rejected":
			_, _ = fmt.Fprintf(errOut, "lookup %s version %d was replaced by a newer load before it started running\n",
				published.Name, published.Version)
			return nil
		case time.Now().After(deadline):
			_, _ = fmt.Fprintf(errOut, "lookup %s version %d with %d rows is stored but not running yet: the version before stays in use "+
				"until jobs has put this one into the event store. Check with `siemctl lookup list` and that jobs is up.\n",
				published.Name, published.Version, published.Rows)
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(lookupPoll):
		}
	}
}

// openLookupFile mở tệp CSV ở path, hay stdin khi path là "-". Gõ "-" ở terminal thì từ chối, để lệnh không đứng chờ
// một người không biết phải dán gì.
func openLookupFile(path string, in Stdin) (io.Reader, func(), error) {
	if path == "-" {
		if in.Reader == nil || in.Terminal {
			return nil, nil, errors.New("give the CSV file: siemctl lookup load <name> <file>")
		}
		return in.Reader, func() {}, nil
	}
	f, err := os.Open(path) //nolint:gosec // G304: đường dẫn do người vận hành gõ, lệnh chạy bằng quyền của họ
	if err != nil {
		return nil, nil, err
	}
	return f, func() { _ = f.Close() }, nil
}

// listLookups in mọi bảng: loại, bản đang chạy, số dòng, giờ nạp và tên cột.
func listLookups(ctx context.Context, env []string, definitions []lookup.Definition, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	tables, err := lookup.NewStore(conn, definitions).List(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "TABLE\tKIND\tVERSION\tROWS\tUPDATED\tCOLUMNS")
	for _, t := range tables {
		version, updated := "-", "-"
		if t.Version > 0 {
			version, updated = fmt.Sprint(t.Version), t.UpdatedAt.UTC().Format(time.RFC3339)
		}
		if t.Pending > 0 {
			version += fmt.Sprintf(" (%d pending)", t.Pending)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\n", t.Name, t.Kind, version, t.Rows, updated, strings.Join(t.Columns, ","))
	}
	return w.Flush()
}

// showLookup in bản đang chạy của bảng name ra out dạng CSV, để xem, sửa rồi nạp lại.
func showLookup(ctx context.Context, env []string, definitions []lookup.Definition, name string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	table, err := lookup.NewStore(conn, definitions).Load(ctx, name)
	if errors.Is(err, lookup.ErrUnknown) {
		return &UsageError{Err: err}
	}
	if err != nil {
		return err
	}
	return table.WriteCSV(out)
}
