package siemctl

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	shipped "github.com/duongbui234/siem-go/content"
	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/content"
	"github.com/duongbui234/siem-go/internal/normalize"
)

// Tên việc trong nhật ký kiểm toán (LLD 11 mục 3.4, T-13).
const (
	actionParserAdd    = "parser.add"
	actionParserUpdate = "parser.update"
)

// maxParserFile là số byte đọc nhiều nhất: trần tệp của decl cộng một, để tệp quá cỡ bị từ chối thay vì bị cắt lặng lẽ.
const maxParserFile = 64<<10 + 1

// runParser chạy `siemctl parser list|show|add|update`. add và update đọc tệp từ đối số, hay từ stdin khi không có đối
// số: siemctl của bản cài chạy trong container, không thấy tệp trên máy chủ. Ghi bằng tài khoản quản trị PostgreSQL và
// để lại một dòng kiểm toán trong cùng giao dịch. Dữ liệu ra out, lời báo ra errOut.
func runParser(ctx context.Context, args, env []string, in Stdin, out, errOut io.Writer) error {
	if len(args) == 0 {
		return &UsageError{Err: errors.New(usage)}
	}
	verb, rest := args[0], args[1:]
	switch {
	case verb == "list" && len(rest) == 0:
		return listParsers(ctx, env, out, errOut)
	case verb == "show" && len(rest) == 1:
		return showParser(ctx, env, rest[0], out, errOut)
	case (verb == "add" || verb == "update") && len(rest) <= 1:
		src, err := readParserFile(rest, in)
		if err != nil {
			return &UsageError{Err: err}
		}
		return writeParser(ctx, env, verb, src, errOut)
	default:
		return &UsageError{Err: errors.New(usage)}
	}
}

// readParserFile đọc nội dung tệp parser: từ đường dẫn trong args, hay từ stdin. Gõ tay ở terminal thì từ chối, để lệnh
// không đứng chờ một người không biết phải dán gì.
func readParserFile(args []string, in Stdin) ([]byte, error) {
	var r io.Reader
	switch {
	case len(args) == 1 && args[0] != "-":
		f, err := os.Open(args[0])
		if err != nil {
			return nil, fmt.Errorf("open parser file: %w", err)
		}
		defer func() { _ = f.Close() }()
		r = f
	case in.Reader == nil || in.Terminal:
		return nil, errors.New("give the parser file: siemctl parser add <file>, or pipe it on standard input")
	default:
		r = in.Reader
	}
	src, err := io.ReadAll(io.LimitReader(r, maxParserFile))
	if err != nil {
		return nil, fmt.Errorf("read parser file: %w", err)
	}
	return src, nil
}

// writeParser thêm hay sửa một parser cùng dòng kiểm toán. Kiểm toán ghi băm của tệp, để sau này đối được tệp đang chạy
// với tệp đã duyệt (T-13).
func writeParser(ctx context.Context, env []string, verb string, src []byte, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	action := actionParserAdd
	if verb == "update" {
		action = actionParserUpdate
	}
	var p content.Parser
	unchanged := false
	sum := sha256.Sum256(src)
	err = audited(ctx, conn, env, action, "", func(tx pgx.Tx, e *audit.Entry) error {
		store := content.NewParserStore(tx, normalize.ParserNames(), normalize.CheckParser)
		var err error
		if verb == "add" {
			p, err = store.Add(ctx, src)
		} else {
			p, err = store.Update(ctx, src)
		}
		if errors.Is(err, content.ErrUnchanged) {
			unchanged = true
			return audit.ErrNoChange // chạy lại cùng một lệnh không để lại dòng thứ hai
		}
		e.Object = p.Name
		e.Detail = map[string]any{"version": p.Version, "revision": p.Revision, "sha256": hex.EncodeToString(sum[:])}
		return err
	})
	if err != nil {
		for _, rejected := range []error{content.ErrInvalid, content.ErrShipped, content.ErrExists, content.ErrUnknown, content.ErrTooMany} {
			if errors.Is(err, rejected) {
				return &UsageError{Err: err}
			}
		}
		return err
	}
	if unchanged {
		_, _ = fmt.Fprintln(errOut, "parser unchanged")
		return nil
	}
	_, _ = fmt.Fprintf(errOut, "parser %s %s is revision %d; normalizers use it within 10 seconds\n", p.Name, p.Version, p.Revision)
	return nil
}

// listParsers in mọi parser: của binary và của người vận hành.
func listParsers(ctx context.Context, env []string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	added, err := content.NewParserStore(conn, normalize.ParserNames(), normalize.CheckParser).List(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "PARSER\tVERSION\tREVISION\tUPDATED")
	for _, p := range normalize.Shipped() {
		if !slices.ContainsFunc(added, func(a content.Parser) bool { return a.Name == p.Name }) {
			_, _ = fmt.Fprintf(w, "%s\t%s\tshipped\t-\n", p.Name, p.Version)
		}
	}
	for _, p := range added {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%d\t%s\n", p.Name, p.Version, p.Revision, p.UpdatedAt.UTC().Format(time.RFC3339))
	}
	return w.Flush()
}

// showParser in tệp của một parser ra out: bản của người vận hành, hay tệp đi kèm để chép ra sửa.
func showParser(ctx context.Context, env []string, name string, out, errOut io.Writer) error {
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()
	src, err := content.NewParserStore(conn, normalize.ParserNames(), normalize.CheckParser).Source(ctx, name)
	switch {
	case errors.Is(err, content.ErrUnknown) && slices.Contains(normalize.ParserNames(), name):
		file, readErr := shipped.Parsers.ReadFile("parsers/" + name + ".yaml")
		if readErr != nil {
			return &UsageError{Err: fmt.Errorf("parser %s is built into the binary and has no file", name)}
		}
		src = string(file)
	case errors.Is(err, content.ErrUnknown):
		return &UsageError{Err: err}
	case err != nil:
		return err
	}
	_, err = io.WriteString(out, src)
	return err
}
