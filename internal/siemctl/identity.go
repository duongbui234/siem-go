package siemctl

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/source"
)

// Lệnh `siemctl token` và `siemctl source cert` (LLD 03 mục 3.2, 3.6): cùng một bảng danh tính, cùng
// một cách xem, thu hồi và chặn khẩn, chỉ khác cách tạo. Token do siemctl sinh ra và hiện đúng một
// lần; chứng chỉ do người vận hành đưa vào bằng tệp PEM. block và unblock chỉ ghi tệp của máy đang
// chạy lệnh, không chạm PostgreSQL.

// identityCommand là một lệnh token hay source cert đã phân tích xong, chưa chạm kho.
type identityCommand struct {
	kind       source.Kind
	verb       string // "create" (token), "add" (cert), "list", "revoke", "block" hay "unblock"
	sourceID   string // nguồn nhận danh tính mới; create và add
	certFile   string // tệp PEM; add
	id         string // mã ngắn hay dài; revoke, block và unblock
	configFile string // tệp cấu hình để lấy state_dir; block và unblock
}

// parseIdentityCommand đọc phần đứng sau `siemctl token` hay `siemctl source cert`. Mọi lỗi của nó là
// dùng sai, trả trước khi mở kết nối nào.
func parseIdentityCommand(kind source.Kind, args []string) (identityCommand, error) {
	cmd := identityCommand{kind: kind}
	add, name := "create", "token"
	if kind == source.KindCert {
		add, name = "add", "source cert"
	}
	if len(args) == 0 {
		return cmd, errors.New(usage)
	}
	cmd.verb = args[0]
	rest := args[1:]
	switch cmd.verb {
	case "list":
	case "revoke":
		if len(rest) == 0 {
			return cmd, fmt.Errorf("%s revoke needs an id, see `siemctl %s list`; %s", name, name, usage)
		}
		cmd.id, rest = rest[0], rest[1:]
	case "block", "unblock":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return cmd, fmt.Errorf("%s %s needs an id before its flags; %s", name, cmd.verb, usage)
		}
		cmd.id, rest = rest[0], rest[1:]
		flags := flag.NewFlagSet("siemctl "+name+" "+cmd.verb, flag.ContinueOnError)
		flags.SetOutput(io.Discard)
		local := flags.Bool("local", false, "change the blocklist of this machine")
		flags.StringVar(&cmd.configFile, "config", "", "config file of the ingest process, for state_dir")
		if err := flags.Parse(rest); err != nil {
			return cmd, fmt.Errorf("%w; %s", err, usage)
		}
		rest = flags.Args()
		// Bắt buộc gõ --local: người gọi phải biết lệnh chỉ có hiệu lực trên một máy.
		if !*local {
			return cmd, fmt.Errorf("%s %s needs --local: it only changes the blocklist of this machine; "+
				"to revoke for every machine use `siemctl %s revoke`", name, cmd.verb, name)
		}
	case add:
		// Như `source create`: tên đứng trước cờ nên phải lấy ra tay.
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return cmd, fmt.Errorf("%s %s needs a source name; %s", name, add, usage)
		}
		cmd.sourceID, rest = rest[0], rest[1:]
		if kind == source.KindCert {
			flags := flag.NewFlagSet("siemctl source cert add", flag.ContinueOnError)
			flags.SetOutput(io.Discard) // lỗi cờ đi ra qua UsageError, như mọi lỗi dùng sai khác
			flags.StringVar(&cmd.certFile, "file", "", "PEM file with the client certificate")
			if err := flags.Parse(rest); err != nil {
				return cmd, fmt.Errorf("%w; %s", err, usage)
			}
			rest = flags.Args()
			if cmd.certFile == "" {
				return cmd, fmt.Errorf("source cert add needs -file; %s", usage)
			}
		}
	default:
		return cmd, errors.New(usage)
	}
	if len(rest) > 0 {
		return cmd, fmt.Errorf("unexpected argument %q; %s", rest[0], usage)
	}
	return cmd, nil
}

// runBlock chạy block hay unblock trên tệp chặn khẩn trong state_dir của máy này. Không mở kết nối
// nào: lệnh tồn tại cho lúc PostgreSQL đã chết.
func runBlock(ctx context.Context, cmd identityCommand, env []string, errOut io.Writer) error {
	cfg, err := config.Load(env, cmd.configFile)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	if cfg.StateDir == "" {
		return &UsageError{Err: errors.New("state_dir is not set: give SIEM_STATE_DIR or -config, " +
			"naming the state directory of the ingest process on this machine")}
	}
	warnUnknownEnv(ctx, slog.New(slog.NewTextHandler(errOut, nil)), env)
	path := source.BlocklistPath(cfg.StateDir)
	noun, name := "token", "token"
	if cmd.kind == source.KindCert {
		noun, name = "certificate", "source cert"
	}
	id := strings.ToLower(cmd.id)

	if cmd.verb == "unblock" {
		if err := source.Unblock(path, cmd.kind, id); err != nil {
			return asUsage(err)
		}
		_, _ = fmt.Fprintf(errOut, "%s %s is no longer blocked on this machine; ingest rereads %s every 5 seconds\n",
			noun, id, path)
		return nil
	}
	res, err := source.Block(path, cmd.kind, id)
	if err != nil {
		return asUsage(err)
	}
	if res.BadLine > 0 {
		_, _ = fmt.Fprintf(errOut, "warning: %s was empty or has a line that cannot be read (line %d): fix it, "+
			"earlier blocks may be missing and unblock is refused until then\n", path, res.BadLine)
	}
	if !res.Added {
		_, _ = fmt.Fprintf(errOut, "%s %s was already blocked on this machine\n", noun, id)
		return nil
	}
	_, _ = fmt.Fprintf(errOut, "%s %s blocked on this machine only (%s); ingest rereads it every 5 seconds. "+
		"Repeat on every ingest machine, and run `siemctl %s revoke %s` once PostgreSQL is back\n",
		noun, id, path, name, id)
	return nil
}

// readCertificate trả chứng chỉ đầu tiên (DER) trong tệp PEM ở path. Tệp có khoá riêng thì từ chối kể
// cả khi có chứng chỉ: đưa nhầm tệp, và khoá riêng của nguồn không có việc gì ở máy quản trị. Kiểm
// bằng cách tìm chuỗi "PRIVATE KEY" trong cả tệp, vì pem.Decode bỏ qua im lặng một khối hỏng.
func readCertificate(path string) ([]byte, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: tệp do người vận hành chỉ định trên dòng lệnh
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	if bytes.Contains(data, []byte("PRIVATE KEY")) {
		return nil, fmt.Errorf("%s contains a private key: give the certificate file instead, "+
			"and do not keep a source's key on this machine", path)
	}
	for {
		block, rest := pem.Decode(data)
		if block == nil {
			return nil, fmt.Errorf("%s: no PEM certificate found", path)
		}
		if block.Type == "CERTIFICATE" {
			// Kiểm đọc được thật: một khối hỏng mà vẫn ghi vào kho thành danh tính không ai dùng được.
			if _, err := x509.ParseCertificate(block.Bytes); err != nil {
				return nil, fmt.Errorf("%s: bad certificate: %w", path, err)
			}
			return block.Bytes, nil
		}
		data = rest
	}
}

// runIdentity chạy một lệnh token hay source cert bằng tài khoản quản trị. Token và bảng của list ra
// out; mã ngắn, lời báo và cảnh báo ra errOut.
func runIdentity(ctx context.Context, kind source.Kind, args, env []string, out, errOut io.Writer) error {
	cmd, err := parseIdentityCommand(kind, args)
	if err != nil {
		return &UsageError{Err: err}
	}
	if cmd.verb == "block" || cmd.verb == "unblock" {
		return runBlock(ctx, cmd, env, errOut)
	}
	var der []byte
	if cmd.certFile != "" {
		// Đọc tệp trước khi nối: tệp sai thì không cần PostgreSQL để nói ra.
		if der, err = readCertificate(cmd.certFile); err != nil {
			return &UsageError{Err: err}
		}
	}
	store, closeStore, err := adminStore(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeStore()

	switch cmd.verb {
	case "create":
		return createToken(ctx, store, cmd.sourceID, out, errOut)
	case "add":
		return addCertificate(ctx, store, source.Sum(der), cmd.sourceID, errOut)
	case "revoke":
		return revokeIdentity(ctx, store, kind, cmd.id, errOut)
	default: // "list": parseIdentityCommand không nhận từ nào khác
		ids, err := store.Identities(ctx, kind)
		if err != nil {
			return err
		}
		return printIdentities(out, kind, ids)
	}
}

// createToken sinh token, ghi mã băm của nó, rồi mới in token ra out đúng một lần. Ghi trước in sau:
// token chưa được ghi thì không được hiện. Ngoại lệ là khi không biết đã ghi hay chưa: khi đó in kèm
// cảnh báo, vì nếu đã ghi mà không in thì không ai còn lấy lại được nó.
func createToken(ctx context.Context, store *source.Store, sourceID string, out, errOut io.Writer) error {
	token := source.NewToken()
	sum := source.Sum([]byte(token))
	err := store.AddIdentity(ctx, source.KindToken, sum, sourceID)
	if err != nil && !errors.Is(err, source.ErrCommitUnknown) {
		return err
	}
	if _, werr := fmt.Fprintln(out, token); werr != nil {
		return fmt.Errorf("token %s was saved but could not be printed, revoke it: %w", source.ShortID(sum), errors.Join(werr, err))
	}
	if err != nil {
		_, _ = fmt.Fprintf(errOut, "warning: the connection was lost while saving token %s: "+
			"it may not work; check with `siemctl token list`\n", source.ShortID(sum))
		return err
	}
	_, _ = fmt.Fprintf(errOut, "token %s of source %s created; usable within 10 seconds\n", source.ShortID(sum), sourceID)
	return nil
}

// addCertificate gắn chứng chỉ có mã băm sum cho nguồn.
func addCertificate(ctx context.Context, store *source.Store, sum [32]byte, sourceID string, errOut io.Writer) error {
	if err := store.AddIdentity(ctx, source.KindCert, sum, sourceID); err != nil {
		if errors.Is(err, source.ErrCommitUnknown) {
			_, _ = fmt.Fprintf(errOut, "warning: the connection was lost while saving certificate %s: "+
				"check with `siemctl source cert list`\n", source.ShortID(sum))
		}
		return err
	}
	_, _ = fmt.Fprintf(errOut, "certificate %s of source %s added; usable within 10 seconds\n", source.ShortID(sum), sourceID)
	return nil
}

// revokeIdentity thu hồi danh tính có mã mở đầu bằng id, và nói đúng danh tính nào đã bị thu hồi, từ
// lúc nào: thu hồi lần hai in thời điểm của lần đầu.
func revokeIdentity(ctx context.Context, store *source.Store, kind source.Kind, id string, errOut io.Writer) error {
	noun, list := "token", "siemctl token list"
	if kind == source.KindCert {
		noun, list = "certificate", "siemctl source cert list"
	}
	found, err := store.Revoke(ctx, kind, id)
	if err != nil {
		if errors.Is(err, source.ErrCommitUnknown) {
			_, _ = fmt.Fprintf(errOut, "warning: the connection was lost while revoking %s %s: "+
				"it may still work; check with `%s`\n", noun, source.ShortID(found.Sum), list)
		}
		return asUsage(err)
	}
	_, _ = fmt.Fprintf(errOut, "%s %s of source %s revoked at %s; takes effect within 10 seconds\n",
		noun, source.ShortID(found.Sum), found.SourceID, found.RevokedAt.UTC().Format(time.RFC3339))
	return nil
}

// printIdentities in bảng danh tính, cột thẳng hàng; "-" ở cột REVOKED là còn dùng được. Lỗi trả về
// là lỗi ghi ra out.
func printIdentities(out io.Writer, kind source.Kind, ids []source.Identity) error {
	head := "TOKEN"
	if kind == source.KindCert {
		head = "CERT"
	}
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, head+"\tSOURCE\tCREATED\tREVOKED")
	for _, id := range ids {
		revoked := "-"
		if !id.RevokedAt.IsZero() {
			revoked = id.RevokedAt.UTC().Format(time.RFC3339)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", source.ShortID(id.Sum), id.SourceID, id.CreatedAt.UTC().Format(time.RFC3339), revoked)
	}
	return w.Flush()
}
