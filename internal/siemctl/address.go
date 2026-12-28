package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/duongbui234/siem-go/internal/audit"
	"github.com/duongbui234/siem-go/internal/source"
)

// `siemctl source address` khai địa chỉ của thiết bị chỉ biết gửi syslog không mã hoá (LLD 10 mục 3.11). Địa chỉ là
// danh tính yếu của nguồn: lời báo nói ra mỗi lần khai.

// addressCommand là một lệnh `siemctl source address` đã phân tích xong, chưa chạm kho.
type addressCommand struct {
	verb    string // "add", "remove" hay "list"
	id      string // tên nguồn; rỗng với list
	channel source.Channel
	cidr    netip.Prefix
}

// addressChannels đổi giá trị của cờ -channel sang cổng.
var addressChannels = map[string]source.Channel{"udp": source.ChannelSyslogUDP, "tcp": source.ChannelSyslogTCP}

// parseAddressCommand đọc phần đứng sau `siemctl source address`. Mọi lỗi của nó là dùng sai, trả trước khi mở kết
// nối nào, kể cả địa chỉ không đọc được hay dải quá rộng (source.ParseCIDR).
func parseAddressCommand(args []string) (addressCommand, error) {
	if len(args) == 0 {
		return addressCommand{}, errors.New(usage)
	}
	cmd := addressCommand{verb: args[0]}
	rest := args[1:]
	switch cmd.verb {
	case "list":
		if len(rest) > 0 {
			return addressCommand{}, fmt.Errorf("unexpected argument %q; %s", rest[0], usage)
		}
		return cmd, nil
	case "add", "remove":
		if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
			return addressCommand{}, fmt.Errorf("source address %s needs a source name before its flags; %s", cmd.verb, usage)
		}
		cmd.id, rest = rest[0], rest[1:]
	default:
		return addressCommand{}, errors.New(usage)
	}
	flags := newFlags("siemctl source address " + cmd.verb)
	channel := flags.String("channel", "", "udp or tcp: the plain syslog port")
	cidr := flags.String("cidr", "", "IP address or range of the sending device")
	if err := parseFlags(flags, rest, 0); err != nil {
		return addressCommand{}, err
	}
	var ok bool
	if cmd.channel, ok = addressChannels[*channel]; !ok {
		return addressCommand{}, fmt.Errorf("source address %s needs -channel udp or -channel tcp; %s", cmd.verb, usage)
	}
	if *cidr == "" {
		return addressCommand{}, fmt.Errorf("source address %s needs -cidr; %s", cmd.verb, usage)
	}
	var err error
	if cmd.cidr, err = source.ParseCIDR(*cidr); err != nil {
		return addressCommand{}, err
	}
	return cmd, nil
}

// runAddress chạy `siemctl source address ...` bằng tài khoản quản trị PostgreSQL. Bảng của list ra out; lời báo ra
// errOut. Mã thoát 1 cho nguồn lạ, dải đã khai hay dải không có; 2 cho dùng sai.
func runAddress(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	cmd, err := parseAddressCommand(args)
	if err != nil {
		return &UsageError{Err: err}
	}
	conn, closeConn, err := adminConn(ctx, env, errOut)
	if err != nil {
		return err
	}
	defer closeConn()

	switch cmd.verb {
	case "add":
		err := audited(ctx, conn, env, source.ActionAddressAdd, cmd.id, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = source.AddressDetail(cmd.id, cmd.channel, cmd.cidr)
			return sourceStore(tx).AddAddress(ctx, cmd.channel, cmd.cidr, cmd.id)
		})
		if err != nil {
			return asUsage(err)
		}
		_, _ = fmt.Fprintf(errOut, "%s on %s now belongs to source %s. This is a weak identity: the port is not encrypted "+
			"and a sender address can be spoofed\n", cmd.cidr, cmd.channel, cmd.id)
	case "remove":
		err := audited(ctx, conn, env, source.ActionAddressRemove, cmd.id, func(tx pgx.Tx, e *audit.Entry) error {
			e.Detail = source.AddressDetail(cmd.id, cmd.channel, cmd.cidr)
			return sourceStore(tx).RemoveAddress(ctx, cmd.channel, cmd.cidr, cmd.id)
		})
		if err != nil {
			return asUsage(err)
		}
		_, _ = fmt.Fprintf(errOut, "%s on %s removed from source %s\n", cmd.cidr, cmd.channel, cmd.id)
	default: // "list": parseAddressCommand không nhận từ nào khác
		addresses, err := sourceStore(conn).Addresses(ctx)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "SOURCE\tCHANNEL\tCIDR\tCREATED")
		for _, a := range addresses {
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", a.SourceID, a.Channel, a.CIDR, a.CreatedAt.UTC().Format(time.RFC3339))
		}
		return w.Flush()
	}
	return nil
}
