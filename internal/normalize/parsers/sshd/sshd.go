// Package sshd là parser "sshd": dòng xác thực của OpenSSH qua syslog thành OCSF
// Authentication 3002 (06-1 mục 5.2). Viết bằng Go ở Phase 1 (TD-09); Phase 3 thay bằng
// parser khai báo trong gói nội dung, và golden ở testdata giữ nguyên để so.
package sshd

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"

	"github.com/duongbui234/mini-siem/internal/normalize/ocsf"
	"github.com/duongbui234/mini-siem/internal/normalize/parsers"
	"github.com/duongbui234/mini-siem/internal/normalize/parsers/syslog"
)

// Hai dạng dòng xác thực của OpenSSH (auth.c, auth2.c). RE2 nên thời gian tuyến tính theo
// độ dài dòng dù nội dung do kẻ tấn công điều khiển (T-09).
var (
	// "Failed password for invalid user admin from 45.9.1.2 port 51234 ssh2"
	// "Accepted publickey for deploy from 10.0.1.5 port 51514 ssh2: ED25519 SHA256:…"
	authLine = regexp.MustCompile(`^(Accepted|Failed) (\S+) for (invalid user )?(\S*) from (\S+) port (\d+)(?: (ssh\d?))?(?:: .*)?$`)
	// "Invalid user admin from 45.9.1.2 port 51234": sshd ghi trước khi thử mật khẩu.
	invalidLine = regexp.MustCompile(`^Invalid user (\S*) from (\S+) port (\d+)$`)
)

// Parser là parser sshd, không trạng thái.
type Parser struct{}

var _ parsers.Parser = Parser{}

// Name trả tên parser như ghi trong cấu hình nguồn.
func (Parser) Name() string { return "sshd" }

// Version trả phiên bản đầu ra; đổi mapping là tăng minor và đổi golden cùng commit.
func (Parser) Version() string { return "1.0.0" }

// Parse đọc header syslog (5424 hoặc 3164, tự nhận) rồi dòng xác thực trong MSG.
// Dòng sshd khác (mở phiên, ngắt kết nối) chưa có lớp OCSF ở Phase 1: trả lỗi cú pháp kèm
// phần header, để thành Base Event có máy và thời gian (06-1 mục 5.6).
func (Parser) Parse(_ context.Context, in parsers.Input) (ocsf.Event, error) {
	m, err := syslog.Parse(in.Payload, in.Location, in.ReceivedAt)
	if err != nil {
		return ocsf.Event{}, err
	}
	partial := syslog.BaseEvent(m)

	var outcome, method, user, ip, port, version string
	msg := string(m.Msg)
	if sub := authLine.FindStringSubmatch(msg); sub != nil {
		outcome, method, user, ip, port, version = sub[1], sub[2], sub[4], sub[5], sub[6], sub[7]
	} else if sub := invalidLine.FindStringSubmatch(msg); sub != nil {
		outcome, user, ip, port = "Invalid", sub[1], sub[2], sub[3]
	} else {
		return partial, fmt.Errorf("%w: not an sshd authentication line", parsers.ErrSyntax)
	}

	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return partial, fmt.Errorf("%w: source address", parsers.ErrSyntax)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return partial, fmt.Errorf("%w: source port", parsers.ErrSyntax)
	}

	ev := ocsf.Event{
		ClassUID:     ocsf.ClassAuthentication,
		CategoryUID:  ocsf.CategoryIAM,
		ActivityID:   ocsf.ActivityLogon,
		TypeUID:      ocsf.TypeUID(ocsf.ClassAuthentication, ocsf.ActivityLogon),
		StatusID:     ocsf.StatusFailure,
		SeverityID:   ocsf.SeverityLow,
		Time:         parsers.UnixMilli(m.Time),
		AuthProtocol: method,
		User:         &ocsf.User{Name: user},
		SrcEndpoint:  &ocsf.Endpoint{IP: addr.Unmap().String(), Port: uint32(p)},
		Metadata:     ocsf.Metadata{Product: &ocsf.Product{Name: "OpenSSH"}},
	}
	if outcome == "Accepted" {
		ev.StatusID, ev.SeverityID = ocsf.StatusSuccess, ocsf.SeverityInformational
	}
	if m.Hostname != "" {
		ev.DstEndpoint = &ocsf.Endpoint{Hostname: m.Hostname}
	}
	if m.AppName != "" {
		ev.Service = &ocsf.Service{Name: m.AppName}
	}
	if version != "" {
		ev.Unmapped = map[string]string{"ssh_version": version}
	}
	return ev, nil
}
