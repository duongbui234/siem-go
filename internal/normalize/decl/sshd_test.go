package decl_test

import (
	"errors"
	"testing"

	"github.com/duongbui234/siem-go/internal/normalize/parsers"
)

// TestSshd_SpacedUser_T67: tên đăng nhập có dấu cách, hay chép cả một đoạn " from <địa chỉ>", vẫn ra đúng một lần đăng
// nhập hỏng mang địa chỉ thật. Sai ở đây là dò mật khẩu thoát luật, hay đổ tội cho địa chỉ khác.
func TestSshd_SpacedUser_T67(t *testing.T) {
	p := compile(t, shippedSource(t, "sshd"))
	for _, tt := range []struct{ msg, user string }{
		{"Failed password for invalid user a b from 45.9.1.2 port 51234 ssh2", "a b"},
		{"Failed password for x from 10.0.0.1 port 22 ssh2 from 45.9.1.2 port 51234 ssh2", "x from 10.0.0.1 port 22 ssh2"},
		{"Invalid user y from 10.0.0.1 port 22 from 45.9.1.2 port 51234", "y from 10.0.0.1 port 22"},
	} {
		ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: "+tt.msg))
		if err != nil || ev.StatusID != 2 || ev.User == nil || ev.User.Name != tt.user ||
			ev.SrcEndpoint == nil || ev.SrcEndpoint.IP != "45.9.1.2" || ev.SrcEndpoint.Port != 51234 {
			t.Errorf("%q: %+v user %+v src %+v, %v", tt.msg, ev, ev.User, ev.SrcEndpoint, err)
		}
	}
	// ID của chứng chỉ do người gửi đặt và đứng sau địa chỉ thật: không dòng publickey nào được đọc địa chỉ từ đó, kể cả
	// khi tên có dấu cách. Không đọc được thì dòng vào kho nguyên văn.
	for _, user := range []string{"root", "a b"} {
		ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: Failed publickey for "+user+
			" from 45.9.1.2 port 51234 ssh2: ED25519-CERT SHA256:x ID y from 10.0.0.1 port 22 ssh2"))
		if err == nil && ev.SrcEndpoint != nil && ev.SrcEndpoint.IP != "45.9.1.2" {
			t.Errorf("publickey của %q: lấy địa chỉ giả %q", user, ev.SrcEndpoint.IP)
		}
	}
}

// TestSshd_ReadButNoClass (TD-39, ADR-0050): mỗi dạng dòng không phải đăng nhập mà sshd.yaml liệt kê là "đọc được, chưa
// có lớp" (class 0, không lỗi), ở cả sshd lẫn linux-auth; riêng linux-auth thêm các dạng của PAM và logind. Danh sách này
// bảo trì tay, nên mỗi nhánh của mỗi regex có một dòng ở đây: sửa regex mà rơi một nhánh thì bài này đỏ.
func TestSshd_ReadButNoClass(t *testing.T) {
	sshd := []string{
		"Connection closed by 10.0.1.5 port 51514",
		"Connection closed by authenticating user root 45.9.1.2 port 5 [preauth]",
		"Connection reset by invalid user admin 45.9.1.2 port 5 [preauth]",
		"Connection from 45.9.1.2 port 5 on 10.0.0.1 port 22",
		"Disconnected from user deploy 10.0.1.5 port 51514",
		"Disconnecting invalid user admin 45.9.1.2 port 5: Too many authentication failures [preauth]",
		"Received disconnect from 10.0.1.5 port 51514:11: disconnected by user",
		"error: Received disconnect from 45.9.1.2 port 5:3: Auth fail [preauth]",
		"Closing connection to 10.0.1.5 port 51514",
		"Read error from remote host 10.0.1.5 port 51514: Connection reset by peer",
		"Timeout, client not responding from user deploy 10.0.1.5 port 51514",
		"kex_exchange_identification: Connection closed by remote host",
		"error: kex_exchange_identification: client sent invalid protocol identifier",
		"error: kex_protocol_error: type 30 seq 1 [preauth]",
		"banner exchange: Connection from 45.9.1.2 port 5: invalid format",
		"Did not receive identification string from 45.9.1.2 port 5",
		"Unable to negotiate with 45.9.1.2 port 5: no matching host key type found. Their offer: ssh-rsa [preauth]",
		"Bad protocol version identification 'GET / HTTP/1.1' from 45.9.1.2 port 5",
		"Protocol major versions differ for 45.9.1.2 port 5: SSH-2.0 vs. SSH-1.5",
		"ssh_dispatch_run_fatal: Connection from 45.9.1.2 port 5: message authentication code incorrect [preauth]",
		"Corrupted MAC on input. [preauth]",
		"fatal: Timeout before authentication for 45.9.1.2 port 5",
		"Timeout before authentication for connection from 45.9.1.2 to 10.0.0.1, pid = 99",
		"drop connection #10 from [45.9.1.2]:5 on [10.0.0.1]:22 past MaxStartups",
		"beginning MaxStartups throttling",
		"exited MaxStartups throttling after 00:00:10, 3 connections dropped",
		"pam_unix(sshd:session): session opened for user deploy(uid=1001) by (uid=0)",
		"pam_unix(sshd:session): session closed for user deploy",
		"pam_env(sshd:session): deprecated reading of user environment enabled",
		"pam_systemd(sshd:session): Failed to connect to system bus",
		"Starting session: shell on pts/0 for deploy from 10.0.1.5 port 51514 id 0",
		"Close session: user deploy from 10.0.1.5 port 51514 id 0",
		"Transferred: sent 2856, received 2016 bytes",
		"subsystem request for sftp by user deploy",
		"User child is on pid 4242",
		"Accepted key ED25519 SHA256:abc found at /home/deploy/.ssh/authorized_keys:1",
		"Postponed publickey for deploy from 10.0.1.5 port 51514 ssh2 [preauth]",
		"Postponed keyboard-interactive/pam for invalid user a from 45.9.1.2 port 5 ssh2 [preauth]",
		"pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.9.1.2  user=root",
		"pam_unix(sshd:auth): check pass; user unknown",
		"PAM 2 more authentication failures; logname= uid=0 euid=0 tty=ssh ruser= rhost=45.9.1.2",
		"PAM service(sshd) ignoring max retries; 6 > 3",
		"error: maximum authentication attempts exceeded for root from 45.9.1.2 port 5 ssh2 [preauth]",
		"input_userauth_request: invalid user admin [preauth]",
		"userauth_pubkey: key type ssh-rsa not in PubkeyAcceptedAlgorithms [preauth]",
		"User root from 45.9.1.2 not allowed because not listed in AllowUsers",
		"Authentication refused: bad ownership or modes for directory /root",
		"Server listening on 0.0.0.0 port 22.",
		"Received signal 15; terminating.",
		"Received SIGHUP; restarting.",
		"error: Could not load host key: /etc/ssh/ssh_host_ed25519_key",
	}
	linuxOnly := []string{
		"pam_unix(sudo:session): session opened for user root(uid=0) by deploy(uid=1001)",
		"pam_unix(cron:session): session closed for user root",
		"pam_unix(su-l:session): session opened for user postgres(uid=106) by (uid=0)",
		"pam_unix(sudo:auth): authentication failure; logname=an uid=1000 euid=0 tty=/dev/pts/0 ruser=an rhost=  user=an",
		"pam_unix(sudo:auth): conversation failed",
		"pam_unix(sudo:auth): auth could not identify password for [an]",
		"New session 5 of user deploy.",
		"Removed session 5.",
		"Session 5 logged out. Waiting for processes to exit.",
	}
	for _, tt := range []struct {
		parser string
		msgs   []string
	}{{"sshd", sshd}, {"linux-auth", append(linuxOnly, sshd...)}} {
		p := compile(t, shippedSource(t, tt.parser))
		for _, msg := range tt.msgs {
			ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: "+msg))
			if err != nil || ev.ClassUID != 0 || ev.Device == nil || ev.User != nil {
				t.Errorf("%s: %q: class %d, %v; muốn đọc được, chưa có lớp", tt.parser, msg, ev.ClassUID, err)
			}
		}
	}
}

// TestSshd_StrangeStaysBroken (ADR-0050): không ca lớp 0 nào nhận hết. Dòng đăng nhập đổi dạng, dòng gần giống một dạng
// đã liệt kê và dòng lạ vẫn là ErrSyntax, nên một bản OpenSSH đổi định dạng vẫn lộ ở số dòng hỏng thay vì lặng lẽ làm
// luật đăng nhập im.
func TestSshd_StrangeStaysBroken(t *testing.T) {
	both := []string{
		"Failed password for root from 45.9.1.2 port 51234 ssh2 [extra]",
		"Failed password for root from 45.9.1.2:51234 ssh2",
		"Accepted password for root from 45.9.1.2 port 22 tcp",
		"Accepted publickey for a b from 45.9.1.2 port 22 ssh2",
		"Failed publickey for a b from 45.9.1.2 port 1 ssh2: x",
		"Accepted key exchange for root",
		"Authentication failure for root from 45.9.1.2",
		"error: PAM: Authentication failure for root from 45.9.1.2",
		"Login failed for user root from 45.9.1.2",
		"Connection was closed by 10.0.1.5",
		"connection closed by 10.0.1.5 port 5",
		"sshd: Server listening on 0.0.0.0 port 22.",
		"pam_unix(sshd:session): something else",
		"something entirely new",
		"",
		// Không dòng nào khác ghi lần hỏng này, nên cố ý để nó còn hiện.
		"pam_unix(su:auth): authentication failure; logname=an uid=1000 euid=0 tty=pts/0 ruser=an rhost=  user=root",
		"pam_unix(login:auth): check pass; user unknown",
	}
	for _, parser := range []string{"sshd", "linux-auth"} {
		p := compile(t, shippedSource(t, parser))
		for _, msg := range both {
			ev, err := p.Parse(t.Context(), input("<86>Dec 30 10:00:00 web-01 sshd[1]: "+msg))
			if !errors.Is(err, parsers.ErrSyntax) || ev.ClassUID != 0 {
				t.Errorf("%s: %q: class %d, %v; muốn ErrSyntax", parser, msg, ev.ClassUID, err)
			}
		}
	}
}
