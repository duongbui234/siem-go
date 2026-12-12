package loggen

import (
	"fmt"
	"math/rand/v2"
	"time"
)

// SSHD mô phỏng log của OpenSSH server trên các máy bastion (máy nhảy để vào
// mạng nội bộ). Các dòng dưới đây là định dạng THẬT của OpenSSH: SIEM nào cũng
// có parser cho chúng, và brute force SSH là use case kinh điển số 1.
//
// Một điểm thực tế: ngay cả lúc "bình thường", máy mở cổng 22 ra Internet vẫn
// bị bot quét liên tục. Nên traffic nền cũng có vài dòng Failed password từ
// IP ngoài. Detector giỏi phải phân biệt tiếng ồn nền với tấn công thật.
type SSHD struct{}

// Kind trả loại nguồn của bộ sinh.
func (SSHD) Kind() Kind { return KindSSHD }

var (
	sshUsers      = []string{"deploy", "ubuntu", "duong", "linh", "ansible", "backup"}
	sshNoiseUsers = []string{"root", "admin", "test", "oracle", "postgres", "user", "pi"}
)

// Next sinh một bản ghi thường (không thuộc kịch bản) tại thời điểm t.
func (SSHD) Next(t time.Time, tenant string, rng *rand.Rand) Record {
	r := Record{
		Time:     t,
		Tenant:   tenant,
		Host:     hostName(tenant, "bastion", 1+rng.IntN(2)),
		App:      "sshd",
		PID:      1000 + rng.IntN(60000),
		Facility: FacilityAuthPriv,
		Severity: SeverityInfo,
		Kind:     KindSSHD,
	}

	user := oneOf(rng, sshUsers) // giả sử chọn "deploy"
	ip := internalIP(rng)        // giả sử nhận "10.0.1.5"
	port := ephemeralPort(rng)   // giả sử nhận 51514

	// switch không cần `break`: Go không "rơi" xuống case sau (ngược với JS).
	switch n := rng.IntN(100); { // giả sử n = 70 ⇒ bỏ qua hai case đầu
	case n < 40:
		r.Message = fmt.Sprintf("Accepted publickey for %s from %s port %d ssh2: ED25519 SHA256:%s",
			user, ip, port, fakeFingerprint(rng))
	case n < 65:
		r.Message = fmt.Sprintf("pam_unix(sshd:session): session opened for user %s(uid=%d) by (uid=0)",
			user, 1000+rng.IntN(20))
	case n < 85: // 70 < 85 đúng ⇒ chạy case này rồi ra khỏi switch
		r.Message = fmt.Sprintf("Disconnected from user %s %s port %d", user, ip, port) // "Disconnected from user deploy 10.0.1.5 port 51514"
	case n < 95:
		// Tiếng ồn nền: bot Internet thử mật khẩu.
		r.Severity = SeverityNotice
		r.Message = fmt.Sprintf("Failed password for invalid user %s from %s port %d ssh2",
			oneOf(rng, sshNoiseUsers), externalIP(rng), ephemeralPort(rng))
	default:
		r.Message = fmt.Sprintf("Connection closed by authenticating user %s %s port %d [preauth]",
			oneOf(rng, sshNoiseUsers), externalIP(rng), ephemeralPort(rng))
	}
	return r
}

// fakeFingerprint sinh chuỗi base64 43 ký tự giống fingerprint SHA256 của khoá SSH.
func fakeFingerprint(rng *rand.Rand) string {
	const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	b := make([]byte, 43) // make cấp phát slice có sẵn độ dài 43, mọi phần tử = 0
	for i := range b {    // `range` trên slice cho chỉ số (và giá trị nếu cần)
		b[i] = alphabet[rng.IntN(len(alphabet))] // i = 0, nếu rút 2 ⇒ b[0] = 'C'
	}
	return string(b)
}
