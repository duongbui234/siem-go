package installer

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strings"

	"github.com/duongbui234/siem-go/deploy"
)

// Những thứ bản cài để trên máy chủ, ngoài container: bản chép của chính siemctl, lệnh bọc $dir/siemctl, và các unit
// systemd. siemctl chỉ ghi tệp; bật unit cần sudo nên để người cài gõ.

const (
	// hostBinary là bản chép của siemctl đang chạy, để unit systemd và lệnh bọc không phụ thuộc tệp người cài tải về
	// để ở đâu.
	hostBinary = "bin/siemctl"
	// hostWrapper là lệnh bọc: `$dir/siemctl backup run` chạy đúng binary trên đúng bản cài.
	hostWrapper = "siemctl"
)

// writeHostFiles ghi binary, lệnh bọc và các unit. Chạy lại được; tệp đã đúng thì không đụng tới. opts.Binary rỗng thì
// không chép binary (test).
func (in *Installer) writeHostFiles() error {
	if in.opts.Binary != "" {
		data, err := os.ReadFile(in.opts.Binary)
		if err != nil {
			return fmt.Errorf("copy siemctl into the installation: %w", err)
		}
		if err := in.makeDir(filepath.Dir(hostBinary), 0o755); err != nil {
			return err
		}
		if err := in.write(hostBinary, data, 0o755); err != nil {
			return err
		}
	}
	if err := in.write(hostWrapper, wrapperScript(in.dir), 0o755); err != nil {
		return err
	}
	// Bản thử không có unit: tên unit trùng với bản thật, cài vào systemd là đè mất lịch sao lưu của bản thật.
	if in.set.demo() {
		return nil
	}
	units, err := unitFiles(in.dir)
	if err != nil {
		return err
	}
	for name, data := range units {
		if err := in.write(name, data, 0o644); err != nil {
			return err
		}
	}
	return nil
}

// wrapperScript soạn lệnh bọc. Đường dẫn đặt trong nháy đơn để thư mục có dấu cách vẫn chạy đúng.
func wrapperScript(dir string) []byte {
	quote := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
	return []byte("#!/bin/sh\n# Do siemctl sinh: lệnh siemctl của đúng bản cài này.\nexec " +
		quote(filepath.Join(dir, hostBinary)) + " -dir " + quote(dir) + " \"$@\"\n")
}

// unitFiles soạn các unit systemd của bản cài ở dir từ cùng mẫu mà deploy/single/setup.sh dùng: chỉ cách gọi compose và
// script tạm dừng chuông là khác. Unit dịch vụ không bắt buộc (container tự bật lại theo restart: always); hai timer
// thì cần để có sao lưu và khôi phục thử (TD-76).
func unitFiles(dir string) (map[string][]byte, error) {
	name := os.Getenv("USER")
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	if name == "" {
		return nil, errors.New("cannot tell which user runs the install, needed for the heartbeat units")
	}
	replace := strings.NewReplacer(
		"@COMPOSE@", filepath.Join(dir, hostWrapper)+" compose",
		"@PAUSE@", "/bin/bash "+filepath.Join(dir, "stack/single/heartbeat-pause.sh")+" "+dir,
		"@DIR@", dir,
		"@USER@", name,
	)
	units := map[string][]byte{}
	err := fs.WalkDir(deploy.Units, "single", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		data, err := deploy.Units.ReadFile(path)
		units[filepath.Base(path)] = []byte(replace.Replace(string(data)))
		return err
	})
	return units, err
}

// unitHint là lệnh sudo để systemd nhận các unit, in sau khi cài hay tiếp quản.
func (in *Installer) unitHint() []string {
	at := func(name string) string { return filepath.Join(in.dir, name) }
	return []string{
		"sudo systemctl enable --now " + at("siem-go.service"),
		"sudo systemctl link " + at("siem-go-backup.service") + " " + at("siem-go-restore-verify.service"),
		"sudo systemctl enable --now " + at("siem-go-backup.timer") + " " + at("siem-go-restore-verify.timer"),
	}
}

// HostEnvironment dựng tệp cấu hình và môi trường cho một lệnh siemctl chạy thẳng trên máy chủ của bản cài ở dir: sao
// lưu, phiếu khôi phục và khôi phục thử điều khiển Docker và cầm khoá đọc bản lưu, hai thứ không bao giờ vào container.
// Môi trường gồm đúng những gì compose nhận, mọi bí mật trong secrets/ (kể cả khoá riêng của người vận hành) và
// recovery.env. base là môi trường của người gõ; biến SIEM_*, SINGLE_* của họ bị bỏ.
func HostEnvironment(dir string, base []string) (configPath string, env []string, err error) {
	dir, s, err := loadInstalled(dir)
	if err != nil {
		return "", nil, err
	}
	if env, err = composeEnvironment(base, dir, s); err != nil {
		return "", nil, err
	}
	set := map[string]bool{}
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		set[name] = true
	}
	entries, err := os.ReadDir(filepath.Join(dir, "secrets"))
	if err != nil {
		return "", nil, fmt.Errorf("read the secrets: %w (run as the user who installed)", err)
	}
	for _, e := range entries {
		if set[e.Name()] || !envName.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		data, err := os.ReadFile(filepath.Join(dir, "secrets", e.Name())) //nolint:gosec // G304: tệp của chính bản cài
		if err != nil {
			return "", nil, err
		}
		env = append(env, e.Name()+"="+strings.TrimRight(string(data), "\r\n"))
	}
	recovery, err := optionalFile(filepath.Join(dir, "recovery.env"))
	if err != nil {
		return "", nil, fmt.Errorf("read recovery.env: %w (run as the user who installed)", err)
	}
	for _, p := range parseEnvFile(recovery) {
		env = append(env, p.key+"="+p.value)
	}
	env = append(env, "SINGLE_VERIFY_FILE="+filepath.Join(dir, "stack", "single", "verify.compose.yaml"))
	return filepath.Join(dir, "siem.yaml"), env, nil
}
