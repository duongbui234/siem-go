package tlsconf_test

import (
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Seam: deploy/single/renew-ca.sh chạy thật bằng bash và openssl, ở đúng bố cục của một bản triển khai (certs.sh đứng
// cạnh nó), với compose.sh, docker, curl và sleep giả. compose.sh giả nhớ mỗi bên gửi đang tin CA nào (lúc nó được
// khởi động lại) và siem-go đang đưa chứng chỉ nào (lúc nó được tạo lại), rồi sau mỗi thay đổi hỏi openssl, thư viện
// mà Vector dùng, hai thứ đó còn khớp không. Không khớp dù một lúc là lúc đó log không gửi được.

// fakeCompose đứng thay deploy/single/compose.sh. $STUB là thư mục trạng thái của bài.
const fakeCompose = `#!/usr/bin/env bash
set -euo pipefail
dir=$1; shift
# check ghi một dòng HONG khi có bên gửi không tin chứng chỉ mà siem-go đang đưa.
check() {
  local s
  for s in vector loggen; do
    openssl verify -CAfile "$STUB/$s.trusts" "$STUB/siem-go.serves" >/dev/null 2>&1 || echo "HONG sau '$1': $s không tin chứng chỉ đang đưa" >>"$STUB/log"
  done
}
echo "compose $*" >>"$STUB/log"
case "$*" in
  "ps --status running --services") printf 'kafka\nclickhouse\npostgres\nsiem-go\nvector\nloggen\n' ;;
  "ps --all --quiet "*) echo "id-$4" ;;
  "restart "*)
    shift
    for s; do cp "$dir/certs/public/ca.crt" "$STUB/$s.trusts"; check "restart $s"; done ;;
  "up -d --force-recreate --no-deps siem-go")
    if [ -e "$STUB/fail-up" ]; then rm "$STUB/fail-up"; echo "up giả hỏng" >&2; exit 1; fi
    cp "$dir/certs/public/ingest.crt" "$STUB/siem-go.serves"
    cp "$dir/certs/ingest.key" "$STUB/siem-go.key"
    check "tạo lại siem-go" ;;
  *"source cert list") cat "$STUB/certlist" ;;
  *) echo "compose giả không biết lệnh: $*" >&2; exit 1 ;;
esac
`

// oldInstall dựng một bản cài kiểu cũ: chứng chỉ nằm ngay trong certs/, CA không giới hạn tên, web chưa TLS. Nó chạy
// setup.sh thật cho siem.yaml và compose.env rồi thay phần chứng chỉ bằng đúng thứ setup.sh cũ sinh.
func oldInstall(t *testing.T) (dir string) {
	t.Helper()
	dir = t.TempDir()
	shell(t, `
"$1" "$2" >/dev/null
rm -rf "$2/certs"; mkdir "$2/certs"; cd "$2/certs"
openssl ecparam -name prime256v1 -genkey -noout -out ca.key
openssl req -x509 -new -key ca.key -sha256 -days 825 -subj "/O=siem-go/CN=siem-go ingest CA" \
  -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
. "$3"
certs_issue . ./ingest "/O=siem-go/CN=ingest" serverAuth "DNS:localhost,IP:127.0.0.1" >/dev/null
chmod 0644 ca.crt ingest.crt
`, repoRoot+"/deploy/single/setup.sh", dir, certsLib(t))
	return dir
}

// certsLib là đường tuyệt đối tới scripts/certs.sh, cho đoạn bash đổi thư mục làm việc.
func certsLib(t *testing.T) string {
	t.Helper()
	path, err := filepath.Abs(repoRoot + "/scripts/certs.sh")
	if err != nil {
		t.Fatal(err)
	}
	return path
}

// release chép renew-ca.sh và certs.sh vào một thư mục như releases/<bản>/single, cùng các lệnh giả.
func release(t *testing.T) (script string, env []string, stub string) {
	t.Helper()
	tree, stub, bin := t.TempDir(), t.TempDir(), t.TempDir()
	shell(t, `cp "$1/deploy/single/renew-ca.sh" "$1/scripts/certs.sh" "$2/"`, repoRoot, tree)
	for name, body := range map[string]string{
		filepath.Join(tree, "compose.sh"): fakeCompose,
		filepath.Join(bin, "docker"):      "#!/bin/sh\necho running\n",
		filepath.Join(bin, "curl"):        "#!/bin/sh\nexit 0\n",
		filepath.Join(bin, "sleep"):       "#!/bin/sh\nexit 0\n",
	} {
		if err := os.WriteFile(name, []byte(body), 0o700); err != nil { //nolint:gosec // G306: tệp chạy được của bài
			t.Fatal(err)
		}
	}
	env = append(os.Environ(), "STUB="+stub, "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return filepath.Join(tree, "renew-ca.sh"), env, stub
}

// read trả nội dung tệp; dừng bài khi không đọc được.
func read(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // G304: tệp trong thư mục tạm của bài
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// bundle đọc mọi chứng chỉ trong một tệp PEM.
func bundle(t *testing.T, path string) []*x509.Certificate {
	t.Helper()
	var out []*x509.Certificate
	for block, rest := pem.Decode([]byte(read(t, path))); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		out = append(out, cert)
	}
	return out
}

// TestRenewCA_SendersKeepTrust_T64: một lệnh thay CA không bao giờ để Vector hay loggen rơi vào lúc không tin chứng
// chỉ đang đưa, kể cả khi lượt đầu hỏng giữa chừng và phải chạy lại; xong thì CA cũ không còn được tin, CA mới có
// giới hạn tên, web bật TLS khi có --name, và CA cũ chỉ còn dùng để nhận chứng chỉ client đã cấp.
func TestRenewCA_SendersKeepTrust_T64(t *testing.T) {
	t.Parallel()
	const active = "CERT          SOURCE  CREATED               REVOKED\n0123456789ab  web-01  2026-12-28T00:00:00Z  -\n"
	const revoked = "CERT          SOURCE  CREATED               REVOKED\n0123456789ab  web-01  2026-12-28T00:00:00Z  2026-12-29T00:00:00Z\n"
	for _, tt := range []struct {
		name     string
		args     []string
		certs    string // đầu ra của `siemctl source cert list`
		failOnce bool   // lần tạo lại siem-go đầu tiên hỏng
		web      bool
		keepOld  bool // client_ca phải còn CA cũ
	}{
		{name: "không tên, không chứng chỉ client", certs: revoked},
		{name: "mở web cho máy khác", args: []string{"--name", "may-siem.lan", "--ip", "192.168.1.10"}, certs: revoked, web: true},
		{name: "còn chứng chỉ client của CA cũ", certs: active, keepOld: true},
		{name: "hỏng giữa chừng rồi chạy lại", args: []string{"--name", "may-siem.lan"}, certs: active, failOnce: true, web: true, keepOld: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir := oldInstall(t)
			certs := filepath.Join(dir, "certs")
			oldCA := bundle(t, filepath.Join(certs, "ca.crt"))[0]
			script, env, stub := release(t)
			shell(t, `cp "$1/ca.crt" "$2/vector.trusts"; cp "$1/ca.crt" "$2/loggen.trusts"; cp "$1/ingest.crt" "$2/siem-go.serves"`, certs, stub)
			if err := os.WriteFile(filepath.Join(stub, "certlist"), []byte(tt.certs), 0o600); err != nil {
				t.Fatal(err)
			}
			run := func(args ...string) (string, error) {
				cmd := exec.CommandContext(t.Context(), "bash", append([]string{script, dir}, args...)...) //nolint:gosec // G204: bản chép của renew-ca.sh trong thư mục tạm
				cmd.Env = env
				out, err := cmd.CombinedOutput()
				return string(out), err
			}
			if tt.failOnce {
				if err := os.WriteFile(filepath.Join(stub, "fail-up"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if out, err := run(tt.args...); err == nil {
					t.Fatalf("lượt hỏng mà lệnh vẫn thoát 0:\n%s", out)
				}
			}
			out, err := run(tt.args...)
			if err != nil {
				t.Fatalf("renew-ca: %v\n%s\n%s", err, out, read(t, filepath.Join(stub, "log")))
			}
			if log := read(t, filepath.Join(stub, "log")); strings.Contains(log, "HONG") {
				t.Errorf("có lúc bên gửi không tin chứng chỉ đang đưa:\n%s", log)
			}

			trusted := bundle(t, filepath.Join(stub, "vector.trusts"))
			if len(trusted) != 1 || trusted[0].Equal(oldCA) || !trusted[0].PermittedDNSDomainsCritical {
				t.Fatalf("xong mà Vector tin %d CA, muốn đúng một CA mới có giới hạn tên", len(trusted))
			}
			newCA := trusted[0]
			served := bundle(t, filepath.Join(stub, "siem-go.serves"))[0]
			if err := served.CheckSignatureFrom(newCA); err != nil {
				t.Errorf("chứng chỉ đang đưa không do CA mới ký: %v", err)
			}
			if !bundle(t, filepath.Join(certs, "public", "ca.crt"))[0].Equal(newCA) || !bundle(t, filepath.Join(certs, "ca.crt"))[0].Equal(newCA) {
				t.Error("certs/ca.crt hay certs/public/ca.crt không phải CA mới")
			}
			shell(t, `[ "$(openssl pkey -in "$1/ca.key" -pubout)" = "$(openssl x509 -in "$1/ca.crt" -pubkey -noout)" ]
				[ "$(openssl pkey -in "$2/siem-go.key" -pubout)" = "$(openssl x509 -in "$2/siem-go.serves" -pubkey -noout)" ]
				[ "$(stat -c %a "$1/ca.key")" = 600 ]; [ "$(stat -c %a "$1/ingest.key")" = 600 ]; [ ! -e "$1/renew" ]`, certs, stub)

			siemYAML := read(t, filepath.Join(dir, "siem.yaml"))
			if got := strings.Contains(siemYAML, "\n  tls_cert: /etc/siem-go/certs/ingest.crt\n  tls_key: /run/secrets/ingest.key\nrecovery:"); got != tt.web {
				t.Errorf("web bật TLS = %v, muốn %v:\n%s", got, tt.web, siemYAML)
			}
			if tt.web && !strings.Contains(siemYAML, "\n  listen_addr: \":8087\"\n") {
				t.Errorf("api.listen_addr không mở ra mạng ở cổng cũ:\n%s", siemYAML)
			}
			clientCA := filepath.Join(certs, "public", "ca.crt")
			if strings.Contains(siemYAML, "client_ca: /etc/siem-go/certs/client-ca.crt") {
				clientCA = filepath.Join(certs, "public", "client-ca.crt")
			}
			var oldKept, newKept bool
			for _, c := range bundle(t, clientCA) {
				oldKept, newKept = oldKept || c.Equal(oldCA), newKept || c.Equal(newCA)
			}
			if oldKept != tt.keepOld || !newKept {
				t.Errorf("client_ca (%s): CA cũ %v (muốn %v), CA mới %v", filepath.Base(clientCA), oldKept, tt.keepOld, newKept)
			}
		})
	}
}
