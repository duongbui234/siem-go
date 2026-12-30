package installer

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// nextVersion là phiên bản mà các bài nâng cấp đưa bản cài lên, từ testVersion.
const nextVersion = "v1.3.0"

// Mã image mà Docker giả gán cho hai bản.
const (
	oldImageID = "sha256:siem-go:" + testVersion
	newImageID = "sha256:siem-go:" + nextVersion
)

// installedFixture dựng một bản cài testVersion đã xong, trên máy và Docker giả đã có image của bản mới. /metrics đi
// theo image đang chạy, nên phép đọc lại phiên bản thật sự phân biệt được hai bản.
func installedFixture(t *testing.T) (dir string, m *fakeMachine, d *fakeDocker) {
	t.Helper()
	dir = filepath.Join(t.TempDir(), "siem-go")
	m, d = goodMachine(), goodDocker()
	if out, err := run(t, testOptions(dir), m, d); err != nil {
		t.Fatalf("cài: %v\n%s", err, out)
	}
	d.images["siem-go:"+nextVersion] = nextVersion
	d.calls, m.follows = nil, d
	return dir, m, d
}

// upgradeOptions là một lần gõ `siemctl upgrade -dir dir` bằng binary bản mới. Binary là một tệp nhỏ đứng cho chính
// nó.
func upgradeOptions(t *testing.T, dir string) Options {
	t.Helper()
	binary := filepath.Join(t.TempDir(), "siemctl")
	if err := os.WriteFile(binary, []byte("siemctl "+nextVersion), 0o600); err != nil {
		t.Fatal(err)
	}
	return Options{Dir: dir, Version: nextVersion, Binary: binary}
}

// upgrade chạy Upgrade một lần. checkpoint nil là chạy trọn; lỗi nó trả đóng vai "bị giết", context bị huỷ cùng lúc.
func upgrade(t *testing.T, opts Options, m *fakeMachine, d *fakeDocker, checkpoint func(string) error) (string, error) {
	t.Helper()
	var out bytes.Buffer
	in := New(opts, testEnv(), m, d, &out)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if checkpoint != nil {
		in.checkpoint = func(step string) error {
			err := checkpoint(step)
			if err != nil {
				cancel()
			}
			return err
		}
	}
	err := in.Upgrade(ctx)
	return out.String(), err
}

// failSmoke làm sự kiện thử hỏng khi container siem-go đang chạy image id.
func failSmoke(d *fakeDocker, id string) {
	d.fail = func(args []string) error {
		if slices.Contains(args, "smoke") && !slices.Contains(args, "setup") && (id == "" || d.image == id) {
			return errors.New("exit status 1")
		}
		return nil
	}
}

// subtree trả các tệp dưới một thư mục con của bản cài, kèm nội dung.
func subtree(t *testing.T, dir, rel string) []string {
	t.Helper()
	return tree(t, filepath.Join(dir, rel))
}

// step trả bước đã ghi trong upgrade.json.
func stepOf(t *testing.T, dir string) step {
	t.Helper()
	p, err := readProgress(dir)
	if err != nil {
		t.Fatal(err)
	}
	return p.Step
}

// assertUpgraded đòi bản cài đã lên nextVersion trọn vẹn.
func assertUpgraded(t *testing.T, dir string, d *fakeDocker) {
	t.Helper()
	if v, err := readInstalled(dir); err != nil || v != nextVersion {
		t.Errorf("installed = %q, %v", v, err)
	}
	if record := readFile(t, dir, "compose.env"); !strings.Contains(record, "SINGLE_IMAGE=siem-go:"+nextVersion+"\n") {
		t.Errorf("compose.env:\n%s", record)
	}
	if d.image != newImageID {
		t.Errorf("đang chạy %s", d.image)
	}
	if got := stepOf(t, dir); got != stepDone {
		t.Errorf("bước = %q", got)
	}
	if exists(filepath.Join(dir, "stack.new")) {
		t.Error("còn stack.new")
	}
}

// assertLogged đọc upgrade.log của lần nâng cấp hay tiếp quản gần nhất: phải có mọi dòng trong want, và không được có
// giá trị của bất kỳ tệp nào trong secrets/, vì tệp đó nằm lại trên đĩa và người ta hay gửi nó đi khi nhờ giúp.
func assertLogged(t *testing.T, dir string, want ...string) {
	t.Helper()
	logs, err := filepath.Glob(filepath.Join(dir, upgradesDir, "*", logFile))
	if err != nil || len(logs) == 0 {
		t.Fatalf("không có %s: %v", logFile, err)
	}
	slices.Sort(logs)
	data := readFile(t, filepath.Dir(logs[len(logs)-1]), logFile)
	for _, line := range want {
		if !strings.Contains(data, line) {
			t.Errorf("%s thiếu %q:\n%s", logFile, line, data)
		}
	}
	secrets, err := os.ReadDir(filepath.Join(dir, "secrets"))
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range secrets {
		if v := strings.TrimSpace(readFile(t, dir, "secrets/"+e.Name())); v != "" && strings.Contains(data, v) {
			t.Errorf("%s chứa bí mật %s", logFile, e.Name())
		}
	}
}

// TestUpgrade_OK: đường đạt. Dump trước khi tạo bảng, tạo bảng trước khi đổi container, rồi thử; tệp của bản cũ nằm
// trong upgrades/, binary và unit là của bản mới.
func TestUpgrade_OK(t *testing.T) {
	t.Parallel()
	dir, m, d := installedFixture(t)
	secrets := subtree(t, dir, "secrets")
	oldRecord := readFile(t, dir, "compose.env")

	out, err := upgrade(t, upgradeOptions(t, dir), m, d, nil)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	assertUpgraded(t, dir, d)
	assertLogged(t, dir, "Sao lưu PostgreSQL", "Đã lên bản "+nextVersion)

	at := func(part string) int {
		return slices.IndexFunc(d.commands(), func(c string) bool { return strings.Contains(c, part) })
	}
	order := []int{at("pg_dump"), at("pg_restore --list"), at("migrate up"), at("up -d --wait"), at("--force-recreate siem-go"), at("smoke -config")}
	if slices.Contains(order, -1) || !slices.IsSorted(order) {
		t.Errorf("thứ tự lệnh sai %v: %q", order, d.commands())
	}
	for _, c := range d.commands() {
		if strings.Contains(c, "first-admin") || strings.HasPrefix(c, "down") {
			t.Errorf("nâng cấp không được chạy %q", c)
		}
	}

	works, err := filepath.Glob(filepath.Join(dir, upgradesDir, "*"))
	if err != nil || len(works) != 1 {
		t.Fatalf("thư mục sao lưu: %v, %v", works, err)
	}
	info, err := os.Stat(filepath.Join(works[0], dumpFile))
	if err != nil || info.Mode().Perm() != 0o600 || info.Size() == 0 {
		t.Errorf("bản dump: %v, %v", info, err)
	}
	if got := readFile(t, works[0], "compose.env"); got != oldRecord {
		t.Errorf("bản chép compose.env không phải bản cũ:\n%s", got)
	}
	if !exists(filepath.Join(works[0], "stack", "single", "compose.yaml")) || !exists(filepath.Join(works[0], "siem.yaml")) {
		t.Error("thiếu bản chép stack/ hay siem.yaml")
	}
	if got := readFile(t, dir, hostBinary); got != "siemctl "+nextVersion {
		t.Errorf("bin/siemctl = %q", got)
	}
	for _, f := range []string{hostWrapper, "siem-go.service", "siem-go-backup.timer", "siem-go-restore-verify.service"} {
		if !exists(filepath.Join(dir, f)) {
			t.Errorf("thiếu %s", f)
		}
	}
	if got := subtree(t, dir, "secrets"); !slices.Equal(got, secrets) {
		t.Error("nâng cấp đổi bí mật đã có")
	}
}

// TestUpgrade_SmokeFail_Rollback: bản mới hỏng sau khi đã đổi container, ở bất cứ chỗ nào, thì bản cũ chạy lại đúng
// như trước và lệnh trả ErrRolledBack.
func TestUpgrade_SmokeFail_Rollback(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		rig  func(d *fakeDocker) // làm bản mới hỏng
	}{
		{"sự kiện thử không đi được", func(d *fakeDocker) { failSmoke(d, newImageID) }},
		{"siem-go bản mới không bật được", func(d *fakeDocker) {
			d.fail = func(args []string) error {
				last := d.calls[len(d.calls)-1]
				if args[0] == "up" && slices.Contains(args, serviceSIEM) && setting(last, keyImage) == "siem-go:"+nextVersion {
					return errors.New("exit status 1")
				}
				return nil
			}
		}},
		{"container cũ còn chạy", func(d *fakeDocker) { d.stale = oldImageID }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, m, d := installedFixture(t)
			record, stack := readFile(t, dir, "compose.env"), subtree(t, dir, "stack")
			tt.rig(d)

			out, err := upgrade(t, upgradeOptions(t, dir), m, d, nil)
			if !errors.Is(err, ErrRolledBack) || errors.Is(err, ErrRollbackFailed) {
				t.Fatalf("lỗi = %v\n%s", err, out)
			}
			if got := readFile(t, dir, "compose.env"); got != record {
				t.Errorf("compose.env không trở lại bản cũ:\n%s", got)
			}
			if got := subtree(t, dir, "stack"); !slices.Equal(got, stack) {
				t.Error("stack/ không trở lại bản cũ")
			}
			if v, _ := readInstalled(dir); v != testVersion {
				t.Errorf("installed = %q", v)
			}
			if d.image != oldImageID || !slices.Contains(d.running, serviceSIEM) {
				t.Errorf("đang chạy %s, %v", d.image, d.running)
			}
			if got := stepOf(t, dir); got != stepRolledBack {
				t.Errorf("bước = %q", got)
			}
			assertLogged(t, dir, "Bản mới hỏng: ", "Quay lui về "+testVersion, "đã chạy lại và qua sự kiện thử")
		})
	}
}

// TestUpgrade_Interrupted: Ctrl-C giữa lúc thử bản mới. Quay lui vẫn chạy trọn bằng context riêng, và người vừa bấm
// phím không bị báo là bản mới hỏng.
func TestUpgrade_Interrupted(t *testing.T) {
	t.Parallel()
	dir, m, d := installedFixture(t)
	interrupted := false
	out, err := upgrade(t, upgradeOptions(t, dir), m, d, func(s string) error {
		if !interrupted && strings.Contains(s, "smoke -config") {
			interrupted = true
			return context.Canceled
		}
		return nil
	})
	if !errors.Is(err, ErrRolledBack) || !strings.HasPrefix(err.Error(), "interrupted, ") {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	if strings.Contains(out, "Bản mới hỏng") || !strings.Contains(out, "Bị ngắt giữa lúc đổi") {
		t.Errorf("lời báo sai:\n%s", out)
	}
	if d.image != oldImageID || stepOf(t, dir) != stepRolledBack {
		t.Errorf("đang chạy %s, bước %q", d.image, stepOf(t, dir))
	}
}

// TestUpgrade_RollbackFails: quay lui cũng hỏng thì lỗi riêng (mã thoát 2) kèm việc phải làm; lần chạy sau, khi đã sửa,
// quay lui trước rồi mới nâng cấp lại.
func TestUpgrade_RollbackFails(t *testing.T) {
	t.Parallel()
	dir, m, d := installedFixture(t)
	failSmoke(d, "")
	opts := upgradeOptions(t, dir)
	out, err := upgrade(t, opts, m, d, nil)
	if !errors.Is(err, ErrRollbackFailed) || errors.Is(err, ErrRolledBack) {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	if !strings.Contains(out, "QUAY LUI HỎNG") || stepOf(t, dir) != stepRollbackFailed {
		t.Errorf("bước %q:\n%s", stepOf(t, dir), out)
	}

	d.fail = nil
	out, err = upgrade(t, opts, m, d, nil)
	if err != nil {
		t.Fatalf("chạy lại: %v\n%s", err, out)
	}
	if !strings.Contains(out, "quay lui") {
		t.Errorf("không quay lui trước:\n%s", out)
	}
	assertUpgraded(t, dir, d)
}

// TestUpgrade_FailBeforeSwap: hỏng ở sao lưu hay tạo bảng thì container và tệp của bản đang chạy không đổi.
func TestUpgrade_FailBeforeSwap(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		fail string // từ của lệnh hỏng
		want string
	}{
		{"pg_dump hỏng, như khi đầy đĩa", "pg_dump", "dump PostgreSQL"},
		{"bản dump không đọc lại được", "pg_restore", "cannot be read back"},
		{"tạo bảng hỏng", "migrate", "create the new tables"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, m, d := installedFixture(t)
			record, stack := readFile(t, dir, "compose.env"), subtree(t, dir, "stack")
			d.fail = func(args []string) error {
				if slices.Contains(args, tt.fail) {
					return errors.New("exit status 1")
				}
				return nil
			}
			out, err := upgrade(t, upgradeOptions(t, dir), m, d, nil)
			if err == nil || errors.Is(err, ErrRolledBack) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v\n%s", err, out)
			}
			if readFile(t, dir, "compose.env") != record || !slices.Equal(subtree(t, dir, "stack"), stack) {
				t.Error("tệp của bản đang chạy đã đổi")
			}
			if slices.ContainsFunc(d.commands(), func(c string) bool { return strings.HasPrefix(c, "up ") }) {
				t.Errorf("đã đụng container: %q", d.commands())
			}
			if exists(filepath.Join(dir, "stack.new")) {
				t.Error("còn stack.new")
			}
			if partial, _ := filepath.Glob(filepath.Join(dir, upgradesDir, "*", "*.part")); len(partial) > 0 {
				t.Errorf("còn bản dump dở: %v", partial)
			}
		})
	}
}

// TestUpgrade_ResumeFromState: bị giết trước bất kỳ việc nào rồi chạy lại thì ra bản cài đã nâng cấp trọn vẹn. Bị giết
// khi đã đổi container thì lần sau quay lui trước.
func TestUpgrade_ResumeFromState(t *testing.T) {
	t.Parallel()
	dir, m, d := installedFixture(t)
	var steps []string
	if out, err := upgrade(t, upgradeOptions(t, dir), m, d, func(s string) error {
		steps = append(steps, s)
		return nil
	}); err != nil {
		t.Fatalf("lần chạy trọn: %v\n%s", err, out)
	}
	for _, want := range []string{"state backup", "state prepare", "state migrate", "state swap", "state verify", "state finish", "state done"} {
		if !slices.Contains(steps, want) {
			t.Fatalf("thiếu %q: %v", want, steps)
		}
	}

	for i, name := range steps {
		t.Run(strings.ReplaceAll(name, "/", "_"), func(t *testing.T) {
			t.Parallel()
			dir, m, d := installedFixture(t)
			opts := upgradeOptions(t, dir)
			seen := 0
			out, err := upgrade(t, opts, m, d, func(string) error {
				if seen++; seen > i {
					return errKilled
				}
				return nil
			})
			if !errors.Is(err, errKilled) {
				t.Fatalf("lần bị giết: %v\n%s", err, out)
			}
			left := stepOf(t, dir)
			d.calls = nil
			out, err = upgrade(t, opts, m, d, nil)
			if err != nil {
				t.Fatalf("chạy lại (bước dở %q): %v\n%s", left, err, out)
			}
			// Kê tường minh thay vì hỏi left.changed(): đó chính là thứ đang được thử.
			changed := left == stepSwap || left == stepVerify
			if rolledBack := strings.Contains(out, "quay lui về "+testVersion); rolledBack != changed {
				t.Errorf("bước dở %q mà quay lui = %v:\n%s", left, rolledBack, out)
			}
			assertUpgraded(t, dir, d)
		})
	}
}

// TestUpgrade_Refuses: những trường hợp dừng ở bước kiểm, không đổi gì.
func TestUpgrade_Refuses(t *testing.T) {
	t.Parallel()
	// otherKafka đổi image kafka trong stack đang cài, như thể bản mới muốn một Kafka khác.
	otherKafka := func(t *testing.T, dir string) {
		t.Helper()
		path := composeFile(dir, "stack")
		data := readFile(t, dir, "stack/single/compose.yaml")
		data = strings.Replace(data, "image: apache/kafka:", "image: apache/kafka-cu:", 1)
		if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tt := range []struct {
		name string
		rig  func(t *testing.T, dir string, m *fakeMachine, d *fakeDocker)
		want string
	}{
		{"image kafka đổi mà thiếu -stores", func(t *testing.T, dir string, _ *fakeMachine, _ *fakeDocker) { otherKafka(t, dir) }, "kafka; run again with -stores"},
		{"image postgres đổi mà thiếu -stores", func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) { d.postgres = "sha256:khac" }, "postgres; run again with -stores"},
		{"siem-go không chạy", func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) { d.running = storeServices[:3:3] }, "not running"},
		{"bản đang chạy không ready", func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) { m.ready = 503 }, "not ready"},
		{"tên image cũ đã trỏ sang chỗ khác", func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) { d.image = "sha256:khac" }, "no longer names the running image"},
		{"thư mục cài hết chỗ cho bản dump", func(_ *testing.T, _ string, m *fakeMachine, _ *fakeDocker) { m.free = 1 << 20 }, "the database dump needs"},
		{"image mang phiên bản khác", func(_ *testing.T, _ string, _ *fakeMachine, d *fakeDocker) { d.images["siem-go:"+nextVersion] = "v9" }, "fails 1 of the upgrade requirements"},
		{"cài chưa xong lần nào", func(t *testing.T, dir string, _ *fakeMachine, _ *fakeDocker) {
			t.Helper()
			if err := os.Remove(filepath.Join(dir, installedFile)); err != nil {
				t.Fatal(err)
			}
		}, "never finished"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, m, d := installedFixture(t)
			tt.rig(t, dir, m, d)
			before := tree(t, dir)
			out, err := upgrade(t, upgradeOptions(t, dir), m, d, nil)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("lỗi = %v, muốn %q\n%s", err, tt.want, out)
			}
			if after := tree(t, dir); !slices.Equal(after, before) {
				t.Errorf("thư mục cài đã đổi: %v", after)
			}
			for _, c := range d.commands() {
				if !strings.Contains(c, "psql") {
					t.Errorf("đã chạy %q", c)
				}
			}
		})
	}
}

// TestUpgrade_NothingToDo: chạy lại đúng bản đang cài thì không sao lưu, không đổi container.
func TestUpgrade_NothingToDo(t *testing.T) {
	t.Parallel()
	dir, m, d := installedFixture(t)
	opts := upgradeOptions(t, dir)
	opts.Version = testVersion
	before := tree(t, dir)
	out, err := upgrade(t, opts, m, d, nil)
	if err != nil || !strings.Contains(out, "không có gì để nâng cấp") {
		t.Fatalf("lỗi = %v:\n%s", err, out)
	}
	if !slices.Equal(tree(t, dir), before) || len(d.calls) != 0 {
		t.Errorf("đã đổi gì đó: %q", d.commands())
	}
}

// TestUpgrade_Stores: có -stores thì image kho đổi được, tải trước khi đổi; quay lui thì image kho Ở LẠI bản mới, phần
// còn lại của compose.yaml trở về bản cũ.
func TestUpgrade_Stores(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name   string
		broken bool
	}{
		{"đạt", false},
		{"quay lui giữ image kho mới", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			dir, m, d := installedFixture(t)
			product := readFile(t, dir, "stack/single/compose.yaml")
			want, err := storeImages([]byte(product))
			if err != nil {
				t.Fatal(err)
			}
			old := strings.Replace(product, "image: apache/kafka:", "image: apache/kafka-cu:", 1)
			old = strings.Replace(old, "name: ${SINGLE_PROJECT", "x-ban-cu: true\nname: ${SINGLE_PROJECT", 1)
			if err := os.WriteFile(composeFile(dir, "stack"), []byte(old), 0o600); err != nil {
				t.Fatal(err)
			}
			if tt.broken {
				failSmoke(d, newImageID)
			}
			opts := upgradeOptions(t, dir)
			opts.Stores = true
			out, err := upgrade(t, opts, m, d, nil)
			if tt.broken != errors.Is(err, ErrRolledBack) || !tt.broken && err != nil {
				t.Fatalf("lỗi = %v\n%s", err, out)
			}
			if !slices.Contains(d.commands(), "pull --policy missing kafka clickhouse") {
				t.Errorf("không tải image kho trước: %q", d.commands())
			}
			now := readFile(t, dir, "stack/single/compose.yaml")
			images, err := storeImages([]byte(now))
			if err != nil {
				t.Fatal(err)
			}
			if images[serviceKafka] != want[serviceKafka] {
				t.Errorf("kafka = %s, muốn %s", images[serviceKafka], want[serviceKafka])
			}
			if hasOld := strings.Contains(now, "x-ban-cu"); hasOld != tt.broken {
				t.Errorf("phần còn lại của compose.yaml cũ = %v, muốn %v", hasOld, tt.broken)
			}
		})
	}
}

// TestInstall_WhileUpgradeUnfinished: `install` không được đụng vào một bản đang đổi container dở.
func TestInstall_WhileUpgradeUnfinished(t *testing.T) {
	t.Parallel()
	dir, m, d := installedFixture(t)
	failSmoke(d, "")
	if out, err := upgrade(t, upgradeOptions(t, dir), m, d, nil); !errors.Is(err, ErrRollbackFailed) {
		t.Fatalf("lỗi = %v\n%s", err, out)
	}
	d.fail, d.calls = nil, nil
	out, err := run(t, testOptions(dir), m, d)
	if err == nil || !strings.Contains(err.Error(), "upgrade of "+dir+" is unfinished") || len(d.calls) != 0 {
		t.Errorf("lỗi = %v, lệnh %q\n%s", err, d.commands(), out)
	}
}

// TestPruneUpgrades: chỉ giữ ba thư mục sao lưu mới nhất, xếp theo tên là giờ.
func TestPruneUpgrades(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	for _, name := range []string{"20260105T000000Z", "20260101T000000Z", "20260104T000000Z", "20260102T000000Z", "20260103T000000Z"} {
		writeFiles(t, dir, map[string]string{upgradesDir + "/" + name + "/" + dumpFile: "x"})
	}
	in := &Installer{dir: dir}
	if err := in.pruneUpgrades(); err != nil {
		t.Fatal(err)
	}
	var left []string
	entries, err := os.ReadDir(filepath.Join(dir, upgradesDir))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if want := []string{"20260103T000000Z", "20260104T000000Z", "20260105T000000Z"}; !slices.Equal(left, want) {
		t.Errorf("còn %v, muốn %v", left, want)
	}
}
