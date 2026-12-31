package installer

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
)

// `siemctl upgrade` (LLD 13 mục 3.8), chạy bằng binary của bản MỚI vì tệp triển khai nhúng trong nó. Bảy bước: kiểm,
// sao lưu, chuẩn bị, tạo bảng, đổi, thử, xong. Bốn bước đầu không đụng container đang chạy; hỏng ở bước đổi hay bước
// thử thì quay lui. PostgreSQL không bao giờ được tự khôi phục từ bản dump: làm vậy là mất mọi thứ ghi sau nó.

var (
	// ErrRolledBack báo bước đổi hay bước thử không xong, và bản cũ đã chạy lại.
	ErrRolledBack = errors.New("the previous version was restored")
	// ErrRollbackFailed báo quay lui cũng hỏng; người vận hành phải làm tay. siemctl thoát mã 2.
	ErrRollbackFailed = errors.New("the rollback failed too, the installation needs a person")
)

// Hạn và ngưỡng của nâng cấp (LLD 13 mục 5).
const (
	upgradeReadyTimeout = 3 * time.Minute
	smokeTimeout        = 2 * time.Minute
	dumpTimeout         = 30 * time.Minute
	// rollbackTimeout là hạn của cả lần quay lui: nó chạy bằng context riêng, nên phải tự có hạn.
	rollbackTimeout = 15 * time.Minute
	storeWait       = "600"
	keptUpgrades    = 3
	// dumpSpare là chỗ trống ở thư mục cài ngoài cỡ database; dockerSpare là chỗ tối thiểu ở ổ của Docker.
	dumpSpare   = 1 * gib
	dockerSpare = 5 * gib
)

// upgradesDir chứa bản dump và tệp cũ của từng lần nâng cấp, mỗi lần một thư mục đặt tên theo giờ.
const upgradesDir = "upgrades"

// Upgrade đưa bản cài ở opts.Dir lên phiên bản của siemctl đang chạy. Chạy lại được sau mọi lỗi và sau mất điện: lần
// dở trước được làm nốt hay quay lui trước. Trả lỗi bọc ErrRolledBack khi bản mới hỏng mà bản cũ đã chạy lại, bọc
// ErrRollbackFailed khi cả hai đều hỏng. Chặn tới khi xong; ctx huỷ ở bước đổi hay thử vẫn quay lui trọn vẹn.
func (in *Installer) Upgrade(ctx context.Context) error {
	dir, _, err := loadInstalled(in.opts.Dir)
	if err != nil {
		return err
	}
	release, err := lockDir(dir)
	if err != nil {
		return err
	}
	defer release()
	in.dir = dir
	p, err := readProgress(dir)
	if err != nil {
		return err
	}
	if err := in.resume(ctx, p); err != nil {
		return err
	}
	// Đọc sau resume: nó có thể vừa trả compose.env cũ về.
	_, current, err := loadInstalled(dir)
	if err != nil {
		return err
	}
	from, err := readInstalled(dir)
	if err != nil {
		return err
	}
	if from == "" {
		return fmt.Errorf("the installation in %s never finished; run: siemctl install -dir %s", dir, dir)
	}
	plan, err := in.checkUpgrade(ctx, current, from)
	if err != nil {
		return fmt.Errorf("%w; nothing was changed", err)
	}
	if plan.nothing {
		in.say("Bản cài đã là " + from + " với đúng image này: không có gì để nâng cấp.")
		return nil
	}
	p = progress{
		Operation: opUpgrade, From: from, To: in.opts.Version, Stores: in.opts.Stores,
		Work: in.newWork(), OldImage: plan.runningID, PostgresImage: plan.next.postgresImage, StoreImages: plan.newStores,
	}
	defer in.keepLog(p.Work)()
	if err := in.prepareUpgrade(ctx, current, plan.next, p); err != nil {
		// Chưa đổi gì: dọn tệp chuẩn bị dở, để không ai tưởng nó là bản đang chạy.
		_ = os.RemoveAll(filepath.Join(in.dir, "stack.new"))
		if ctx.Err() != nil {
			return fmt.Errorf("interrupted (%w), nothing was changed: %w", ctx.Err(), err)
		}
		return fmt.Errorf("%w; the running version was not touched", err)
	}

	in.say("Đổi sang " + p.To + ": gián đoạn vài giây. Log syslog UDP gửi trong lúc đó sẽ MẤT; bộ thu HTTP gửi lại.")
	p.Step = stepSwap
	if err := in.saveProgress(p); err != nil {
		return err
	}
	err = in.swap(ctx, plan.next)
	if err == nil {
		p.Step = stepVerify
		if err = in.saveProgress(p); err == nil {
			err = in.verify(ctx, p.To)
		}
	}
	if err != nil {
		why := in.sayWhy(ctx, "Bản mới hỏng", err)
		if rerr := in.rollback(ctx, p); rerr != nil {
			return fmt.Errorf("%w (first failure: %w)", rerr, err)
		}
		return fmt.Errorf("%s, %w: %w", why, ErrRolledBack, err)
	}
	if err := in.finishUpgrade(p); err != nil {
		return fmt.Errorf("%s is running and passed its test, but the upgrade is not recorded yet; run siemctl upgrade again: %w", p.To, err)
	}
	in.say("")
	in.say("Đã lên bản " + p.To + ". Một sự kiện thử đã đi từ cửa nhận tới cảnh báo.")
	in.say("  Bản dump trước nâng cấp: " + filepath.Join(in.dir, p.Work, dumpFile) + " (không được tự khôi phục)")
	return nil
}

// sayWhy in lý do phải quay lui và trả nó bằng tiếng Anh cho lỗi của lệnh. Người bấm Ctrl-C không được đọc rằng bản
// mới hỏng: lỗi lúc đó chỉ là lệnh Docker bị giết.
func (in *Installer) sayWhy(ctx context.Context, failed string, err error) string {
	if ctx.Err() != nil {
		in.say("Bị ngắt giữa lúc đổi: trả bản cũ về trước khi thoát. Đừng ngắt lần nữa.")
		return "interrupted"
	}
	in.say(failed + ": " + err.Error())
	return "the new version failed"
}

// resume xử lý lần chạy dở trước khi làm gì tiếp (LLD 13 mục 3.8): đã đổi container thì quay lui, đã thử đạt thì ghi
// nốt, còn chưa đụng gì thì để lần này làm lại từ đầu. Tiếp quản dở thì chỉ `install -adopt` được đụng.
func (in *Installer) resume(ctx context.Context, p progress) error {
	if !p.Step.pending() {
		return nil
	}
	if p.Operation == opAdopt {
		return fmt.Errorf("a takeover of %s is unfinished; run: siemctl install -dir %s -adopt", in.dir, in.dir)
	}
	switch {
	case p.Step.changed():
		defer in.keepLog(p.Work)()
		in.say("Lần nâng cấp trước dừng giữa chừng khi đang đổi container: quay lui về " + p.From + " trước.")
		return in.rollback(ctx, p)
	case p.Step == stepFinish:
		defer in.keepLog(p.Work)()
		in.say("Lần nâng cấp trước đã thử đạt mà chưa ghi xong: ghi nốt.")
		return in.finishUpgrade(p)
	}
	return nil
}

// upgradePlan là kết quả bước kiểm: lựa chọn của bản mới và những gì quay lui cần nhớ.
type upgradePlan struct {
	next      settings
	runningID string            // mã image siem-go đang chạy
	newStores map[string]string // image kafka và clickhouse của bản mới
	nothing   bool              // đã đúng bản và đúng image
}

// checkUpgrade là bước 1: không ghi gì. Nó đòi bản đang chạy khoẻ (quay lui về một bản hỏng là vô nghĩa), image mới
// đúng phiên bản, đĩa đủ chỗ cho bản dump, và cờ -stores khi image của một kho đổi.
func (in *Installer) checkUpgrade(ctx context.Context, current settings, from string) (upgradePlan, error) {
	next := current
	next.image = cmp.Or(in.opts.Image, "siem-go:"+in.opts.Version)
	next.postgresImage = cmp.Or(in.opts.PostgresImage, current.postgresImage)
	plan := upgradePlan{next: next}
	if err := next.validate(); err != nil {
		return plan, err
	}
	in.set = next
	in.say("Kiểm trước khi nâng cấp " + from + " lên " + in.opts.Version + ":")
	c := &checks{in: in}
	if in.checkDocker(ctx, c) {
		in.checkImages(ctx, c)
		if next.demo() {
			in.checkLoggenImage(ctx, c, "")
		}
	}
	if c.failed > 0 {
		return plan, fmt.Errorf("the machine fails %d of the upgrade requirements", c.failed)
	}

	in.set = current
	running, err := in.docker.RunningImage(ctx, current.project, serviceSIEM)
	if err != nil {
		return plan, err
	}
	if running == "" {
		return plan, fmt.Errorf("siem-go is not running; bring the installation back first: siemctl compose -dir %s up -d", in.dir)
	}
	plan.runningID = running
	status, _, err := in.machine.HTTPGet(ctx, in.adminURL("/readyz"))
	if err != nil || status != 200 {
		return plan, fmt.Errorf("siem-go is not ready, so a rollback could not be verified; fix the running version first: siemctl compose -dir %s logs siem-go", in.dir)
	}
	// Quay lui gọi lại bản cũ bằng tên image của nó: tên đó phải còn chỉ đúng image đang chạy.
	oldID, err := in.docker.ImageID(ctx, current.image)
	if err != nil {
		return plan, err
	}
	if oldID != running {
		return plan, fmt.Errorf("the tag %s no longer names the running image, so a rollback would be impossible; give the new build its own tag", current.image)
	}
	newID, err := in.docker.ImageID(ctx, next.image)
	if err != nil {
		return plan, err
	}
	if from == in.opts.Version && newID == running && next.postgresImage == current.postgresImage {
		plan.nothing = true
		return plan, nil
	}

	changed, newStores, err := in.storeChanges(ctx, next)
	if err != nil {
		return plan, err
	}
	plan.newStores = newStores
	if len(changed) > 0 {
		if !in.opts.Stores {
			return plan, fmt.Errorf("this release changes the image of %s; run again with -stores", strings.Join(changed, ", "))
		}
		in.say("  chú ý  đổi image của " + strings.Join(changed, ", ") + ": quay lui KHÔNG trả image cũ của kho về")
	}
	return plan, in.checkUpgradeDisk(ctx)
}

// storeImages đọc image của kafka và clickhouse trong một tệp compose. PostgreSQL không ở đây: image của nó đi bằng
// biến SINGLE_POSTGRES_IMAGE.
func storeImages(compose []byte) (map[string]string, error) {
	var doc struct {
		Services map[string]struct {
			Image string `yaml:"image"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(compose, &doc); err != nil {
		return nil, fmt.Errorf("read compose.yaml: %w", err)
	}
	images := map[string]string{}
	for _, service := range []string{serviceKafka, serviceClickHouse} {
		if images[service] = doc.Services[service].Image; images[service] == "" {
			return nil, fmt.Errorf("compose.yaml declares no image for %s", service)
		}
	}
	return images, nil
}

// storeChanges trả tên những kho mà bản mới muốn chạy image khác bản đang chạy, và image kafka, clickhouse của bản mới.
// Kafka và ClickHouse ghim digest trong compose.yaml nên so chuỗi; PostgreSQL dựng tại máy nên so mã image đang chạy
// với mã của tên sẽ dùng.
func (in *Installer) storeChanges(ctx context.Context, next settings) ([]string, map[string]string, error) {
	files, err := productStack()
	if err != nil {
		return nil, nil, err
	}
	want, err := storeImages(files["single/compose.yaml"])
	if err != nil {
		return nil, nil, err
	}
	installed, err := os.ReadFile(composeFile(in.dir, "stack"))
	if err != nil {
		return nil, nil, fmt.Errorf("read the installed compose.yaml: %w", err)
	}
	have, err := storeImages(installed)
	if err != nil {
		return nil, nil, err
	}
	var changed []string
	for _, service := range []string{serviceKafka, serviceClickHouse} {
		if have[service] != want[service] {
			changed = append(changed, service)
		}
	}
	running, err := in.docker.RunningImage(ctx, next.project, servicePostgres)
	if err != nil {
		return nil, nil, err
	}
	id, err := in.docker.ImageID(ctx, next.postgresImage)
	if err != nil {
		return nil, nil, err
	}
	if running != id {
		changed = append(changed, servicePostgres)
	}
	return changed, want, nil
}

// checkUpgradeDisk đòi chỗ cho bản dump ở thư mục cài và một khoảng tối thiểu ở ổ của Docker.
func (in *Installer) checkUpgradeDisk(ctx context.Context) error {
	out, err := in.capture(ctx, "exec", "-T", servicePostgres, "psql", "-X", "-U", "siem_admin", "-d", "siem",
		"-Atc", "SELECT pg_database_size(current_database())")
	if err != nil {
		return fmt.Errorf("measure the database: %w", err)
	}
	size64, err := strconv.ParseUint(strings.TrimSpace(out), 10, 63)
	if err != nil {
		return fmt.Errorf("measure the database: psql answered %q", strings.TrimSpace(out))
	}
	free, _, err := in.machine.Disk(in.dir)
	if err != nil {
		return err
	}
	if need := size64 + dumpSpare; free < need {
		return fmt.Errorf("%s has %s free, the database dump needs %s", in.dir, size(free), size(need))
	}
	dataDir, err := in.docker.DataDir(ctx)
	if err != nil {
		return err
	}
	if free, _, err = in.machine.Disk(dataDir); err != nil {
		return err
	}
	if free < dockerSpare {
		return fmt.Errorf("%s has %s free, an upgrade needs %s there", dataDir, size(free), size(dockerSpare))
	}
	return nil
}

// newWork trả tên thư mục mới trong upgrades/, theo giờ UTC; trùng giây thì thêm số.
func (in *Installer) newWork() string {
	stamp := upgradesDir + "/" + time.Now().UTC().Format("20060102T150405Z")
	work := stamp
	for i := 2; ; i++ {
		if _, err := os.Stat(filepath.Join(in.dir, work)); errors.Is(err, fs.ErrNotExist) {
			return work
		}
		work = stamp + "-" + strconv.Itoa(i)
	}
}

// prepareUpgrade chạy bước 2 tới 4: sao lưu, viết stack.new và bí mật mới, rồi tạo bảng bằng image mới trong khi bản cũ
// vẫn chạy. Hỏng ở đâu thì chưa có gì để quay lui: migration chỉ thêm (TestMigrations_UpOnlyAdds), nên bản cũ chạy được
// trên lược đồ mới.
func (in *Installer) prepareUpgrade(ctx context.Context, current, next settings, p progress) error {
	p.Step = stepBackup
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("Sao lưu PostgreSQL và tệp của bản đang chạy vào " + filepath.Join(in.dir, p.Work))
	in.set = current
	if err := in.backup(ctx, ownStack(in.env, in.dir, current, "stack"), p.Work,
		[]string{"compose.env", "siem.yaml"}); err != nil {
		return err
	}
	old, err := readTree(filepath.Join(in.dir, "stack"))
	if err != nil {
		return err
	}
	if err := in.writeTree(p.Work+"/stack", old); err != nil {
		return err
	}

	p.Step = stepPrepare
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.set = next
	if err := os.RemoveAll(filepath.Join(in.dir, "stack.new")); err != nil {
		return err
	}
	if err := in.writeStack("stack.new"); err != nil {
		return err
	}
	if err := in.makeSecrets(); err != nil {
		return err
	}
	staged := ownStack(in.env, in.dir, next, "stack.new")
	if p.Stores {
		// Tải trước khi đổi: tải hỏng lúc đã dừng kho cũ là gián đoạn dài.
		if err := in.runCompose(ctx, staged, stackCall{stdout: in.out}, "pull", "--policy", "missing", serviceKafka, serviceClickHouse); err != nil {
			return fmt.Errorf("fetch the new store images: %w", err)
		}
	}

	p.Step = stepMigrate
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("Bảng của bản mới (bản cũ vẫn đang chạy)")
	if err := in.runCompose(ctx, staged, stackCall{stdout: in.out},
		"run", "--rm", "-T", "--no-deps", "siemctl", "migrate", "up", "-config", "/etc/siem-go/siem.yaml"); err != nil {
		return fmt.Errorf("create the new tables: %w", err)
	}
	return nil
}

// swap là bước 5: stack.new thành stack, compose.env mới, rồi container theo tệp mới. `up` của ba kho không làm gì khi
// định nghĩa của chúng không đổi; siem-go và các service của profile thì luôn được tạo lại.
func (in *Installer) swap(ctx context.Context, next settings) error {
	in.set = next
	if err := in.writeStack("stack"); err != nil {
		return err
	}
	if err := in.write("compose.env", next.record(), 0o644); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(in.dir, "stack.new")); err != nil {
		return err
	}
	return in.upAll(ctx)
}

// upAll đưa mọi container về đúng tệp trong stack/ và compose.env đang có. Dùng cho cả đổi và quay lui.
func (in *Installer) upAll(ctx context.Context) error {
	if err := in.compose(ctx, in.out, append([]string{"up", "-d", "--wait", "--wait-timeout", storeWait}, storeServices...)...); err != nil {
		return fmt.Errorf("start the stores: %w", err)
	}
	if err := in.makeSmokeToken(ctx); err != nil {
		return err
	}
	if err := in.compose(ctx, in.out, append([]string{"up", "-d", "--no-deps", "--force-recreate"}, in.set.appServices()...)...); err != nil {
		return fmt.Errorf("start siem-go: %w", err)
	}
	return nil
}

// verify là bước 6: /readyz trong 3 phút, đúng image và đúng phiên bản version đang chạy, một sự kiện thử trong 2 phút,
// và không service nào của profile đã tắt ngang.
func (in *Installer) verify(ctx context.Context, version string) error {
	if err := in.waitReady(ctx, upgradeReadyTimeout); err != nil {
		return err
	}
	if err := in.verifyRunning(ctx, version); err != nil {
		return err
	}
	bounded, cancel := context.WithTimeout(ctx, smokeTimeout)
	defer cancel()
	if err := in.smoke(bounded); err != nil {
		return err
	}
	for _, service := range in.set.appServices() {
		id, err := in.docker.RunningImage(ctx, in.set.project, service)
		if err != nil {
			return err
		}
		if id == "" {
			return fmt.Errorf("%s is not running", service)
		}
	}
	return nil
}

// finishUpgrade là bước 7: ghi binary, unit và tệp installed của bản mới, rồi bỏ bớt thư mục cũ trong upgrades/. Chạy
// lại được.
func (in *Installer) finishUpgrade(p progress) error {
	p.Step = stepFinish
	if err := in.saveProgress(p); err != nil {
		return err
	}
	if err := in.writeHostFiles(); err != nil {
		return err
	}
	if err := in.write(installedFile, installedMark(p.To, in.set.demo()), 0o644); err != nil {
		return err
	}
	if err := in.pruneUpgrades(); err != nil {
		in.say("  chú ý  chưa dọn được " + upgradesDir + "/: " + err.Error())
	}
	p.Step = stepDone
	return in.saveProgress(p)
}

// pruneUpgrades giữ keptUpgrades thư mục mới nhất trong upgrades/: tên là giờ UTC nên xếp theo tên là xếp theo giờ.
func (in *Installer) pruneUpgrades() error {
	entries, err := os.ReadDir(filepath.Join(in.dir, upgradesDir))
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() {
			names = append(names, e.Name())
		}
	}
	slices.Sort(names)
	for len(names) > keptUpgrades {
		if err := os.RemoveAll(filepath.Join(in.dir, upgradesDir, names[0])); err != nil {
			return err
		}
		names = names[1:]
	}
	return nil
}

// rollback trả bản cũ về và ghi kết cục. Chạy bằng context riêng có hạn: Ctrl-C hay mất phiên SSH giữa lúc đổi không
// được bỏ máy ở nửa đường. Trả nil khi bản cũ đã chạy và qua sự kiện thử, không thì lỗi bọc ErrRollbackFailed.
func (in *Installer) rollback(ctx context.Context, p progress) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), rollbackTimeout)
	defer cancel()
	in.say("Quay lui về " + p.From + " …")
	if err := in.restore(ctx, p); err != nil {
		p.Step = stepRollbackFailed
		saveErr := in.saveProgress(p)
		in.say("")
		in.say("QUAY LUI HỎNG. Việc phải làm:")
		in.say("  1. Xem lỗi:  siemctl compose -dir " + in.dir + " logs --tail 100 siem-go")
		in.say("  2. Sửa rồi chạy lại siemctl upgrade: nó quay lui trước rồi mới làm tiếp.")
		in.say("  Tệp của bản cũ và bản dump PostgreSQL: " + filepath.Join(in.dir, p.Work))
		return errors.Join(fmt.Errorf("%w: %w", ErrRollbackFailed, err), saveErr)
	}
	p.Step = stepRolledBack
	if err := in.saveProgress(p); err != nil {
		return err
	}
	in.say("Bản " + p.From + " đã chạy lại và qua sự kiện thử. Bảng mới thêm vẫn còn: bản cũ không đọc chúng.")
	return nil
}

// restore trả compose.env và stack/ của bản cũ từ thư mục sao lưu, rồi dựng lại container. Có -stores thì image của ba
// kho ở lại bản mới: hạ phiên bản kho có thể làm nó không đọc được dữ liệu vừa ghi.
func (in *Installer) restore(ctx context.Context, p progress) error {
	work := filepath.Join(in.dir, p.Work)
	record, err := os.ReadFile(filepath.Join(work, "compose.env")) //nolint:gosec // G304: tệp của chính bản cài
	if err != nil {
		return fmt.Errorf("read the saved compose.env: %w", err)
	}
	if err := in.write("compose.env", record, 0o644); err != nil {
		return err
	}
	rec, err := readRecord(in.dir)
	if err != nil {
		return err
	}
	old, err := resolve(Options{}, rec, false)
	if err != nil {
		return err
	}
	files, err := readTree(filepath.Join(work, "stack"))
	if err != nil {
		return fmt.Errorf("read the saved stack: %w", err)
	}
	if p.Stores {
		old.postgresImage = p.PostgresImage
		if files["single/compose.yaml"], err = pinImages(files["single/compose.yaml"], p.StoreImages); err != nil {
			return err
		}
		if err := in.write("compose.env", old.record(), 0o644); err != nil {
			return err
		}
	}
	in.set = old
	if err := in.writeTree("stack", files); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(in.dir, "stack.new")); err != nil {
		return err
	}
	if err := in.upAll(ctx); err != nil {
		return err
	}
	return in.verify(ctx, p.From)
}

// pinImages đặt image của từng service trong images vào tệp compose, giữ nguyên mọi phần còn lại, kể cả anchor.
func pinImages(compose []byte, images map[string]string) ([]byte, error) {
	var doc yaml.Node
	if err := yaml.Unmarshal(compose, &doc); err != nil {
		return nil, fmt.Errorf("read the saved compose.yaml: %w", err)
	}
	// child trả giá trị của khoá key trong một mapping, nil khi không có.
	child := func(n *yaml.Node, key string) *yaml.Node {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
		return nil
	}
	var services *yaml.Node
	if len(doc.Content) > 0 {
		services = child(doc.Content[0], "services")
	}
	for service, image := range images {
		node := child(child(services, service), "image")
		if node == nil {
			return nil, fmt.Errorf("the saved compose.yaml declares no image for %s", service)
		}
		node.Value = image
	}
	return yaml.Marshal(&doc)
}

// readTree đọc mọi tệp dưới root, theo đường dẫn dạng "a/b.yaml".
func readTree(root string) (map[string][]byte, error) {
	files := map[string][]byte{}
	tree := os.DirFS(root)
	err := fs.WalkDir(tree, ".", func(path string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		files[path], err = fs.ReadFile(tree, path)
		return err
	})
	return files, err
}
