package siemctl

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"github.com/duongbui234/siem-go/internal/enrich"
	"github.com/duongbui234/siem-go/internal/geoupdate"
	"github.com/duongbui234/siem-go/internal/platform/config"
	"github.com/duongbui234/siem-go/internal/platform/egress"
)

// `siemctl content report` đo việc dịch kho Sigma đi kèm (LLD 13 mục 3.4); `siemctl content import` nhập nội dung của
// người dùng (mục 3.5, contentimport.go); `siemctl content update geoip` tải tệp DB-IP ngay, một lượt (LLD 11d mục 6.2).

// runContent chạy `siemctl content report|import|update`; args là phần đứng sau "content".
func runContent(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	switch {
	case len(args) == 1 && args[0] == "report":
		return reportLibrary(out)
	case len(args) >= 1 && args[0] == "import":
		return importContent(ctx, args[1:], env, out, errOut)
	case len(args) >= 2 && args[0] == "update" && args[1] == "geoip":
		return updateGeoIP(ctx, args, env, out, errOut)
	default:
		return &UsageError{Err: errors.New(usage)}
	}
}

// updateGeoIP chạy `siemctl content update geoip [-config path] [-force]`; args là phần đứng sau "content". Không nối vào
// kho nào: chỉ cần cấu hình và đường ra mạng. Chạy được cả khi enrich.geoip.download tắt, vì người gõ lệnh là người quyết.
// Mỗi tệp một dòng ra out; một tệp hỏng là lệnh hỏng (mã thoát 1), tệp trên đĩa giữ nguyên.
func updateGeoIP(ctx context.Context, args, env []string, out, errOut io.Writer) error {
	flags := newFlags("siemctl content update geoip")
	path := flags.String("config", "", "path to the YAML config file")
	force := flags.Bool("force", false, "download this month's files again, even when they are already there")
	if err := parseFlags(flags, args[2:], 0); err != nil {
		return err
	}
	cfg, err := config.Load(env, *path)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("invalid config: %w", err)}
	}
	allow, err := egress.ParseAllow(cfg.Egress.Allow)
	if err != nil {
		return &UsageError{Err: fmt.Errorf("egress.allow: %w", err)}
	}

	var files []geoupdate.File
	city, asn := cfg.ManagedGeoIPFiles()
	own := [...]string{cfg.Enrich.GeoIP.CityFile, cfg.Enrich.GeoIP.ASNFile}
	for i, p := range [...]string{city, asn} {
		kind := enrich.Kinds[i]
		switch {
		case p != "":
			files = append(files, geoupdate.File{Kind: kind, Path: p})
		case own[i] != "":
			_, _ = fmt.Fprintf(out, "%s: skipped, %s is your own file\n", kind, own[i])
		default:
			return &UsageError{Err: errors.New("state_dir (SIEM_STATE_DIR) is not set, so there is nowhere to put the files")}
		}
	}
	u := geoupdate.New(geoupdate.Config{
		URL: cfg.Enrich.GeoIP.URL, Files: files, Log: slog.New(slog.DiscardHandler), // kết quả in ra dưới đây
		HTTP: egress.New(egress.Config{Allow: allow, Timeout: geoupdate.Timeout}),
	})
	failed, updated := false, false
	for _, r := range u.Update(ctx, *force) {
		var line string
		switch r.Outcome {
		case geoupdate.Updated:
			updated, line = true, fmt.Sprintf("updated to %s (%s)", r.Month, r.File.Path)
		case geoupdate.Current:
			line = fmt.Sprintf("already at %s (%s)", r.Month, r.File.Path)
		case geoupdate.NotPublished:
			line = fmt.Sprintf("this month's file is not published yet, keeping %s (%s)", r.Month, r.File.Path)
		case geoupdate.Failed:
			failed, line = true, fmt.Sprintf("failed, %s is unchanged: %v", r.File.Path, r.Err)
		}
		_, _ = fmt.Fprintf(out, "%s: %s\n", r.File.Kind, line)
	}
	if updated {
		_, _ = fmt.Fprintln(errOut, "a running normalizer picks the new files up within 30 seconds. IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0")
	}
	if failed {
		return errors.New("the geoip download failed")
	}
	return nil
}
