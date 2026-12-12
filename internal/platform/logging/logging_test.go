package logging_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"

	"github.com/duongbui234/mini-siem/internal/platform/logging"
)

// marker đóng vai nội dung log của tenant và bí mật: nó không được xuất hiện ở đầu ra (T-17).
const marker = "MARKER-7f3a9c"

func TestRedactsSensitiveTypes_T17(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := logging.New(&buf, slog.LevelInfo, "normalizer", "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b")

	log.Info("record rejected",
		logging.KeyRecord, logging.RawLine("Failed password for "+marker),
		logging.KeyToken, logging.Secret(marker))

	out := buf.String()
	if strings.Contains(out, marker) {
		t.Fatalf("đầu ra log chứa giá trị nhạy cảm: %s", out)
	}
	var got map[string]any
	if err := json.Unmarshal(buf.Bytes(), &got); err != nil {
		t.Fatalf("đầu ra không phải JSON: %v\n%s", err, out)
	}
	if got["target"] != "normalizer" || got["instance_id"] != "0193a1b2-c3d4-7e5f-8a9b-0c1d2e3f4a5b" {
		t.Errorf("thiếu thuộc tính target, instance_id: %s", out)
	}
	rec, ok := got["record"].(map[string]any)
	if !ok || rec["len"] != float64(len("Failed password for "+marker)) {
		t.Errorf("record = %v, muốn nhóm có len để chẩn đoán", got["record"])
	}
}

// fmt cũng không được in giá trị thật, kể cả khi ai đó dùng %v, %s, %q, %#v, %+v hay %x.
func TestRedactsUnderFmt_T17(t *testing.T) {
	t.Parallel()
	values := map[string]any{
		"Secret":  logging.Secret(marker),
		"RawLine": logging.RawLine(marker),
	}
	for name, v := range values {
		for _, verb := range []string{"%v", "%s", "%q", "%#v", "%+v", "%x"} {
			if got := fmt.Sprintf(verb, v); strings.Contains(got, marker) || strings.Contains(got, fmt.Sprintf("%x", marker)) {
				t.Errorf("fmt.Sprintf(%q, %s) = %q, lộ giá trị", verb, name, got)
			}
		}
	}
}

func TestLevelFilters(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := logging.New(&buf, slog.LevelWarn, "event-sink", "x")
	log.Info("batch written")
	if buf.Len() != 0 {
		t.Errorf("mức WARN vẫn ghi dòng INFO: %s", buf.String())
	}
}

func TestSecretReveal(t *testing.T) {
	t.Parallel()
	if got := logging.Secret("p@ss").Reveal(); got != "p@ss" {
		t.Errorf("Secret(p@ss).Reveal() = %q, muốn p@ss", got)
	}
}

// Struct có trường nhạy cảm (ví dụ tóm tắt cấu hình) đi qua encoding/json của handler,
// không qua LogValue của trường con; kiểu nhạy cảm phải tự che cả ở đường đó.
func TestRedactsNestedInStruct_T17(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	log := logging.New(&buf, slog.LevelInfo, "alert-case", "x")
	type postgres struct{ DSN logging.Secret }
	type record struct{ Line logging.RawLine }
	log.Info("starting", logging.KeyConfig, postgres{DSN: logging.Secret("postgres://u:" + marker + "@h/db")},
		logging.KeyRecord, record{Line: logging.RawLine(marker)})
	if strings.Contains(buf.String(), marker) {
		t.Errorf("struct lồng làm lộ giá trị: %s", buf.String())
	}
}
