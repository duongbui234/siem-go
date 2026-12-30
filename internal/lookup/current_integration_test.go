//go:build integration

package lookup_test

import (
	"bytes"
	"slices"
	"testing"

	"github.com/duongbui234/siem-go/internal/lookup"
	"github.com/duongbui234/siem-go/internal/lookup/lookuptest"
	"github.com/duongbui234/siem-go/internal/platform/testkit"
)

// stored trả bảng name của bản chụp; bài hỏng khi không có.
func stored(t *testing.T, image lookup.Image, name string) lookup.Stored {
	t.Helper()
	i := slices.IndexFunc(image.Tables, func(s lookup.Stored) bool { return s.Name == name })
	if i < 0 {
		t.Fatalf("bản chụp không có bảng %s", name)
	}
	return image.Tables[i]
}

// TestStore_Current: bản chụp và bộ nhớ đệm thấy đúng bản đang chạy bằng tài khoản chỉ đọc của matcher và api. Bảng đi
// kèm chưa nạp là bản 0 không dòng nào; bảng không đổi số bản thì thân đang có được dùng lại, không tải lại.
func TestStore_Current(t *testing.T) {
	t.Parallel()
	admin := testkit.MigratedPostgres(t)
	testkit.InstallPostgres(t, admin)
	owner := connect(t, admin)
	writer := newStore(t, owner)
	ctx := t.Context()
	app := newStore(t, connect(t, testkit.PostgresDSNAs(t, admin, "siem_app", testkit.PostgresServicePassword)))
	cache := lookup.NewCache(newStore(t, connect(t, testkit.PostgresDSNAs(t, admin, "siem_api", testkit.PostgresServicePassword))))

	image, rev, err := app.Image(ctx, lookup.Image{})
	if err != nil {
		t.Fatal(err)
	}
	empty := stored(t, image, "dia_chi_mien")
	if table, err := empty.Table(); err != nil || empty.Version != 0 || table.Len() != 0 || table.Columns()[0] != "dia_chi" {
		t.Fatalf("bảng đi kèm chưa nạp: %+v, %v", empty, err)
	}
	got, err := cache.Load(ctx, []string{"dia_chi_mien", "khong_co"})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got["dia_chi_mien"].Number != 0 || got["dia_chi_mien"].Len() != 0 {
		t.Fatalf("Cache trước khi nạp = %v", got)
	}

	for _, csv := range []string{"dia_chi\n10.0.0.1\n", "dia_chi\n10.0.0.1\n10.0.0.2\n"} {
		if _, err := writer.Publish(ctx, load(t, "dia_chi_mien", lookup.KindIP, csv)); err != nil {
			t.Fatal(err)
		}
		lookuptest.Promote(t, owner)
	}
	image, after, err := app.Image(ctx, image)
	if err != nil {
		t.Fatal(err)
	}
	// Mỗi bản tăng số phiên bản cấu hình hai lần: lúc nạp và lúc lên "ready".
	if after.Version != rev.Version+4 || after.Install != rev.Install {
		t.Errorf("phiên bản %+v sau hai lần nạp, trước là %+v", after, rev)
	}
	current := stored(t, image, "dia_chi_mien")
	if table, err := current.Table(); err != nil || current.Version != 2 || table.Len() != 2 {
		t.Fatalf("bản chụp sau khi nạp: bản %d, %v", current.Version, err)
	}
	got, err = cache.Load(ctx, []string{"dia_chi_mien"})
	if err != nil {
		t.Fatal(err)
	}
	if v := got["dia_chi_mien"]; v.Number != 2 || v.Len() != 2 {
		t.Errorf("Cache sau khi nạp: bản %d, %d dòng", v.Number, v.Len())
	}

	// Thân trong have được dùng lại khi số bản không đổi: đặt một thân giả vào have và đòi thấy đúng nó ở bản chụp sau.
	k := slices.IndexFunc(image.Tables, func(s lookup.Stored) bool { return s.Name == "dia_chi_mien" })
	image.Tables[k].Body = []byte("gia")
	reused, _, err := app.Image(ctx, image)
	if err != nil {
		t.Fatal(err)
	}
	if body := stored(t, reused, "dia_chi_mien").Body; !bytes.Equal(body, []byte("gia")) {
		t.Errorf("thân của bản không đổi bị tải lại (%d byte)", len(body))
	}
}
