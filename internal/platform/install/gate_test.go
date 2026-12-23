package install_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/errclass"
	"github.com/duongbui234/siem-go/internal/platform/install"
)

// count là Counter trong bộ nhớ.
type count int

// Inc cộng một.
func (c *count) Inc() { *c++ }

// TestGateCheck: mã trùng đi qua; mã trong accept_ids đi qua và được đếm; mã lạ là *MismatchError
// nhóm Bug nêu cả hai mã; mã sai độ dài là ErrMalformed, không dừng đường xử lý.
func TestGateCheck(t *testing.T) {
	t.Parallel()
	own := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	old := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	other := uuid.MustParse("11111111-2222-4333-8444-555555555555")
	var accepted count
	g := install.NewGate(own, []uuid.UUID{old}, &accepted)

	if err := g.Check(own[:]); err != nil {
		t.Errorf("Check(mã của mình) = %v", err)
	}
	if err := g.Check(old[:]); err != nil || accepted != 1 {
		t.Errorf("Check(mã cho qua) = %v, đếm %d, muốn nil và 1", err, accepted)
	}
	err := g.Check(other[:])
	var mismatch *install.MismatchError
	if !errors.As(err, &mismatch) || mismatch.Got != other || mismatch.Want != own {
		t.Fatalf("Check(mã lạ) = %v, muốn *MismatchError{%s, %s}", err, other, own)
	}
	if errclass.Of(err) != errclass.Bug {
		t.Errorf("errclass.Of(mã lạ) = %v, muốn bug: dừng chứ không thử lại hay bỏ", errclass.Of(err))
	}
	if !strings.Contains(err.Error(), other.String()) || !strings.Contains(err.Error(), own.String()) {
		t.Errorf("lỗi %q không nêu cả hai mã", err)
	}
	for _, bad := range [][]byte{nil, {}, own[:15], append(own[:], 0)} {
		if err := g.Check(bad); !errors.Is(err, install.ErrMalformed) {
			t.Errorf("Check(%d byte) = %v, muốn ErrMalformed", len(bad), err)
		}
	}
	if accepted != 1 {
		t.Errorf("đếm = %d, muốn chỉ đếm mã cho qua", accepted)
	}
}

// TestGateNoCounter: cửa không có bộ đếm (test, công cụ) vẫn cho qua mã trong accept_ids.
func TestGateNoCounter(t *testing.T) {
	t.Parallel()
	old := uuid.MustParse("0b9d6c1e-52a4-4f0f-8a37-c1d2e3f40516")
	g := install.NewGate(uuid.New(), []uuid.UUID{old}, nil)
	if err := g.Check(old[:]); err != nil {
		t.Errorf("Check = %v", err)
	}
}

// TestGateIDIsCopy: người gọi sửa slice trả về không đổi được mã của cửa.
func TestGateIDIsCopy(t *testing.T) {
	t.Parallel()
	own := uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")
	g := install.NewGate(own, nil, nil)
	g.ID()[0] ^= 0xff
	if err := g.Check(own[:]); err != nil {
		t.Errorf("Check sau khi sửa bản chép = %v", err)
	}
}
