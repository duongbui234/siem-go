package testkit

import (
	"github.com/google/uuid"

	"github.com/duongbui234/siem-go/internal/platform/install"
)

// InstallID là mã bản cài của bản ghi mà các bài tự dựng, khi bài không thử chuyện mã.
var InstallID = uuid.MustParse("6f1c2a9e-0d4b-4c7a-9b1e-2f5a8c3d7e10")

// InstallGate trả cửa kiểm của InstallID, không cho qua mã lạ nào.
func InstallGate() *install.Gate { return install.NewGate(InstallID, nil, nil) }
