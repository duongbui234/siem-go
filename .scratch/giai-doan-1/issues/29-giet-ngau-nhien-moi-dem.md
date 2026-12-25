# 29: Giết ngẫu nhiên, 1.000 điểm mỗi đêm

**Status:** ready-for-agent
**Loại:** test
**Khu vực:** e2e, ops
**Thiết kế:** mục 3.12 của [LLD 04](../../../docs/thiet-ke/04-truy-van-canh-bao-luat.md)
**Bài học:** `docs/bai-hoc/giai-doan-1/29-hat-giong-va-chay-lai.md`, hạt giống, chạy lại lỗi, GitHub Actions theo lịch

**What to build:** `make chaos POINTS=20 SEED=7` giết ở điểm ngẫu nhiên và in dòng chạy lại khi hỏng. Lượt đêm chạy 1.000 điểm. Bài thoát số 4 xanh.

**Blocked by:** 28

**Kiểm nhanh:** `make chaos POINTS=20 SEED=7`

- [x] Hai kiểu chạy: năm tiến trình, và `-target=all`
- [x] `TestChaos_F15`: kiểm sau mỗi 50 điểm
- [x] Hỏng thì in `make chaos SEED=… FROM=… POINTS=1` và giữ log
- [ ] `.github/workflows/nightly.yml`: 4 phần song song; đo thời gian một lượt và ghi vào Comments
- [ ] Một lượt 1.000 điểm xanh; ghi ngày và hạt giống

## Comments
