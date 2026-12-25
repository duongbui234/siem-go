# 29: Giết ngẫu nhiên, 1.000 điểm mỗi đêm

**Status:** done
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
- [x] `.github/workflows/nightly.yml`: 4 phần song song; đo thời gian một lượt và ghi vào Comments
- [x] Một lượt 1.000 điểm xanh; ghi ngày và hạt giống

## Comments

**25/12/2026: hai lượt 1.000 điểm xanh**, cùng bốn hạt giống 202612251 tới 202612254 (ngày và số phần), mã ở commit `ef8fd78`.

| Phần | Máy dev: thời gian; chết đúng gói / giết theo đồng hồ | Runner GitHub: thời gian; chết đúng gói / giết theo đồng hồ |
|---|---|---|
| 1 | 20 phút 18 giây; 57 / 193 | 20 phút 26 giây; 59 / 191 |
| 2 | 20 phút 7 giây; 59 / 191 | 20 phút 1 giây; 59 / 191 |
| 3 | 18 phút 56 giây; 65 / 185 | 18 phút 44 giây; 65 / 185 |
| 4 | 19 phút 56 giây; 63 / 187 | 20 phút 4 giây; 65 / 185 |

Lượt trên máy dev chạy bốn phần cùng lúc, từ 09:20 tới 09:40 giờ Việt Nam. Lượt trên GitHub là [run 51708716289](https://github.com/duongbui234/siem-go/actions/runs/51708716289), bấm chạy bằng tay; lượt theo lịch đầu tiên chưa tới giờ lúc ghi dòng này. Job chạy bài cắt mỗi kho 10 phút trong cùng run cũng xanh.

Khoảng ba phần tư số điểm chết vì đồng hồ, không phải đúng gói: gói thứ k được chọn thường lớn hơn số gói tiến trình kịp gửi trước hạn. Chết đúng gói vẫn có ở mọi phần, khoảng 25%.
