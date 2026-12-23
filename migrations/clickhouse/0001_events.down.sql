-- Gỡ 0001: chỉ để kiểm lên, xuống, lên và hạ cấp; xoá cả dữ liệu sự kiện. Không DROP DATABASE:
-- bảng ghi phiên bản migration nằm trong đó. SYNC: xoá hẳn, cả nhánh trong Keeper, trước khi trả
-- lời, để up ngay sau đó tạo lại được bảng.
DROP TABLE IF EXISTS ${db}.events SYNC;
