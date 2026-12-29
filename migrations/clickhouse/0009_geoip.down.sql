-- Gỡ 0009: vị trí và nhà mạng đã ghi vào sự kiện mất hẳn; src_country ở lại vì có từ 0001.
ALTER TABLE ${db}.events
    DROP COLUMN IF EXISTS `src_city`,
    DROP COLUMN IF EXISTS `src_asn`,
    DROP COLUMN IF EXISTS `src_as_org`,
    DROP COLUMN IF EXISTS `src_lat`,
    DROP COLUMN IF EXISTS `src_lon`,
    DROP COLUMN IF EXISTS `dst_country`,
    DROP COLUMN IF EXISTS `dst_city`,
    DROP COLUMN IF EXISTS `dst_asn`,
    DROP COLUMN IF EXISTS `dst_as_org`,
    DROP COLUMN IF EXISTS `dst_lat`,
    DROP COLUMN IF EXISTS `dst_lon`,
    DROP COLUMN IF EXISTS `geo_version`;
