-- The board's model, when the device reports one (Raspberry Pi and friends).
ALTER TABLE {p}devices ADD COLUMN model VARCHAR(80) NOT NULL DEFAULT '' AFTER architecture;