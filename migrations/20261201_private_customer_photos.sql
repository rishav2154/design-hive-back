CREATE TABLE customer_photos (
  filename VARCHAR(48) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  order_id VARCHAR(191) NULL,
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  KEY ix_customer_photo_order (order_id),
  KEY ix_customer_photo_retention (order_id, created_at)
) ENGINE=InnoDB;
