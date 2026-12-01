-- Apply after the separate preflight. Requires MySQL 8 and InnoDB.
CREATE TABLE pending_checkouts (
  razorpay_order_id VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  user_id VARCHAR(191) NOT NULL,
  otp_id VARCHAR(191) NULL,
  amount_paise BIGINT UNSIGNED NOT NULL,
  quote JSON NOT NULL,
  snapshot_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  provider_order JSON NOT NULL,
  payment_id VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NULL,
  completed_order_id VARCHAR(191) NULL,
  result JSON NULL,
  payment_state ENUM('pending','failed','completed','refund_recorded') NOT NULL DEFAULT 'pending',
  created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  UNIQUE KEY uq_pending_checkout_otp (otp_id),
  UNIQUE KEY uq_pending_checkout_payment (payment_id)
) ENGINE=InnoDB;

CREATE TABLE payment_events (
  event_id VARCHAR(128) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
  event_type VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  payment_id VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NULL,
  razorpay_order_id VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin NULL,
  capture_state VARCHAR(24) CHARACTER SET ascii COLLATE ascii_bin NULL,
  amount_paise BIGINT UNSIGNED NULL,
  currency CHAR(3) CHARACTER SET ascii COLLATE ascii_bin NULL,
  refunded BOOLEAN NOT NULL DEFAULT FALSE,
  payload_hash CHAR(64) CHARACTER SET ascii COLLATE ascii_bin NOT NULL,
  status ENUM('received','processed','ignored','review') NOT NULL,
  received_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  retry_after TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
  processed_at TIMESTAMP NULL DEFAULT NULL,
  UNIQUE KEY uq_payment_event_payload_hash (payload_hash),
  KEY ix_payment_event_queue (status, retry_after, event_id),
  KEY ix_payment_event_payment_type (payment_id, event_type)
) ENGINE=InnoDB;

ALTER TABLE orders
  ADD UNIQUE KEY uq_orders_razorpay_payment (payment_id),
  ADD UNIQUE KEY uq_orders_razorpay_order (razorpay_order_id);
