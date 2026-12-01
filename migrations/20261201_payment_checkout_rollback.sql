-- Stop the new backend and archive and reconcile the pending rows and inbox first.
ALTER TABLE orders DROP INDEX uq_orders_razorpay_payment, DROP INDEX uq_orders_razorpay_order;
DROP TABLE payment_events;
DROP TABLE pending_checkouts;
