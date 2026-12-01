-- Read-only. Check InnoDB engines, ID column types, and existing keys.
SHOW CREATE TABLE orders;
SHOW CREATE TABLE phone_otps;
SELECT payment_id, COUNT(*) AS duplicates
FROM orders WHERE payment_id IS NOT NULL
GROUP BY payment_id HAVING COUNT(*) > 1;
SELECT razorpay_order_id, COUNT(*) AS duplicates
FROM orders WHERE razorpay_order_id IS NOT NULL
GROUP BY razorpay_order_id HAVING COUNT(*) > 1;
