-- Apply before deploying the combo editor and API together.
ALTER TABLE products ADD COLUMN combo_items JSON NULL;
