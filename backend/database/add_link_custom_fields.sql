-- Add custom_fields column to links table
-- Stores per-link values for template-specific (non-column) fields declared in
-- each template's config.json (e.g. Interior Evaluation's date, reference,
-- org_name, address) as a JSON object: {"date":"...","reference":"..."}
-- Run this migration on existing installs before using custom template fields.

ALTER TABLE links
ADD COLUMN custom_fields TEXT NULL
COMMENT 'JSON map of template-specific field key -> value overrides'
AFTER button_text;