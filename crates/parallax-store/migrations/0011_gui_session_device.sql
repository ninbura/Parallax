-- Which browser each admin session came from ("Chrome on Windows"), for the sessions list.
-- Sessions from before this have none.
ALTER TABLE gui_sessions ADD COLUMN device TEXT;
