ALTER TABLE users ADD COLUMN onboarding_completed_at INTEGER;
ALTER TABLE users ADD COLUMN onboarding_goals_json TEXT NOT NULL DEFAULT '[]';
