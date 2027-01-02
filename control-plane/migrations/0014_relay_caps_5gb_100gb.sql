UPDATE subscriptions SET turn_quota_bytes = 5368709120 WHERE tier = 'free' AND turn_quota_bytes = 10737418240;
UPDATE subscriptions SET turn_quota_bytes = 107374182400 WHERE tier = 'paid' AND turn_quota_bytes = 214748364800;
