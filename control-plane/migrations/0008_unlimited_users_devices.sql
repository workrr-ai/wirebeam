UPDATE subscriptions SET device_limit = 0, user_limit = 0, turn_quota_bytes = 10737418240 WHERE tier = 'free';
UPDATE subscriptions SET device_limit = 0, user_limit = 0, turn_quota_bytes = 214748364800 WHERE tier = 'paid';
