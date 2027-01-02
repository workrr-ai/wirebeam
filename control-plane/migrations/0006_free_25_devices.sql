UPDATE subscriptions SET device_limit = 25 WHERE tier = 'free' AND device_limit < 25;
