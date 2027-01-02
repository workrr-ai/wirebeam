UPDATE subscriptions SET user_limit = 5 WHERE tier = 'free' AND user_limit < 5;
