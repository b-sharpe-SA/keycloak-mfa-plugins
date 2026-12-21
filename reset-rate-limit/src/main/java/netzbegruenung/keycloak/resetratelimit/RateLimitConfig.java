package netzbegruenung.keycloak.resetratelimit;

import org.jboss.logging.Logger;

import java.util.Map;

/**
 * The eight settings of the "Reset email rate limit" step, entered in minutes in the admin console and
 * held here in milliseconds. Empty or unparsable values fall back to the default; multipliers are at
 * least 1 and durations at least 0.
 */
record RateLimitConfig(Rule email, Rule ip) {

	private static final Logger logger = Logger.getLogger(RateLimitConfig.class);

	static final String EMAIL_BASE_DELAY = "emailBaseDelay";
	static final String EMAIL_MULTIPLIER = "emailMultiplier";
	static final String EMAIL_MAX_DELAY = "emailMaxDelay";
	static final String EMAIL_FORGET_AFTER = "emailForgetAfter";
	static final String IP_BASE_DELAY = "ipBaseDelay";
	static final String IP_MULTIPLIER = "ipMultiplier";
	static final String IP_MAX_DELAY = "ipMaxDelay";
	static final String IP_FORGET_AFTER = "ipForgetAfter";

	static final String DEFAULT_DELAY = "5";
	static final String DEFAULT_MULTIPLIER = "5";
	static final String DEFAULT_MAX_DELAY = "1440";
	static final String DEFAULT_FORGET_AFTER = "1440";

	private static final long MINUTE_MILLIS = 60_000L;

	/**
	 * One rule: after a request, further requests are refused for {@code baseMillis}; every further
	 * request multiplies that block by {@code multiplier}, up to {@code maxMillis}. The state is
	 * forgotten after {@code forgetMillis} without any request. A base of 0 disables the rule.
	 */
	record Rule(long baseMillis, int multiplier, long maxMillis, long forgetMillis) {

		boolean enabled() {
			return baseMillis > 0L;
		}
	}

	/** Reads the step's configuration; {@code null} (step never configured) gives the defaults. */
	static RateLimitConfig from(Map<String, String> config) {
		Map<String, String> values = config == null ? Map.of() : config;
		return new RateLimitConfig(
			rule(values, EMAIL_BASE_DELAY, EMAIL_MULTIPLIER, EMAIL_MAX_DELAY, EMAIL_FORGET_AFTER),
			rule(values, IP_BASE_DELAY, IP_MULTIPLIER, IP_MAX_DELAY, IP_FORGET_AFTER));
	}

	private static Rule rule(Map<String, String> values, String baseKey, String multiplierKey, String maxKey,
							 String forgetKey) {
		return new Rule(
			minutes(values, baseKey, DEFAULT_DELAY),
			Math.max(1, intConfig(values, multiplierKey, DEFAULT_MULTIPLIER)),
			minutes(values, maxKey, DEFAULT_MAX_DELAY),
			minutes(values, forgetKey, DEFAULT_FORGET_AFTER));
	}

	private static long minutes(Map<String, String> values, String key, String defaultValue) {
		return Math.max(0, intConfig(values, key, defaultValue)) * MINUTE_MILLIS;
	}

	/** Reads an int option; empty or unparsable values (admin console input) fall back to the default. */
	private static int intConfig(Map<String, String> values, String key, String defaultValue) {
		String value = values.get(key);
		if (value == null || value.isBlank()) {
			return Integer.parseInt(defaultValue);
		}
		try {
			return Integer.parseInt(value.trim());
		} catch (NumberFormatException e) {
			logger.warnf("Reset rate limit option '%s' is not a number ('%s'), using default %s", key, value, defaultValue);
			return Integer.parseInt(defaultValue);
		}
	}
}
