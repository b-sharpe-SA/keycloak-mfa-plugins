package netzbegruenung.keycloak.resetratelimit;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RateLimitConfigTest {

	private static final RateLimitConfig.Rule DEFAULT_RULE =
		new RateLimitConfig.Rule(300_000L, 5, 86_400_000L, 86_400_000L);

	@Test
	void nullConfigUsesDefaults() {
		RateLimitConfig config = RateLimitConfig.from(null);

		assertEquals(DEFAULT_RULE, config.email());
		assertEquals(DEFAULT_RULE, config.ip());
		assertTrue(config.email().enabled());
		assertTrue(config.ip().enabled());
	}

	@Test
	void blankOrUnparsableValuesFallBackToDefaults() {
		RateLimitConfig config = RateLimitConfig.from(Map.of("ipBaseDelay", " ", "emailMultiplier", "abc"));

		assertEquals(300_000L, config.ip().baseMillis());
		assertEquals(5, config.email().multiplier());
	}

	@Test
	void valuesAreMinutesAndClamped() {
		RateLimitConfig config = RateLimitConfig.from(Map.of(
			"ipBaseDelay", "2",
			"ipMultiplier", "0",
			"emailBaseDelay", "-3"));

		assertEquals(120_000L, config.ip().baseMillis());
		assertEquals(1, config.ip().multiplier());
		assertEquals(0L, config.email().baseMillis());
		assertFalse(config.email().enabled());
	}

	@Test
	void eachSettingIsReadFromItsOwnKey() {
		RateLimitConfig config = RateLimitConfig.from(Map.of(
			"emailBaseDelay", "1",
			"emailMultiplier", "2",
			"emailMaxDelay", "3",
			"emailForgetAfter", "4",
			"ipBaseDelay", "5",
			"ipMultiplier", "6",
			"ipMaxDelay", "7",
			"ipForgetAfter", "8"));

		assertEquals(new RateLimitConfig.Rule(60_000L, 2, 180_000L, 240_000L), config.email());
		assertEquals(new RateLimitConfig.Rule(300_000L, 6, 420_000L, 480_000L), config.ip());
	}
}
