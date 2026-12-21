package netzbegruenung.keycloak.resetratelimit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import java.util.HashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static netzbegruenung.keycloak.resetratelimit.ResetRateLimiter.Verdict.ALLOWED;
import static netzbegruenung.keycloak.resetratelimit.ResetRateLimiter.Verdict.BLOCKED_EMAIL;
import static netzbegruenung.keycloak.resetratelimit.ResetRateLimiter.Verdict.BLOCKED_IP;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ResetRateLimiterTest {

	private static final RateLimitConfig DEFAULTS = RateLimitConfig.from(null);
	private static final RateLimitConfig IP_OFF = RateLimitConfig.from(Map.of("ipBaseDelay", "0"));

	private final Map<String, Map<String, String>> entries = new HashMap<>();
	private ResetRateLimiter limiter;

	@BeforeEach
	void setUp() {
		limiter = limiterOn(InMemorySingleUseObjects.backedBy(entries));
	}

	@AfterEach
	void resetClock() {
		Time.setOffset(0);
	}

	@Test
	void firstRequestAllowedSecondFromSameIpBlocked() {
		assertEquals(ALLOWED, limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS));
		assertEquals(BLOCKED_IP, limiter.request(ip("1.1.1.1"), email("b@x"), DEFAULTS));
	}

	@Test
	void sameEmailFromOtherIpBlockedByEmail() {
		limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS);

		assertEquals(BLOCKED_EMAIL, limiter.request(ip("2.2.2.2"), email("a@x"), DEFAULTS));
	}

	@Test
	void ipRefusalCreatesNoEmailCounter() {
		limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS);
		limiter.request(ip("1.1.1.1"), email("b@x"), DEFAULTS);

		assertFalse(entries.containsKey("reset-rate-limit.r1.email.b@x"));
		assertEquals(ALLOWED, limiter.request(ip("3.3.3.3"), email("b@x"), DEFAULTS));
	}

	@Test
	void ipRefusalLeavesExistingEmailCounterAlone() {
		limiter.request(ip("2.2.2.2"), email("c@x"), DEFAULTS);
		Map<String, String> before = Map.copyOf(entries.get("reset-rate-limit.r1.email.c@x"));
		limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS);

		assertEquals(BLOCKED_IP, limiter.request(ip("1.1.1.1"), email("c@x"), DEFAULTS));
		assertEquals(before, entries.get("reset-rate-limit.r1.email.c@x"));
	}

	@Test
	void disabledRuleOrMissingKeyIsIgnored() {
		limiter.request(ip("1.1.1.1"), email("a@x"), IP_OFF);

		assertEquals(ALLOWED, limiter.request(ip("1.1.1.1"), email("b@x"), IP_OFF));
		assertEquals(ALLOWED, limiter.request(Optional.empty(), Optional.empty(), DEFAULTS));
		assertEquals(ALLOWED, limiter.request(Optional.empty(), Optional.empty(), DEFAULTS));
	}

	@Test
	void keysArePrefixedByRealm() {
		limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS);

		assertEquals(Set.of("reset-rate-limit.r1.ip.1.1.1.1", "reset-rate-limit.r1.email.a@x"), entries.keySet());
	}

	@Test
	void markerStoresTheRequestingIp() {
		limiter.rememberRequest("u1", "1.1.1.1", 60);

		assertEquals(Map.of("ip", "1.1.1.1"), entries.get("reset-rate-limit.r1.marker.u1"));
	}

	@Test
	void completeResetWithMarkerClearsIpAndEmails() {
		limiter.request(ip("1.1.1.1"), email("jdoe"), DEFAULTS);
		limiter.request(ip("2.2.2.2"), email("jane@x"), DEFAULTS);
		limiter.rememberRequest("u1", "1.1.1.1", 60);

		limiter.completeReset("u1", "jdoe", "jane@x");

		assertEquals(Set.of("reset-rate-limit.r1.ip.2.2.2.2"), entries.keySet());
		assertEquals(ALLOWED, limiter.request(ip("1.1.1.1"), email("jdoe"), DEFAULTS));
	}

	@Test
	void completeResetWithoutMarkerDoesNothing() {
		limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS);

		limiter.completeReset("u1", "a", "a@x");

		assertEquals(BLOCKED_IP, limiter.request(ip("1.1.1.1"), email("z@x"), DEFAULTS));
	}

	@Test
	void unblockEmailsClearsUsernameAndEmailKeys() {
		limiter.request(ip("1.1.1.1"), email("jdoe"), IP_OFF);
		limiter.request(ip("1.1.1.1"), email("jane@x"), IP_OFF);

		limiter.unblockEmails("JDoe", null);

		assertEquals(ALLOWED, limiter.request(ip("1.1.1.1"), email("jdoe"), IP_OFF));
		assertEquals(BLOCKED_EMAIL, limiter.request(ip("1.1.1.1"), email("jane@x"), IP_OFF));
	}

	@Test
	void lostFirstRequestRaceCountsAsFollowUp() {
		SingleUseObjectProvider store = mock(SingleUseObjectProvider.class);
		when(store.get(anyString()))
			.thenReturn(null, new Penalty.State(0, Long.MAX_VALUE / 2, Time.currentTimeMillis()).toNotes());
		when(store.putIfAbsent(anyString(), anyLong())).thenReturn(false);

		assertEquals(BLOCKED_IP, limiterOn(store).request(ip("1.1.1.1"), Optional.empty(), DEFAULTS));
	}

	@Test
	void lostRaceAgainstEmptyReservationCountsAsFollowUp() {
		SingleUseObjectProvider store = mock(SingleUseObjectProvider.class);
		when(store.get(anyString())).thenReturn(null, Map.of());
		when(store.putIfAbsent(anyString(), anyLong())).thenReturn(false);

		assertEquals(BLOCKED_IP, limiterOn(store).request(ip("1.1.1.1"), Optional.empty(), DEFAULTS));
	}

	@Test
	void blockExpiresWithTime() {
		limiter.request(ip("1.1.1.1"), email("a@x"), DEFAULTS);

		Time.setOffset(301);

		assertEquals(ALLOWED, limiter.request(ip("1.1.1.1"), email("b@x"), DEFAULTS));
		assertFalse(entries.isEmpty());
	}

	private static ResetRateLimiter limiterOn(SingleUseObjectProvider store) {
		KeycloakSession session = mock(KeycloakSession.class);
		when(session.singleUseObjects()).thenReturn(store);
		return new ResetRateLimiter(session, "r1");
	}

	private static Optional<String> ip(String address) {
		return ClientKey.ip(address);
	}

	private static Optional<String> email(String attempted) {
		return ClientKey.email(attempted);
	}
}
