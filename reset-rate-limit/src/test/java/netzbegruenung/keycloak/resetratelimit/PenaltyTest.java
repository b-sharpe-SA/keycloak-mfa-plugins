package netzbegruenung.keycloak.resetratelimit;

import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PenaltyTest {

	/** Base 5 min, x5, capped at 24 h, forgotten after 24 h. */
	private static final RateLimitConfig.Rule RULE = new RateLimitConfig.Rule(300_000L, 5, 86_400_000L, 86_400_000L);

	@Test
	void firstRequestIsAcceptedAndBlocksForBase() {
		Penalty.Decision decision = Penalty.apply(null, 0L, RULE);

		assertTrue(decision.accepted());
		assertEquals(new Penalty.State(0, 300_000L, 0L), decision.state());
	}

	@Test
	void requestDuringBlockIsRefusedAndMultiplies() {
		Penalty.Decision decision = Penalty.apply(new Penalty.State(0, 300_000L, 0L), 60_000L, RULE);

		assertFalse(decision.accepted());
		assertEquals(new Penalty.State(1, 60_000L + 1_500_000L, 60_000L), decision.state());
	}

	@Test
	void requestAfterBlockIsAcceptedButStillMultiplies() {
		Penalty.Decision decision = Penalty.apply(new Penalty.State(0, 300_000L, 0L), 360_000L, RULE);

		assertTrue(decision.accepted());
		assertEquals(new Penalty.State(1, 360_000L + 1_500_000L, 360_000L), decision.state());
	}

	@Test
	void delayIsCappedWithoutOverflow() {
		Penalty.Decision decision = Penalty.apply(new Penalty.State(200, Long.MAX_VALUE / 2, 0L), 1_000L, RULE);

		assertFalse(decision.accepted());
		assertEquals(1_000L + 86_400_000L, decision.state().blockedUntil());
	}

	@Test
	void hugeMultiplierIsCappedWithoutOverflow() {
		RateLimitConfig.Rule rule = new RateLimitConfig.Rule(300_000L, Integer.MAX_VALUE, Long.MAX_VALUE / 4, 86_400_000L);

		Penalty.Decision decision = Penalty.apply(new Penalty.State(5, 0L, 0L), 1_000L, rule);

		assertEquals(1_000L + Long.MAX_VALUE / 4, decision.state().blockedUntil());
	}

	@Test
	void levelStopsGrowingAtSixtyFour() {
		Penalty.Decision decision = Penalty.apply(new Penalty.State(64, 0L, 0L), 1_000L, RULE);

		assertEquals(64, decision.state().level());
	}

	@Test
	void multiplierOneKeepsTheBaseDelay() {
		RateLimitConfig.Rule rule = new RateLimitConfig.Rule(300_000L, 1, 86_400_000L, 86_400_000L);

		Penalty.Decision decision = Penalty.apply(new Penalty.State(10, 0L, 0L), 1_000L, rule);

		assertEquals(1_000L + 300_000L, decision.state().blockedUntil());
	}

	@Test
	void forgottenStateStartsOver() {
		Penalty.Decision decision = Penalty.apply(new Penalty.State(3, 0L, 0L), 86_400_000L, RULE);

		assertTrue(decision.accepted());
		assertEquals(new Penalty.State(0, 86_400_000L + 300_000L, 86_400_000L), decision.state());
	}

	@Test
	void notesRoundTrip() {
		Penalty.State state = new Penalty.State(2, 10L, 5L);

		assertEquals(state, Penalty.State.fromNotes(state.toNotes()));
		assertNull(Penalty.State.fromNotes(null));
	}

	@Test
	void notesWithoutStateAreNoState() {
		assertNull(Penalty.State.fromNotes(Map.of()));
	}

	@Test
	void ttlCoversForgetPeriod() {
		assertEquals(86_400L, Penalty.apply(null, 0L, RULE).ttlSeconds());
	}

	@Test
	void ttlCoversBlockLongerThanForgetPeriod() {
		RateLimitConfig.Rule rule = new RateLimitConfig.Rule(300_000L, 5, 86_400_000L, 60_000L);

		assertEquals(300L, Penalty.apply(null, 0L, rule).ttlSeconds());
	}
}
