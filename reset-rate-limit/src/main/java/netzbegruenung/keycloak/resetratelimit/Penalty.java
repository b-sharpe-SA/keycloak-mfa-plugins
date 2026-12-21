package netzbegruenung.keycloak.resetratelimit;

import java.util.Map;

/**
 * The escalation of one rule, as a pure function of the previous state and the time.
 * <p>
 * The first request (or the first after {@code forgetMillis} without any) is accepted and blocks for the
 * base delay. Every further request raises the level by one and blocks for
 * {@code min(base x multiplier^level, max)} from now; it is accepted only if the previous block was over.
 * A request refused during a block therefore lengthens it.
 */
final class Penalty {

	/** Beyond this the delay is at its cap for any multiplier of 2 or more; it also bounds the loop. */
	static final int MAX_LEVEL = 64;

	private static final String LEVEL = "level";
	private static final String BLOCKED_UNTIL = "blockedUntil";
	private static final String LAST_REQUEST_AT = "lastRequestAt";

	record State(int level, long blockedUntil, long lastRequestAt) {

		Map<String, String> toNotes() {
			return Map.of(
				LEVEL, Integer.toString(level),
				BLOCKED_UNTIL, Long.toString(blockedUntil),
				LAST_REQUEST_AT, Long.toString(lastRequestAt));
		}

		/** The state stored under a key, or {@code null} when there is none (or only a putIfAbsent reservation). */
		static State fromNotes(Map<String, String> notes) {
			if (notes == null || !notes.containsKey(LEVEL)) {
				return null;
			}
			return new State(
				Integer.parseInt(notes.get(LEVEL)),
				Long.parseLong(notes.get(BLOCKED_UNTIL)),
				Long.parseLong(notes.get(LAST_REQUEST_AT)));
		}
	}

	/** Whether the request may go through, the state to store, and how long to keep it. */
	record Decision(boolean accepted, State state, long ttlSeconds) {
	}

	private Penalty() {
	}

	static Decision apply(State previous, long now, RateLimitConfig.Rule rule) {
		State next;
		boolean accepted;
		if (previous == null || now - previous.lastRequestAt() >= rule.forgetMillis()) {
			accepted = true;
			next = new State(0, now + rule.baseMillis(), now);
		} else {
			int level = Math.min(previous.level() + 1, MAX_LEVEL);
			accepted = now >= previous.blockedUntil();
			next = new State(level, now + delay(level, rule), now);
		}
		long keepMillis = Math.max(rule.forgetMillis(), next.blockedUntil() - now);
		return new Decision(accepted, next, Math.max(1L, (keepMillis + 999L) / 1000L));
	}

	/** base x multiplier^level, capped, without ever overflowing. */
	private static long delay(int level, RateLimitConfig.Rule rule) {
		long delay = rule.baseMillis();
		for (int i = 0; i < level; i++) {
			if (delay > rule.maxMillis() / rule.multiplier()) {
				return rule.maxMillis();
			}
			delay *= rule.multiplier();
		}
		return Math.min(delay, rule.maxMillis());
	}
}
