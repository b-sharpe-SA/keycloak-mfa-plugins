package netzbegruenung.keycloak.resetratelimit;

import org.keycloak.common.util.Time;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.SingleUseObjectProvider;

import java.util.Map;
import java.util.Optional;

/**
 * Applies the IP and email rules to password reset requests, with all state in Keycloak's
 * {@link SingleUseObjectProvider} (cluster-wide, self-expiring), under keys prefixed by the realm:
 * <ul>
 * <li>{@code ip.<key>} and {@code email.<key>}: the {@link Penalty.State} of each rule;</li>
 * <li>{@code marker.<userId>}: the IP an accepted request of that account came from, so that a completed
 * reset clears that IP and not the one the email link happened to be opened from.</li>
 * </ul>
 */
final class ResetRateLimiter {

	enum Verdict {
		ALLOWED,
		BLOCKED_IP,
		BLOCKED_EMAIL
	}

	private static final String IP = "ip.";
	private static final String EMAIL = "email.";
	private static final String MARKER = "marker.";
	private static final String MARKER_IP = "ip";
	/** Lifespan of a putIfAbsent reservation; the state written right after replaces it. */
	private static final long RESERVATION_SECONDS = 60L;

	private final KeycloakSession session;
	private final String prefix;

	ResetRateLimiter(KeycloakSession session, String realmId) {
		this.session = session;
		this.prefix = "reset-rate-limit." + realmId + ".";
	}

	/**
	 * Counts one request and says whether it may go through. The IP rule runs first; a request it refuses
	 * only lengthens the IP's block and never touches the email rule, so a blocked IP cannot block the
	 * accounts it targets nor fill the store. A disabled rule or a missing key is skipped.
	 */
	Verdict request(Optional<String> ipKey, Optional<String> emailKey, RateLimitConfig config) {
		long now = Time.currentTimeMillis();
		if (!apply(ipKey.map(key -> IP + key), config.ip(), now)) {
			return Verdict.BLOCKED_IP;
		}
		return apply(emailKey.map(key -> EMAIL + key), config.email(), now) ? Verdict.ALLOWED : Verdict.BLOCKED_EMAIL;
	}

	/** Records that an accepted request for this account came from this IP. */
	void rememberRequest(String userId, String ipKey, long ttlSeconds) {
		store().put(prefix + MARKER + userId, ttlSeconds, Map.of(MARKER_IP, ipKey));
	}

	/**
	 * A password was changed: if a reset was requested for this account, clears the IP it was requested
	 * from and the account's email keys. Without such a request nothing is cleared.
	 */
	void completeReset(String userId, String username, String email) {
		Map<String, String> marker = store().remove(prefix + MARKER + userId);
		if (marker == null) {
			return;
		}
		store().remove(prefix + IP + marker.get(MARKER_IP));
		unblockEmails(username, email);
	}

	/** Clears the email keys an account can be typed as: its username and its email. */
	void unblockEmails(String username, String email) {
		ClientKey.email(username).ifPresent(key -> store().remove(prefix + EMAIL + key));
		ClientKey.email(email).ifPresent(key -> store().remove(prefix + EMAIL + key));
	}

	private boolean apply(Optional<String> key, RateLimitConfig.Rule rule, long now) {
		if (key.isEmpty() || !rule.enabled()) {
			return true;
		}
		String storeKey = prefix + key.get();
		Penalty.State previous = Penalty.State.fromNotes(store().get(storeKey));
		if (previous == null && !store().putIfAbsent(storeKey, RESERVATION_SECONDS)) {
			// Another request (possibly on another node) got there first: this one is a follow-up.
			previous = Penalty.State.fromNotes(store().get(storeKey));
			if (previous == null) {
				previous = new Penalty.State(0, now + rule.baseMillis(), now);
			}
		}
		Penalty.Decision decision = Penalty.apply(previous, now, rule);
		store().put(storeKey, decision.ttlSeconds(), decision.state().toNotes());
		return decision.accepted();
	}

	private SingleUseObjectProvider store() {
		return session.singleUseObjects();
	}
}
