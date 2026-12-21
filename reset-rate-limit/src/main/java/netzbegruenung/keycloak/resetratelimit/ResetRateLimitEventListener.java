package netzbegruenung.keycloak.resetratelimit;

import org.keycloak.events.Event;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.EnumSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Lifts limits when a reset is settled:
 * <ul>
 * <li>a password change of an account that requested a reset clears the IP the request came from and the
 * account's email keys (without such a request, e.g. from the account console, nothing is cleared);</li>
 * <li>an admin who resets the password, or sends the update password email, clears the account's email
 * keys, never an IP.</li>
 * </ul>
 */
public class ResetRateLimitEventListener implements EventListenerProvider {

	private static final Set<EventType> PASSWORD_EVENTS =
		EnumSet.of(EventType.RESET_PASSWORD, EventType.UPDATE_PASSWORD, EventType.UPDATE_CREDENTIAL);
	private static final Pattern ADMIN_RESET_PATH = Pattern.compile("^users/([^/]+)/(reset-password|execute-actions-email)$");

	private final KeycloakSession session;

	public ResetRateLimitEventListener(KeycloakSession session) {
		this.session = session;
	}

	@Override
	public void onEvent(Event event) {
		if (!PASSWORD_EVENTS.contains(event.getType()) || event.getUserId() == null) {
			return;
		}
		UserModel user = user(event.getRealmId(), event.getUserId());
		if (user == null) {
			return;
		}
		new ResetRateLimiter(session, event.getRealmId()).completeReset(user.getId(), user.getUsername(), user.getEmail());
	}

	@Override
	public void onEvent(AdminEvent event, boolean includeRepresentation) {
		if (event.getOperationType() != OperationType.ACTION || event.getResourceType() != ResourceType.USER
			|| event.getResourcePath() == null) {
			return;
		}
		Matcher path = ADMIN_RESET_PATH.matcher(event.getResourcePath());
		if (!path.matches()) {
			return;
		}
		UserModel user = user(event.getRealmId(), path.group(1));
		if (user == null) {
			return;
		}
		new ResetRateLimiter(session, event.getRealmId()).unblockEmails(user.getUsername(), user.getEmail());
	}

	private UserModel user(String realmId, String userId) {
		RealmModel realm = session.realms().getRealm(realmId);
		return realm == null ? null : session.users().getUserById(realm, userId);
	}

	@Override
	public void close() {
	}
}
