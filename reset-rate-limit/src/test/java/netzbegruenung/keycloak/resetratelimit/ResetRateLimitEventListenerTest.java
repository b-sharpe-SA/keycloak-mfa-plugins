package netzbegruenung.keycloak.resetratelimit;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.events.Event;
import org.keycloak.events.EventType;
import org.keycloak.events.admin.AdminEvent;
import org.keycloak.events.admin.OperationType;
import org.keycloak.events.admin.ResourceType;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.RealmProvider;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserProvider;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class ResetRateLimitEventListenerTest {

	private static final String MARKER = "reset-rate-limit.r1.marker.u1";
	private static final String IP = "reset-rate-limit.r1.ip.1.1.1.1";
	private static final String USERNAME_KEY = "reset-rate-limit.r1.email.jdoe";
	private static final String EMAIL_KEY = "reset-rate-limit.r1.email.jane@x";

	private final Map<String, Map<String, String>> entries = new HashMap<>();
	private KeycloakSession session;
	private ResetRateLimitEventListener listener;

	@BeforeEach
	void setUp() {
		session = mock(KeycloakSession.class);
		SingleUseObjectProvider store = InMemorySingleUseObjects.backedBy(entries);
		when(session.singleUseObjects()).thenReturn(store);

		RealmModel realm = mock(RealmModel.class);
		when(realm.getId()).thenReturn("r1");
		RealmProvider realms = mock(RealmProvider.class);
		when(realms.getRealm("r1")).thenReturn(realm);
		when(session.realms()).thenReturn(realms);

		UserModel user = mock(UserModel.class);
		when(user.getId()).thenReturn("u1");
		when(user.getUsername()).thenReturn("jdoe");
		when(user.getEmail()).thenReturn("jane@x");
		UserProvider users = mock(UserProvider.class);
		when(users.getUserById(realm, "u1")).thenReturn(user);
		when(session.users()).thenReturn(users);

		listener = new ResetRateLimitEventListener(session);

		entries.put(MARKER, new HashMap<>(Map.of("ip", "1.1.1.1")));
		entries.put(IP, new HashMap<>());
		entries.put(USERNAME_KEY, new HashMap<>());
		entries.put(EMAIL_KEY, new HashMap<>());
	}

	@Test
	void passwordEventsCompleteTheReset() {
		for (EventType type : new EventType[]{EventType.RESET_PASSWORD, EventType.UPDATE_PASSWORD, EventType.UPDATE_CREDENTIAL}) {
			setUp();

			listener.onEvent(event(type, "r1", "u1"));

			assertTrue(entries.isEmpty(), type + " should clear the marker, its IP and the account's email keys");
		}
	}

	@Test
	void otherEventTypesAreIgnored() {
		listener.onEvent(event(EventType.LOGIN, "r1", "u1"));

		assertEquals(Set.of(MARKER, IP, USERNAME_KEY, EMAIL_KEY), entries.keySet());
	}

	@Test
	void eventWithoutUserOrUnknownUserOrRealmIsIgnored() {
		listener.onEvent(event(EventType.RESET_PASSWORD, "r1", null));
		listener.onEvent(event(EventType.RESET_PASSWORD, "r1", "ghost"));
		listener.onEvent(event(EventType.RESET_PASSWORD, "unknown-realm", "u1"));

		assertEquals(Set.of(MARKER, IP, USERNAME_KEY, EMAIL_KEY), entries.keySet());
	}

	@Test
	void adminResetPasswordUnblocksEmails() {
		listener.onEvent(adminEvent(OperationType.ACTION, ResourceType.USER, "users/u1/reset-password"), false);

		assertEquals(Set.of(MARKER, IP), entries.keySet());
	}

	@Test
	void adminExecuteActionsEmailUnblocksEmails() {
		listener.onEvent(adminEvent(OperationType.ACTION, ResourceType.USER, "users/u1/execute-actions-email"), false);

		assertEquals(Set.of(MARKER, IP), entries.keySet());
	}

	@Test
	void otherAdminEventsAreIgnored() {
		listener.onEvent(adminEvent(OperationType.UPDATE, ResourceType.USER, "users/u1"), false);
		listener.onEvent(adminEvent(OperationType.ACTION, ResourceType.USER, "users/u1/logout"), false);
		listener.onEvent(adminEvent(OperationType.ACTION, ResourceType.CLIENT, "users/u1/reset-password"), false);
		listener.onEvent(adminEvent(OperationType.ACTION, ResourceType.USER, null), false);
		listener.onEvent(adminEvent(OperationType.ACTION, ResourceType.USER, "users/ghost/reset-password"), false);

		assertEquals(Set.of(MARKER, IP, USERNAME_KEY, EMAIL_KEY), entries.keySet());
	}

	@Test
	void factoryCreatesTheListener() {
		ResetRateLimitEventListenerFactory factory = new ResetRateLimitEventListenerFactory();

		assertEquals("reset-rate-limit", factory.getId());
		assertInstanceOf(ResetRateLimitEventListener.class, factory.create(session));
	}

	private static Event event(EventType type, String realmId, String userId) {
		Event event = new Event();
		event.setType(type);
		event.setRealmId(realmId);
		event.setUserId(userId);
		return event;
	}

	private static AdminEvent adminEvent(OperationType operation, ResourceType resource, String path) {
		AdminEvent event = new AdminEvent();
		event.setRealmId("r1");
		event.setOperationType(operation);
		event.setResourceType(resource);
		event.setResourcePath(path);
		return event;
	}
}
