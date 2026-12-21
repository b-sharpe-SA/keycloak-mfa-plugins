package netzbegruenung.keycloak.resetratelimit;

import jakarta.ws.rs.core.MultivaluedHashMap;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.common.ClientConnection;
import org.keycloak.events.Details;
import org.keycloak.events.EventBuilder;
import org.keycloak.events.EventType;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.DefaultActionTokenKey;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.SingleUseObjectProvider;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.sessions.AuthenticationSessionModel;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.RETURNS_SELF;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class ResetRateLimitAuthenticatorTest {

	private final Map<String, Map<String, String>> entries = new HashMap<>();
	private final ResetRateLimitAuthenticator authenticator = new ResetRateLimitAuthenticator();

	private AuthenticationFlowContext context;
	private AuthenticationSessionModel authSession;
	private ClientConnection connection;
	private EventBuilder event;
	private KeycloakSession session;
	private MultivaluedHashMap<String, String> form;

	@BeforeEach
	void setUp() {
		session = mock(KeycloakSession.class);
		SingleUseObjectProvider store = InMemorySingleUseObjects.backedBy(entries);
		when(session.singleUseObjects()).thenReturn(store);
		RealmModel realm = mock(RealmModel.class);
		when(realm.getId()).thenReturn("r1");
		authSession = mock(AuthenticationSessionModel.class);
		connection = mock(ClientConnection.class);
		event = mock(EventBuilder.class, RETURNS_SELF);

		context = mock(AuthenticationFlowContext.class);
		when(context.getSession()).thenReturn(session);
		when(context.getRealm()).thenReturn(realm);
		when(context.getAuthenticationSession()).thenReturn(authSession);
		when(context.getConnection()).thenReturn(connection);
		when(context.getEvent()).thenReturn(event);

		form = new MultivaluedHashMap<>();
		HttpRequest httpRequest = mock(HttpRequest.class);
		when(httpRequest.getDecodedFormParameters()).thenReturn(form);
		when(context.getHttpRequest()).thenReturn(httpRequest);
	}

	@Test
	void resetLinkClickPassesWithoutCounting() {
		// The reset link opened in a fresh browser re-runs the flow with the verified token's user.
		when(authSession.getAuthNote(DefaultActionTokenKey.ACTION_TOKEN_USER_ID)).thenReturn("u1");

		request("1.1.1.1", null, user("u1"), Map.of());
		request("1.1.1.1", null, user("u1"), Map.of());

		verify(context, times(2)).success();
		assertTrue(entries.isEmpty(), "A link click must neither count nor move the marker");
	}

	@Test
	void actionTokenOfAnotherAccountOrWithoutUserIsCounted() {
		when(authSession.getAuthNote(DefaultActionTokenKey.ACTION_TOKEN_USER_ID)).thenReturn("u2");

		request("1.1.1.1", "a@x", user("u1"), Map.of());
		request("1.1.1.1", "b@x", null, Map.of());

		verify(context, times(1)).success();
		verify(event).detail("reason", "ip");
	}

	@Test
	void existingAccountIsLimitedByTheTypedUsername() {
		// The form value of the request "Choose User" just handled is read first.
		form.putSingle("username", "JDoe");
		request("1.1.1.1", null, user("u1"), Map.of("ipBaseDelay", "0"));
		request("2.2.2.2", null, user("u1"), Map.of("ipBaseDelay", "0"));

		verify(context, times(1)).success();
		verify(event).detail("reason", "email");
		verify(event).detail(Details.USERNAME, "JDoe");
	}

	@Test
	void allowedRequestSucceedsAndRemembersUser() {
		request("1.1.1.1", "jdoe", user("u1"), Map.of());

		verify(context).success();
		assertEquals(Map.of("ip", "1.1.1.1"), entries.get("reset-rate-limit.r1.marker.u1"));
	}

	@Test
	void unknownAccountAllowedWithoutMarker() {
		request("1.1.1.1", "nobody@x", null, Map.of());

		verify(context).success();
		assertFalse(entries.keySet().stream().anyMatch(key -> key.contains(".marker.")));
	}

	@Test
	void blockedRequestForksWithMessageAndLogsEvent() {
		request("1.1.1.1", "a@x", null, Map.of());
		request("1.1.1.1", "b@x", null, Map.of());

		verify(context, times(1)).success();
		verify(context).forkWithErrorMessage(argThat(message ->
			"resetRateLimited".equals(message.getMessage()) && FormMessage.GLOBAL.equals(message.getField())));
		verify(event).event(EventType.SEND_RESET_PASSWORD);
		verify(event).detail(Details.USERNAME, "b@x");
		verify(event).detail("reason", "ip");
		verify(event).error("reset_rate_limited");
	}

	@Test
	void emailBlockReportsEmailReason() {
		request("1.1.1.1", "a@x", null, Map.of("ipBaseDelay", "0"));
		request("2.2.2.2", "a@x", null, Map.of("ipBaseDelay", "0"));

		verify(context, times(1)).success();
		verify(event).detail("reason", "email");
		verify(event).error("reset_rate_limited");
	}

	@Test
	void unconfiguredStepUsesDefaults() {
		request("1.1.1.1", "a@x", null, null);
		request("1.1.1.1", "b@x", null, null);

		verify(context, times(1)).success();
		verify(event).detail("reason", "ip");
	}

	@Test
	void missingAttemptedUsernameAppliesIpRuleOnly() {
		request("1.1.1.1", null, null, Map.of());
		request("1.1.1.1", null, null, Map.of());

		verify(context, times(1)).success();
		verify(event).detail("reason", "ip");
		assertFalse(entries.keySet().stream().anyMatch(key -> key.contains(".email.")));
	}

	@Test
	void missingRemoteAddressAppliesEmailRuleOnly() {
		request(null, "a@x", user("u1"), Map.of());
		request(null, "a@x", user("u1"), Map.of());

		verify(context, times(1)).success();
		verify(event).detail("reason", "email");
		assertNull(entries.get("reset-rate-limit.r1.marker.u1"));
	}

	@Test
	void stepNeedsNoUserAndShowsNoForm() {
		assertFalse(authenticator.requiresUser());
		assertTrue(authenticator.configuredFor(session, null, null));

		authenticator.action(context);

		verify(context, never()).success();
		verify(context, never()).forkWithErrorMessage(any());
	}

	@Test
	void factoryExposesEightSettingsWithDefaults() {
		ResetRateLimitAuthenticatorFactory factory = new ResetRateLimitAuthenticatorFactory();
		List<ProviderConfigProperty> properties = factory.getConfigProperties();

		assertEquals("reset-rate-limit", factory.getId());
		assertTrue(factory.isConfigurable());
		assertFalse(factory.isUserSetupAllowed());
		assertArrayEquals(new AuthenticationExecutionModel.Requirement[]{
			AuthenticationExecutionModel.Requirement.REQUIRED,
			AuthenticationExecutionModel.Requirement.DISABLED}, factory.getRequirementChoices());
		assertInstanceOf(ResetRateLimitAuthenticator.class, factory.create(session));
		assertEquals(List.of("emailBaseDelay", "emailMultiplier", "emailMaxDelay", "emailForgetAfter",
				"ipBaseDelay", "ipMultiplier", "ipMaxDelay", "ipForgetAfter"),
			properties.stream().map(ProviderConfigProperty::getName).toList());
		assertEquals(List.of("5", "5", "1440", "1440", "5", "5", "1440", "1440"),
			properties.stream().map(ProviderConfigProperty::getDefaultValue).toList());
	}

	private void request(String remoteAddr, String attempted, UserModel user, Map<String, String> config) {
		when(connection.getRemoteAddr()).thenReturn(remoteAddr);
		when(authSession.getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME)).thenReturn(attempted);
		when(context.getUser()).thenReturn(user);
		when(context.getAuthenticatorConfig()).thenReturn(config == null ? null : configModel(config));
		authenticator.authenticate(context);
	}

	private static AuthenticatorConfigModel configModel(Map<String, String> config) {
		AuthenticatorConfigModel model = new AuthenticatorConfigModel();
		model.setConfig(new HashMap<>(config));
		return model;
	}

	private static UserModel user(String id) {
		UserModel user = mock(UserModel.class);
		when(user.getId()).thenReturn(id);
		return user;
	}
}
