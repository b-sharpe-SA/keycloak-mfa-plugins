package netzbegruenung.keycloak.resetratelimit;

import jakarta.mail.Multipart;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.representations.idm.CredentialRepresentation;
import org.keycloak.representations.idm.EventRepresentation;
import org.keycloak.testframework.annotations.InjectRealm;
import org.keycloak.testframework.annotations.InjectUser;
import org.keycloak.testframework.annotations.KeycloakIntegrationTest;
import org.keycloak.testframework.injection.LifeCycle;
import org.keycloak.testframework.mail.MailServer;
import org.keycloak.testframework.mail.annotations.InjectMailServer;
import org.keycloak.testframework.oauth.OAuthClient;
import org.keycloak.testframework.oauth.annotations.InjectOAuthClient;
import org.keycloak.testframework.realm.ManagedRealm;
import org.keycloak.testframework.realm.ManagedUser;
import org.keycloak.testframework.realm.RealmBuilder;
import org.keycloak.testframework.realm.RealmConfig;
import org.keycloak.testframework.realm.UserBuilder;
import org.keycloak.testframework.realm.UserConfig;
import org.keycloak.testframework.remote.timeoffset.InjectTimeOffSet;
import org.keycloak.testframework.remote.timeoffset.TimeOffSet;
import org.keycloak.testframework.server.KeycloakServerConfig;
import org.keycloak.testframework.server.KeycloakServerConfigBuilder;
import org.keycloak.testframework.ui.annotations.InjectPage;
import org.keycloak.testframework.ui.annotations.InjectWebDriver;
import org.keycloak.testframework.ui.page.LoginPage;
import org.keycloak.testframework.ui.page.LoginPasswordResetPage;
import org.keycloak.testframework.ui.page.LoginPasswordUpdatePage;
import org.keycloak.testframework.ui.webdriver.ManagedWebDriver;

import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The step and the listener in a running Keycloak. Every request comes from 127.0.0.1, so each test gets a
 * fresh realm (and with it fresh counters, which are keyed by realm).
 */
@KeycloakIntegrationTest(config = ResetRateLimitFlowTest.ServerConfig.class)
public class ResetRateLimitFlowTest {

	private static final String BLOCKED = "You cannot request a password reset at the moment";
	private static final String EMAIL_SENT = "You should receive an email shortly";
	private static final Pattern RESET_LINK = Pattern.compile("(https?://\\S+action-token\\S+)");

	@InjectRealm(config = ResetRealmConfig.class, lifecycle = LifeCycle.METHOD)
	ManagedRealm managedRealm;

	@InjectUser(config = ResetUserConfig.class, lifecycle = LifeCycle.METHOD)
	ManagedUser user;

	@InjectMailServer
	MailServer mailServer;

	@InjectWebDriver
	ManagedWebDriver driver;

	@InjectPage
	LoginPage loginPage;

	@InjectPage
	LoginPasswordResetPage resetPage;

	@InjectPage
	LoginPasswordUpdatePage updatePasswordPage;

	@InjectTimeOffSet
	TimeOffSet timeOffSet;

	@InjectOAuthClient(lifecycle = LifeCycle.METHOD)
	OAuthClient oauth;

	@BeforeEach
	public void setUp() {
		driver.open(managedRealm.getBaseUrl());
		driver.cookies().deleteAll();
		ResetRateLimitTestSupport.setupResetFlow(managedRealm, Map.of());
	}

	@Test
	public void firstRequestSendsOneEmail() {
		int before = mails();

		requestReset(user.getUsername());

		assertAccepted();
		assertTrue(mailServer.waitForIncomingEmail(10_000, before + 1), "Expected the reset email");
	}

	@Test
	public void secondRequestFromSameIpIsBlocked() {
		requestReset(user.getUsername());
		assertAccepted();
		int before = mails();

		requestReset("someone-else@example.com");

		assertBlocked();
		assertEquals(before, mails(), "No email while blocked");
		EventRepresentation event = lastRateLimitEvent();
		assertEquals("ip", event.getDetails().get("reason"));
		assertEquals("someone-else@example.com", event.getDetails().get("username"));
	}

	@Test
	public void unknownAccountIsBlockedTheSameWay() {
		requestReset("nobody@example.com");
		assertAccepted();

		requestReset("nobody@example.com");

		assertBlocked();
	}

	@Test
	public void sameEmailIsBlockedWhenIpRuleIsOff() {
		ResetRateLimitTestSupport.updateConfig(managedRealm, Map.of("ipBaseDelay", "0"));
		requestReset(user.getUsername());
		assertAccepted();

		requestReset(user.getUsername());
		assertBlocked();
		assertEquals("email", lastRateLimitEvent().getDetails().get("reason"));

		requestReset("other@example.com");
		assertAccepted();
	}

	@Test
	public void insistingEscalatesTheBlock() {
		requestReset(user.getUsername());
		assertAccepted();

		// Refused, and the block grows to 25 minutes from now.
		requestReset("a@example.com");
		assertBlocked();

		// 6 minutes later the base delay would be over, but not the 25 minutes: refused again, now 125.
		timeOffSet.set(6 * 60);
		requestReset("b@example.com");
		assertBlocked();

		// Past those 125 minutes the IP gets through again.
		timeOffSet.set((6 + 126) * 60);
		requestReset("c@example.com");
		assertAccepted();
	}

	@Test
	public void completedResetClearsTheIp() throws Exception {
		int before = mails();
		requestReset(user.getUsername());
		assertAccepted();
		assertTrue(mailServer.waitForIncomingEmail(10_000, before + 1), "Expected the reset email");

		driver.open(resetLink(mailServer.getLastReceivedMessage()));
		updatePasswordPage.assertCurrent();
		updatePasswordPage.changePassword("a-new-password-1", "a-new-password-1");

		requestReset("someone-else@example.com");
		assertAccepted();
	}

	@Test
	public void linkOpenedOnAnotherDeviceBehindTheSameIpWorks() throws Exception {
		int before = mails();
		requestReset(user.getUsername());
		assertAccepted();
		assertTrue(mailServer.waitForIncomingEmail(10_000, before + 1), "Expected the reset email");

		// Another browser on the same IP: no authentication session, so Keycloak re-runs the whole flow.
		driver.cookies().deleteAll();
		driver.open(resetLink(mailServer.getLastReceivedMessage()));
		updatePasswordPage.assertCurrent();
		updatePasswordPage.changePassword("a-new-password-2", "a-new-password-2");

		requestReset("someone-else@example.com");
		assertAccepted();
	}

	@Test
	public void blockedAccountStillLogsInWithoutAnyNotice() {
		ResetRateLimitTestSupport.updateConfig(managedRealm, Map.of("ipBaseDelay", "0"));
		requestReset(user.getUsername());
		requestReset(user.getUsername());
		assertBlocked();

		driver.cookies().deleteAll();
		oauth.openLoginForm();
		loginPage.assertCurrent();
		assertTrue(loginPage.getErrorMessage().isEmpty(), "The login page must not hint at the reset block");
		loginPage.fillLogin(user.getUsername(), user.getPassword());
		loginPage.submit();

		assertNotNull(oauth.parseLoginResponse().getCode(), "Expected a normal login");
	}

	@Test
	public void adminResetPasswordUnblocksEmail() {
		ResetRateLimitTestSupport.updateConfig(managedRealm, Map.of("ipBaseDelay", "0"));
		requestReset(user.getUsername());
		requestReset(user.getUsername());
		assertBlocked();

		CredentialRepresentation password = new CredentialRepresentation();
		password.setType(CredentialRepresentation.PASSWORD);
		password.setValue("an-admin-password-1");
		password.setTemporary(false);
		user.admin().resetPassword(password);

		requestReset(user.getUsername());
		assertAccepted();
	}

	@Test
	public void adminExecuteActionsEmailUnblocksEmail() {
		ResetRateLimitTestSupport.updateConfig(managedRealm, Map.of("ipBaseDelay", "0"));
		requestReset(user.getEmail());
		requestReset(user.getEmail());
		assertBlocked();

		user.admin().executeActionsEmail(List.of("UPDATE_PASSWORD"));

		requestReset(user.getEmail());
		assertAccepted();
	}

	private void requestReset(String username) {
		driver.open(managedRealm.getBaseUrl() + "/login-actions/reset-credentials?client_id=account-console");
		resetPage.assertCurrent();
		resetPage.changePassword(username);
	}

	private void assertAccepted() {
		loginPage.assertCurrent();
		String notice = loginPage.getSuccessMessage();
		assertTrue(notice != null && notice.contains(EMAIL_SENT), "Expected the email-sent notice, got: " + notice);
	}

	private void assertBlocked() {
		// Like "Send Reset Email" with its notice, the step restarts the login with its message.
		loginPage.assertCurrent();
		assertTrue(loginPage.getErrorMessage().orElse("").contains(BLOCKED),
			"Expected the rate limit message, got: " + loginPage.getErrorMessage());
	}

	private int mails() {
		return mailServer.getReceivedMessages().length;
	}

	private EventRepresentation lastRateLimitEvent() {
		return managedRealm.admin().getEvents(List.of("SEND_RESET_PASSWORD_ERROR"), null, null, null, null, null, null, null)
			.stream()
			.filter(event -> "reset_rate_limited".equals(event.getError()))
			.findFirst()
			.orElseThrow(() -> new AssertionError("No reset_rate_limited event stored"));
	}

	private static String resetLink(MimeMessage message) throws Exception {
		Object content = message.getContent();
		String text = content instanceof Multipart multipart
			? String.valueOf(multipart.getBodyPart(0).getContent())
			: String.valueOf(content);
		Matcher matcher = RESET_LINK.matcher(text);
		assertTrue(matcher.find(), "Expected a reset link in: " + text);
		return matcher.group(1);
	}

	public static class ResetRealmConfig implements RealmConfig {
		@Override
		public RealmBuilder configure(RealmBuilder realm) {
			// A fresh id per test: counters are keyed by realm id and live in the server's cache.
			return realm.id(UUID.randomUUID().toString())
				.resetPasswordAllowed(true)
				.eventsEnabled(true)
				.eventsListeners("jboss-logging", "reset-rate-limit");
		}
	}

	public static class ResetUserConfig implements UserConfig {
		@Override
		public UserBuilder configure(UserBuilder user) {
			return user.username("reset-user")
				.password("password")
				.name("Reset", "User")
				.email("reset-user@example.com")
				.emailVerified(true);
		}
	}

	public static class ServerConfig implements KeycloakServerConfig {
		@Override
		public KeycloakServerConfigBuilder configure(KeycloakServerConfigBuilder config) {
			return config.dependencyCurrentProject();
		}
	}
}
