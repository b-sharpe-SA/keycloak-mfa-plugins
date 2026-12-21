package netzbegruenung.keycloak.resetratelimit;

import org.jboss.logging.Logger;
import org.keycloak.authentication.AuthenticationFlowContext;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.authenticators.browser.AbstractUsernameFormAuthenticator;
import org.keycloak.events.Details;
import org.keycloak.events.EventType;
import org.keycloak.models.AuthenticatorConfigModel;
import org.keycloak.models.DefaultActionTokenKey;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.utils.FormMessage;

import java.util.Optional;

/**
 * "Reset email rate limit": placed in the reset credentials flow right after "Choose User" and before
 * "Send Reset Email", it lets a request through or sends the user back to the "forgot password" form with
 * a message that gives no duration. It never needs the account: "Choose User" leaves no user when the
 * account does not exist, and such requests are limited all the same.
 */
public class ResetRateLimitAuthenticator implements Authenticator {

	private static final Logger logger = Logger.getLogger(ResetRateLimitAuthenticator.class);

	static final String MESSAGE_KEY = "resetRateLimited";
	static final String ERROR = "reset_rate_limited";
	static final String REASON = "reason";
	private static final String FORM_USERNAME = "username";

	@Override
	public void authenticate(AuthenticationFlowContext context) {
		if (isResetLinkClick(context)) {
			// The verified link re-runs the flow in a fresh session; "Send Reset Email" lets it through too.
			context.success();
			return;
		}
		AuthenticatorConfigModel configModel = context.getAuthenticatorConfig();
		RateLimitConfig config = RateLimitConfig.from(configModel == null ? null : configModel.getConfig());
		String attempted = typedUsername(context);
		Optional<String> ipKey = ClientKey.ip(context.getConnection().getRemoteAddr());
		ResetRateLimiter limiter = new ResetRateLimiter(context.getSession(), context.getRealm().getId());

		ResetRateLimiter.Verdict verdict = limiter.request(ipKey, ClientKey.email(attempted), config);
		if (verdict == ResetRateLimiter.Verdict.ALLOWED) {
			UserModel user = context.getUser();
			if (user != null && ipKey.isPresent()) {
				limiter.rememberRequest(user.getId(), ipKey.get(), Math.max(1L, config.ip().forgetMillis() / 1000L));
			}
			context.success();
			return;
		}

		String reason = verdict == ResetRateLimiter.Verdict.BLOCKED_IP ? "ip" : "email";
		logger.debugf("Refusing a password reset request by the %s rule", reason);
		context.getEvent().clone()
			.event(EventType.SEND_RESET_PASSWORD)
			.detail(Details.USERNAME, attempted)
			.detail(REASON, reason)
			.error(ERROR);
		context.forkWithErrorMessage(new FormMessage(null, MESSAGE_KEY));
	}

	/** The click on a reset link: the session carries the verified action token's user, who is the flow's user. */
	private static boolean isResetLinkClick(AuthenticationFlowContext context) {
		String tokenUserId = context.getAuthenticationSession().getAuthNote(DefaultActionTokenKey.ACTION_TOKEN_USER_ID);
		UserModel user = context.getUser();
		return tokenUserId != null && user != null && tokenUserId.equals(user.getId());
	}

	/**
	 * The text typed in the "forgot password" form, read from the request "Choose User" just handled;
	 * without a form, the trimmed copy "Choose User" keeps in ATTEMPTED_USERNAME.
	 */
	private static String typedUsername(AuthenticationFlowContext context) {
		String typed = context.getHttpRequest().getDecodedFormParameters().getFirst(FORM_USERNAME);
		return typed != null ? typed : context.getAuthenticationSession().getAuthNote(AbstractUsernameFormAuthenticator.ATTEMPTED_USERNAME);
	}

	/** Never called: the step shows no form of its own. */
	@Override
	public void action(AuthenticationFlowContext context) {
	}

	@Override
	public boolean requiresUser() {
		return false;
	}

	@Override
	public boolean configuredFor(KeycloakSession session, RealmModel realm, UserModel user) {
		return true;
	}

	@Override
	public void setRequiredActions(KeycloakSession session, RealmModel realm, UserModel user) {
	}

	@Override
	public void close() {
	}
}
