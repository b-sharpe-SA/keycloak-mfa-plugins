package netzbegruenung.keycloak.resetratelimit;

import org.keycloak.Config;
import org.keycloak.authentication.Authenticator;
import org.keycloak.authentication.AuthenticatorFactory;
import org.keycloak.models.AuthenticationExecutionModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;

import java.util.List;

public class ResetRateLimitAuthenticatorFactory implements AuthenticatorFactory {

	public static final String PROVIDER_ID = "reset-rate-limit";
	private static final ResetRateLimitAuthenticator SINGLETON = new ResetRateLimitAuthenticator();

	private static final AuthenticationExecutionModel.Requirement[] REQUIREMENT_CHOICES = {
		AuthenticationExecutionModel.Requirement.REQUIRED,
		AuthenticationExecutionModel.Requirement.DISABLED
	};

	@Override
	public String getId() {
		return PROVIDER_ID;
	}

	@Override
	public Authenticator create(KeycloakSession session) {
		return SINGLETON;
	}

	@Override
	public AuthenticationExecutionModel.Requirement[] getRequirementChoices() {
		return REQUIREMENT_CHOICES;
	}

	@Override
	public boolean isConfigurable() {
		return true;
	}

	@Override
	public boolean isUserSetupAllowed() {
		return false;
	}

	@Override
	public List<ProviderConfigProperty> getConfigProperties() {
		return List.of(
			new ProviderConfigProperty(RateLimitConfig.EMAIL_BASE_DELAY, "Email: base delay (minutes)",
				"After a reset is requested for an email or username, further requests for it are refused for this many minutes. 0 disables the email rule.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_DELAY),
			new ProviderConfigProperty(RateLimitConfig.EMAIL_MULTIPLIER, "Email: multiplier",
				"Every further request for the same email or username, refused or not, multiplies the delay by this factor. 1 keeps the delay fixed.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_MULTIPLIER),
			new ProviderConfigProperty(RateLimitConfig.EMAIL_MAX_DELAY, "Email: maximum delay (minutes)",
				"The email delay never grows beyond this many minutes.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_MAX_DELAY),
			new ProviderConfigProperty(RateLimitConfig.EMAIL_FORGET_AFTER, "Email: forget after (minutes)",
				"After this many minutes without any request for an email or username, it starts over at the base delay.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_FORGET_AFTER),
			new ProviderConfigProperty(RateLimitConfig.IP_BASE_DELAY, "IP: base delay (minutes)",
				"After a reset request from an IP address (IPv6: its /64), further requests from it are refused for this many minutes. 0 disables the IP rule.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_DELAY),
			new ProviderConfigProperty(RateLimitConfig.IP_MULTIPLIER, "IP: multiplier",
				"Every further request from the same IP address, refused or not, multiplies the delay by this factor. 1 keeps the delay fixed.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_MULTIPLIER),
			new ProviderConfigProperty(RateLimitConfig.IP_MAX_DELAY, "IP: maximum delay (minutes)",
				"The IP delay never grows beyond this many minutes.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_MAX_DELAY),
			new ProviderConfigProperty(RateLimitConfig.IP_FORGET_AFTER, "IP: forget after (minutes)",
				"After this many minutes without any request from an IP address, it starts over at the base delay.",
				ProviderConfigProperty.STRING_TYPE, RateLimitConfig.DEFAULT_FORGET_AFTER)
		);
	}

	@Override
	public String getHelpText() {
		return "Limits password reset requests per IP address and per email or username, with a delay that grows when requests insist.";
	}

	@Override
	public String getDisplayType() {
		return "Reset email rate limit";
	}

	@Override
	public String getReferenceCategory() {
		return null;
	}

	@Override
	public void init(Config.Scope config) {
	}

	@Override
	public void postInit(KeycloakSessionFactory factory) {
	}

	@Override
	public void close() {
	}
}
