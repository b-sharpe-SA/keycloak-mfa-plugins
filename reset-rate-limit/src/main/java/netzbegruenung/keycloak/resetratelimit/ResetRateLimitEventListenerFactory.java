package netzbegruenung.keycloak.resetratelimit;

import org.keycloak.Config;
import org.keycloak.events.EventListenerProvider;
import org.keycloak.events.EventListenerProviderFactory;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;

public class ResetRateLimitEventListenerFactory implements EventListenerProviderFactory {

	public static final String PROVIDER_ID = "reset-rate-limit";

	@Override
	public EventListenerProvider create(KeycloakSession session) {
		return new ResetRateLimitEventListener(session);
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

	@Override
	public String getId() {
		return PROVIDER_ID;
	}
}
