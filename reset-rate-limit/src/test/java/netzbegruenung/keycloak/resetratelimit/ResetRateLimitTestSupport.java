package netzbegruenung.keycloak.resetratelimit;

import jakarta.ws.rs.core.Response;
import org.keycloak.admin.client.resource.RealmResource;
import org.keycloak.representations.idm.AuthenticationExecutionInfoRepresentation;
import org.keycloak.representations.idm.AuthenticatorConfigRepresentation;
import org.keycloak.representations.idm.RealmRepresentation;
import org.keycloak.testframework.realm.ManagedRealm;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Sets the realm up the way the module README tells an admin to: a copy of the "reset credentials" flow with
 * the "Reset email rate limit" step right after "Choose User", configured, and bound as the realm's reset
 * credentials flow.
 */
final class ResetRateLimitTestSupport {

	static final String FLOW_ALIAS = "reset-rate-limited";
	private static final String PROVIDER_ID = "reset-rate-limit";

	private ResetRateLimitTestSupport() {
	}

	static void setupResetFlow(ManagedRealm managedRealm, Map<String, String> config) {
		RealmResource realm = managedRealm.admin();
		try (Response response = realm.flows().copy("reset credentials", Map.of("newName", FLOW_ALIAS))) {
			if (response.getStatus() != 201) {
				throw new IllegalStateException("Failed to copy the reset credentials flow: " + response.getStatus());
			}
		}
		realm.flows().addExecution(FLOW_ALIAS, Map.of("provider", PROVIDER_ID));

		AuthenticationExecutionInfoRepresentation execution = findExecution(realm);
		while (topLevelIndex(realm, execution.getId()) > 1) {
			realm.flows().raisePriority(execution.getId());
		}
		execution = findExecution(realm);
		execution.setRequirement("REQUIRED");
		realm.flows().updateExecutions(FLOW_ALIAS, execution);

		AuthenticatorConfigRepresentation configRepresentation = new AuthenticatorConfigRepresentation();
		configRepresentation.setAlias(PROVIDER_ID);
		configRepresentation.setConfig(new HashMap<>(config));
		try (Response response = realm.flows().newExecutionConfig(execution.getId(), configRepresentation)) {
			if (response.getStatus() != 201) {
				throw new IllegalStateException("Failed to create the step's configuration: " + response.getStatus());
			}
		}

		RealmRepresentation realmRepresentation = realm.toRepresentation();
		realmRepresentation.setResetCredentialsFlow(FLOW_ALIAS);
		realm.update(realmRepresentation);
	}

	static void updateConfig(ManagedRealm managedRealm, Map<String, String> overrides) {
		RealmResource realm = managedRealm.admin();
		String configId = findExecution(realm).getAuthenticationConfig();
		AuthenticatorConfigRepresentation config = realm.flows().getAuthenticatorConfig(configId);
		config.getConfig().putAll(overrides);
		realm.flows().updateAuthenticatorConfig(configId, config);
	}

	private static AuthenticationExecutionInfoRepresentation findExecution(RealmResource realm) {
		return realm.flows().getExecutions(FLOW_ALIAS).stream()
			.filter(execution -> PROVIDER_ID.equals(execution.getProviderId()))
			.findFirst()
			.orElseThrow(() -> new IllegalStateException(PROVIDER_ID + " execution not found in " + FLOW_ALIAS));
	}

	private static int topLevelIndex(RealmResource realm, String executionId) {
		List<AuthenticationExecutionInfoRepresentation> topLevel = realm.flows().getExecutions(FLOW_ALIAS).stream()
			.filter(execution -> execution.getLevel() == 0)
			.toList();
		for (int i = 0; i < topLevel.size(); i++) {
			if (executionId.equals(topLevel.get(i).getId())) {
				return i;
			}
		}
		throw new IllegalStateException("Execution " + executionId + " not found at the top of " + FLOW_ALIAS);
	}
}
