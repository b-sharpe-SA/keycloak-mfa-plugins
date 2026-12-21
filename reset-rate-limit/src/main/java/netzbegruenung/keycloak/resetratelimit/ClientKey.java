package netzbegruenung.keycloak.resetratelimit;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Builds the keys the two rules count under. An IPv4 address counts alone; an IPv6 address counts with
 * its whole /64, which one client usually controls entirely. The email key is the text typed in the
 * form, never the account it resolves to, so the limit says nothing about which accounts exist.
 */
final class ClientKey {

	/** Only an IPv6 literal goes to InetAddress: anything else would be looked up in DNS. */
	private static final Pattern IPV6_LITERAL = Pattern.compile("[0-9A-Fa-f:.]+");

	private ClientKey() {
	}

	static Optional<String> ip(String remoteAddr) {
		if (remoteAddr == null || remoteAddr.isBlank()) {
			return Optional.empty();
		}
		String address = remoteAddr.trim();
		if (address.indexOf(':') < 0) {
			return Optional.of(address);
		}
		int zone = address.indexOf('%');
		String literal = zone < 0 ? address : address.substring(0, zone);
		if (!IPV6_LITERAL.matcher(literal).matches()) {
			return Optional.of(address);
		}
		try {
			InetAddress parsed = InetAddress.getByName(literal);
			if (parsed instanceof Inet6Address) {
				byte[] bytes = parsed.getAddress();
				return Optional.of(String.format("%x:%x:%x:%x::/64",
					group(bytes, 0), group(bytes, 2), group(bytes, 4), group(bytes, 6)));
			}
			// An IPv4-mapped IPv6 address comes back as an Inet4Address.
			return Optional.of(parsed.getHostAddress());
		} catch (UnknownHostException e) {
			return Optional.of(address);
		}
	}

	static Optional<String> email(String attempted) {
		if (attempted == null || attempted.isBlank()) {
			return Optional.empty();
		}
		return Optional.of(attempted.trim().toLowerCase(Locale.ROOT));
	}

	private static int group(byte[] bytes, int offset) {
		return ((bytes[offset] & 0xff) << 8) | (bytes[offset + 1] & 0xff);
	}
}
