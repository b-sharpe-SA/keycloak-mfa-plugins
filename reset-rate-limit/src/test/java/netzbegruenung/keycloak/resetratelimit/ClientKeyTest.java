package netzbegruenung.keycloak.resetratelimit;

import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ClientKeyTest {

	@Test
	void ipv4IsKeptAsIs() {
		assertEquals(Optional.of("203.0.113.7"), ClientKey.ip("203.0.113.7"));
	}

	@Test
	void ipv6FormsOfSamePrefixShareKey() {
		String key = ClientKey.ip("2001:db8:0:0:1::1").orElseThrow();

		assertEquals(key, ClientKey.ip("2001:0db8:0000:0000:ffff:ffff:ffff:ffff").orElseThrow());
		assertEquals(key, ClientKey.ip("2001:db8::abcd%eth0").orElseThrow());
		assertEquals("2001:db8:0:0::/64", key);
		assertNotEquals(key, ClientKey.ip("2001:db8:0:1::1").orElseThrow());
	}

	@Test
	void ipv4MappedIpv6UsesIpv4Key() {
		assertEquals(Optional.of("192.0.2.1"), ClientKey.ip("::ffff:192.0.2.1"));
	}

	@Test
	void nullOrBlankAddressHasNoKey() {
		assertTrue(ClientKey.ip(null).isEmpty());
		assertTrue(ClientKey.ip(" ").isEmpty());
	}

	@Test
	void unparsableIpv6IsKeptVerbatim() {
		assertEquals(Optional.of("zz::1"), ClientKey.ip("zz::1"));
		assertEquals(Optional.of("1:2:3"), ClientKey.ip("1:2:3"));
	}

	@Test
	void addressIsTrimmed() {
		assertEquals(Optional.of("203.0.113.7"), ClientKey.ip(" 203.0.113.7 "));
	}

	@Test
	void emailKeyIsTrimmedAndLowercased() {
		assertEquals(Optional.of("jane@corp.com"), ClientKey.email(" Jane@Corp.com "));
	}

	@Test
	void nullOrBlankEmailHasNoKey() {
		assertTrue(ClientKey.email(null).isEmpty());
		assertTrue(ClientKey.email("").isEmpty());
		assertTrue(ClientKey.email("  ").isEmpty());
	}
}
