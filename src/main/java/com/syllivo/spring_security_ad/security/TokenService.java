package com.syllivo.spring_security_ad.security;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.stereotype.Service;

/**
 * TEMPORARY, FOR TESTING ONLY: Base64 is not signed, so anyone can create a valid
 * token for any user. Replace with JWT before real use. Only this class has to change.
 */
@Service
public class TokenService {

	private static final Duration ACCESS_LIFETIME = Duration.ofMinutes(15);
	private static final SecureRandom RANDOM = new SecureRandom();

	/** Base64 of "expiry:username". */
	public String createAccessToken(String username) {
		return createAccessToken(username, Instant.now().plus(ACCESS_LIFETIME));
	}

	String createAccessToken(String username, Instant expiresAt) {
		String content = expiresAt.getEpochSecond() + ":" + username;
		return Base64.getUrlEncoder().withoutPadding().encodeToString(content.getBytes(StandardCharsets.UTF_8));
	}

	/** Random string. Not stored yet, so it can't be used until /refresh is added. */
	public String createRefreshToken() {
		byte[] bytes = new byte[32];
		RANDOM.nextBytes(bytes);
		return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
	}

	/** Returns the username, or throws if the token is malformed or expired. */
	public String validateAccessToken(String token) {
		long expiresAt;
		String username;
		try {
			String[] parts = new String(Base64.getUrlDecoder().decode(token), StandardCharsets.UTF_8).split(":", 2);
			expiresAt = Long.parseLong(parts[0]);
			username = parts[1];
		} catch (IllegalArgumentException | ArrayIndexOutOfBoundsException e) {
			throw new BadCredentialsException("Malformed token");
		}
		if (Instant.now().getEpochSecond() >= expiresAt) {
			throw new BadCredentialsException("Expired token");
		}
		return username;
	}

}
