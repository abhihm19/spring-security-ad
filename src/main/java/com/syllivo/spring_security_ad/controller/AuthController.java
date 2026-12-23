package com.syllivo.spring_security_ad.controller;

import java.util.Collections;
import java.util.Locale;
import java.util.Map;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;

import com.syllivo.spring_security_ad.security.TokenService;

record LoginRequest(String username, String password) {

	// Keeps the password out of logs
	@Override
	public String toString() {
		return "LoginRequest[username=" + username + "]";
	}
}

record LoginResponse(String accessToken, String refreshToken) {}

@RestController
public class AuthController {

	private final AuthenticationManager authenticationManager;
	private final TokenService tokenService;

	public AuthController(AuthenticationManager authenticationManager, TokenService tokenService) {
		this.authenticationManager = authenticationManager;
		this.tokenService = tokenService;
	}

	@PostMapping("/login")
	public LoginResponse login(@RequestBody LoginRequest request) {
		// "User@example.com" -> "user", so it matches sec_users.username
		String username = request.username() == null ? ""
				: request.username().trim().toLowerCase(Locale.ROOT).split("@", 2)[0];

		Authentication authentication = authenticationManager.authenticate(
				UsernamePasswordAuthenticationToken.unauthenticated(username, request.password()));

		// Reaching here means AD accepted the password and the user is active in our DB
		return new LoginResponse(tokenService.createAccessToken(authentication.getName()),
				tokenService.createRefreshToken());
	}

	// Any logged-in user
	@GetMapping("/protected")	
	public Map<String, Object> protectedApi() {
		return Collections.singletonMap("result", "Successfully retrieved protected API");
	}

	// Method-level security: ADMIN role only
	@PreAuthorize("hasRole('ADMIN')")
	@GetMapping("/admin")
	public Map<String, Object> adminApi() {
		return Collections.singletonMap("result", "Successfully retrieved admin API");
	}

}
