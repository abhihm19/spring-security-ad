package com.syllivo.spring_security_ad.security;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AccountStatusException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InternalAuthenticationServiceException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** One place for all security errors: failed logins, missing or bad tokens, and missing roles. */
@Component
public class SecurityErrorHandler implements AuthenticationEntryPoint, AccessDeniedHandler {

	private static final Logger log = LoggerFactory.getLogger(SecurityErrorHandler.class);

	/** Not logged in, or login failed. */
	@Override
	public void commence(HttpServletRequest request, HttpServletResponse response, AuthenticationException ex)
			throws IOException {
		if (ex instanceof InternalAuthenticationServiceException) {
			log.error("Active Directory login could not be completed", ex);
			write(response, HttpStatus.SERVICE_UNAVAILABLE, "Login service is unavailable, please try again later");
			return;
		}

		String message = switch (ex) {
			case UsernameNotFoundException e -> "You do not have access to this application";
			case BadCredentialsException e -> "Invalid username or password";
			case AccountStatusException e -> "Account is locked, disabled or expired, please contact IT Helpdesk";
			default -> "Missing, invalid or expired token";
		};
		write(response, HttpStatus.UNAUTHORIZED, message);
	}

	/** Logged in, but not allowed. */
	@Override
	public void handle(HttpServletRequest request, HttpServletResponse response, AccessDeniedException ex)
			throws IOException {
		write(response, HttpStatus.FORBIDDEN, "You do not have permission to do this");
	}

	// Messages are fixed text above, so they are safe to put in JSON as they are
	private void write(HttpServletResponse response, HttpStatus status, String message) throws IOException {
		response.setStatus(status.value());
		response.setContentType(MediaType.APPLICATION_JSON_VALUE);
		response.setCharacterEncoding(StandardCharsets.UTF_8.name());
		response.getWriter().write("{\"status\":%d,\"message\":\"%s\"}".formatted(status.value(), message));
	}

}
