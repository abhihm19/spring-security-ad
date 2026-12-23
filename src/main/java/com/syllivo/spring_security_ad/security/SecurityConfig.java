package com.syllivo.spring_security_ad.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.ProviderManager;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.ldap.authentication.ad.ActiveDirectoryLdapAuthenticationProvider;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

import jakarta.servlet.DispatcherType;

@Configuration
@EnableMethodSecurity // turns on @PreAuthorize
public class SecurityConfig {

	@Bean
	SecurityFilterChain securityFilterChain(HttpSecurity http, TokenService tokenService,
			CustomUserDetailsService users, SecurityErrorHandler errorHandler) throws Exception {
		return http.csrf(csrf -> csrf.disable()) // OK for a stateless API using bearer tokens
				.sessionManagement(s -> s.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
				.authorizeHttpRequests(auth -> auth
						// Lets Spring's own error responses (400, 404, 500) through instead of turning them into 401
						.dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
						.requestMatchers(HttpMethod.POST, "/login").permitAll()
						.anyRequest().authenticated())
				.exceptionHandling(e -> e
						.authenticationEntryPoint(errorHandler) // 401
						.accessDeniedHandler(errorHandler)) // 403
				.addFilterBefore(new TokenFilter(tokenService, users), UsernamePasswordAuthenticationFilter.class)
				.build();
	}

	@Bean
	AuthenticationManager authenticationManager(CustomUserDetailsService users,
			@Value("${LDAP_DOMAIN}") String domain,
			@Value("${LDAP_URL}") String url) {

		var ad = new ActiveDirectoryLdapAuthenticationProvider(domain, url);
		ad.setConvertSubErrorCodesToExceptions(true); // locked, disabled, expired

		// Roles from our DB, not from AD groups
		ad.setAuthoritiesPopulator((data, username) -> users.loadUserByUsername(username).getAuthorities());

		return new ProviderManager(ad);
	}

}
