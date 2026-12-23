package com.syllivo.spring_security_ad.security;

import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.syllivo.spring_security_ad.entity.AppUser;
import com.syllivo.spring_security_ad.entity.Role;
import com.syllivo.spring_security_ad.repository.UserRepository;

@Service
public class CustomUserDetailsService implements UserDetailsService {

	private final UserRepository userRepository;

	public CustomUserDetailsService(UserRepository userRepository) {
		this.userRepository = userRepository;
	}

	@Override
	public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
		// Active only: the AD provider doesn't know about our active flag
		AppUser user = userRepository.findByUsernameAndActiveTrue(username)
				.orElseThrow(() -> new UsernameNotFoundException("No active app user: " + username));

		return User.withUsername(user.getUsername())
				.password("") // unused, AD checks it
				.roles(user.getRoles().stream().map(Role::getName).toArray(String[]::new))
				.build();
	}

}
