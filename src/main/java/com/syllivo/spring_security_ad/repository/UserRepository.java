package com.syllivo.spring_security_ad.repository;

import java.util.Optional;

import org.springframework.data.jpa.repository.JpaRepository;

import com.syllivo.spring_security_ad.entity.AppUser;

public interface UserRepository extends JpaRepository<AppUser, Long> {

	Optional<AppUser> findByUsernameAndActiveTrue(String username);

}
