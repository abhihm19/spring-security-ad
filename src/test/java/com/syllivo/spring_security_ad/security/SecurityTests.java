package com.syllivo.spring_security_ad.security;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Instant;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.context.ActiveProfiles;

/** Real HTTP calls with an in-memory database. AD is deliberately unreachable. */
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT)
@ActiveProfiles("test")
class SecurityTests {

	@Value("${local.server.port}")
	private int port;
	@Autowired
	private JdbcTemplate db;
	@Autowired
	private TokenService tokens;

	private final HttpClient client = HttpClient.newHttpClient();

	@BeforeEach
	void users() {
		db.update("delete from sec_user_roles");
		db.update("delete from sec_users");
		addUser("normal", "USER");
		addUser("boss", "ADMIN");
	}

	@Test
	void missingMalformedAndExpiredTokensGet401() throws Exception {
		assertEquals(401, get("/protected", null).statusCode());
		assertEquals(401, get("/protected", "not-base64!").statusCode());
		assertEquals(401, get("/protected", tokens.createRefreshToken()).statusCode());
		HttpResponse<String> expired = get("/protected",
				tokens.createAccessToken("normal", Instant.now().minusSeconds(1)));
		assertEquals(401, expired.statusCode());
		assertTrue(expired.body().contains("expired token"));
	}

	@Test
	void methodSecurityUsesRolesFromDatabase() throws Exception {
		assertEquals(200, get("/protected", tokens.createAccessToken("normal")).statusCode());
		assertEquals(403, get("/admin", tokens.createAccessToken("normal")).statusCode());
		assertEquals(200, get("/admin", tokens.createAccessToken("boss")).statusCode());
	}

	@Test
	void unknownAndDeactivatedUsersGet401() throws Exception {
		assertEquals(401, get("/protected", tokens.createAccessToken("stranger")).statusCode());
		db.update("update sec_users set active = 0 where username = 'normal'");
		assertEquals(401, get("/protected", tokens.createAccessToken("normal")).statusCode());
	}

	@Test
	void loginErrorsAreClear() throws Exception {
		assertEquals(401, login("{\"username\":\"normal\",\"password\":\"\"}").statusCode());
		assertEquals(503, login("{\"username\":\"normal\",\"password\":\"x\"}").statusCode());
		assertEquals(400, login("not json").statusCode());
	}

	private void addUser(String username, String role) {
		db.update("insert into sec_users (username, active) values (?, 1)", username);
		db.update("insert into sec_user_roles (user_id, role_id) "
				+ "select u.id, r.id from sec_users u, sec_roles r where u.username = ? and r.name = ?", username, role);
	}

	private HttpResponse<String> get(String path, String token) throws Exception {
		HttpRequest.Builder request = HttpRequest.newBuilder(uri(path));
		if (token != null) {
			request.header("Authorization", "Bearer " + token);
		}
		return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
	}

	private HttpResponse<String> login(String body) throws Exception {
		return client.send(HttpRequest.newBuilder(uri("/login")).header("Content-Type", "application/json")
				.POST(HttpRequest.BodyPublishers.ofString(body)).build(), HttpResponse.BodyHandlers.ofString());
	}

	private URI uri(String path) {
		return URI.create("http://localhost:" + port + path);
	}

}
