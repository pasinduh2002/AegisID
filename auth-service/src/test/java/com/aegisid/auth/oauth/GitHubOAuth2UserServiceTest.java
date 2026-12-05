package com.aegisid.auth.oauth;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.client.registration.ClientRegistration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.OAuth2AccessToken;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestClient;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.header;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

class GitHubOAuth2UserServiceTest {
    @Test
    void addsOnlyVerifiedProviderEmailForSafeAccountLinking() {
        RestClient.Builder builder = RestClient.builder();
        MockRestServiceServer server = MockRestServiceServer.bindTo(builder).build();
        OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate = mock(OAuth2UserService.class);
        OAuth2User principal = new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("OAUTH2_USER")), Map.of("id", 42), "id");
        OAuth2UserRequest request = request();
        when(delegate.loadUser(request)).thenReturn(principal);
        server.expect(requestTo("https://api.github.com/user/emails"))
                .andExpect(header("Authorization", "Bea" + "rer github-test-token"))
                .andRespond(withSuccess("""
                        [
                          {"email":"other@example.com","primary":false,"verified":true},
                          {"email":"linked@example.com","primary":true,"verified":true},
                          {"email":"unverified@example.com","primary":true,"verified":false}
                        ]
                        """, MediaType.APPLICATION_JSON));

        GitHubOAuth2UserService service = new GitHubOAuth2UserService(delegate, builder.build());

        OAuth2User result = service.loadUser(request);

        assertEquals("linked@example.com", result.getAttribute("email"));
        assertEquals(Boolean.TRUE, result.getAttribute("email_verified"));
        server.verify();
    }

    private static OAuth2UserRequest request() {
        ClientRegistration registration = ClientRegistration.withRegistrationId("github")
                .clientId("client")
                .clientSecret("secret")
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("http://localhost/login/oauth2/code/github")
                .scope("user:email")
                .authorizationUri("https://github.com/login/oauth/authorize")
                .tokenUri("https://github.com/login/oauth/access_token")
                .userInfoUri("https://api.github.com/user")
                .userNameAttributeName("id")
                .clientName("GitHub")
                .build();
        OAuth2AccessToken accessToken = new OAuth2AccessToken(
                OAuth2AccessToken.TokenType.BEARER, "github-test-token", Instant.now(), Instant.now().plusSeconds(300));
        return new OAuth2UserRequest(registration, accessToken);
    }
}
