package com.aegisid.auth.oauth;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.HttpHeaders;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.client.userinfo.DefaultOAuth2UserService;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserRequest;
import org.springframework.security.oauth2.client.userinfo.OAuth2UserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.stereotype.Component;
import org.springframework.web.client.RestClient;
import org.springframework.web.client.RestClientException;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;

@Component
public class GitHubOAuth2UserService implements OAuth2UserService<OAuth2UserRequest, OAuth2User> {
    private static final String EMAILS_URI = "https://api.github.com/user/emails";

    private final OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate;
    private final RestClient restClient;

    @Autowired
    public GitHubOAuth2UserService(RestClient.Builder builder) {
        this(new DefaultOAuth2UserService(), builder.build());
    }

    GitHubOAuth2UserService(OAuth2UserService<OAuth2UserRequest, OAuth2User> delegate, RestClient restClient) {
        this.delegate = delegate;
        this.restClient = restClient;
    }

    @Override
    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException {
        OAuth2User principal = delegate.loadUser(request);
        if (!"github".equals(request.getClientRegistration().getRegistrationId())) {
            return principal;
        }
        try {
            List<Map<String, Object>> emails = restClient.get()
                    .uri(EMAILS_URI)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + request.getAccessToken().getTokenValue())
                    .retrieve()
                    .body(new ParameterizedTypeReference<>() {});
            Optional<String> verifiedEmail = Optional.ofNullable(emails).orElseGet(List::of).stream()
                    .filter(email -> Boolean.TRUE.equals(email.get("verified")))
                    .sorted(Comparator.comparing(email -> !Boolean.TRUE.equals(email.get("primary"))))
                    .map(email -> email.get("email"))
                    .filter(String.class::isInstance)
                    .map(String.class::cast)
                    .findFirst();
            if (verifiedEmail.isEmpty()) {
                return principal;
            }
            Map<String, Object> attributes = new java.util.HashMap<>(principal.getAttributes());
            attributes.put("email", verifiedEmail.get());
            attributes.put("email_verified", true);
            List<GrantedAuthority> authorities = principal.getAuthorities().stream()
                    .map(authority -> (GrantedAuthority) authority).toList();
            String nameAttribute = request.getClientRegistration().getProviderDetails()
                    .getUserInfoEndpoint().getUserNameAttributeName();
            return new DefaultOAuth2User(authorities, attributes, nameAttribute);
        } catch (RestClientException exception) {
            return principal;
        }
    }
}
