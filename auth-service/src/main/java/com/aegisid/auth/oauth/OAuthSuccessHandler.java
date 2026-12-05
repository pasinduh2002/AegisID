package com.aegisid.auth.oauth;

import com.aegisid.auth.token.TokenResponse;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.SimpleUrlAuthenticationSuccessHandler;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

@Component
public class OAuthSuccessHandler extends SimpleUrlAuthenticationSuccessHandler {
    private final OAuthUserService oauthUsers;
    private final String redirectUri;

    public OAuthSuccessHandler(OAuthUserService oauthUsers,
                               @Value("${aegisid.oauth.success-redirect-uri:http://localhost:3000/oauth/callback}")
                               String redirectUri) {
        this.oauthUsers = oauthUsers;
        this.redirectUri = redirectUri;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {
        OAuth2AuthenticationToken oauth = (OAuth2AuthenticationToken) authentication;
        TokenResponse tokens = oauthUsers.authenticate(oauth.getAuthorizedClientRegistrationId(),
                (OAuth2User) oauth.getPrincipal(), request);
        String location = UriComponentsBuilder.fromUriString(redirectUri)
                .fragment("access_token={accessToken}&refresh_token={refreshToken}")
                .encode(StandardCharsets.UTF_8)
                .buildAndExpand(tokens.accessToken(), tokens.refreshToken())
                .toUriString();
        clearAuthenticationAttributes(request);
        if (request.getSession(false) != null) {
            request.getSession(false).invalidate();
        }
        SecurityContextHolder.clearContext();
        getRedirectStrategy().sendRedirect(request, response, location);
    }
}
